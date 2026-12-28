//! Self-certifying IPv6 ULA IPAM (`1:1 peer_underlay_ula/128`), `wg_vip`,
//! NAT46/NAT64 (`100.64.0.0/10`, `64:ff9b::/96`), and MTU invariants.

use fabric_schema::identity::{
    derive_nat64_cgnat_v4, derive_underlay_ula, derive_wg_vip, ipv4_to_nat64_v6, EntityId,
    FabricId, HostId,
};
use fabric_traits::{FabricError, FabricResult};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Start of the name of every WireGuard interface, whose packets come from the peer that owns their source address.
pub const WG_INTERFACE_PREFIX: &str = "wg-";

pub const MIN_WG_MTU: u16 = 1320;
pub const MIN_INNER_MTU: u16 = 1280;

/// The fabric whose addresses `ula` is one of: `fd<fabric_id>::/48` holds the underlays and the virtual machines of one fabric and of no other. `None` for an address that no fabric derives.
pub(crate) fn fabric_of(ula: Ipv6Addr) -> Option<FabricId> {
    let [0xfd, a, b, c, d, e, ..] = ula.octets() else {
        return None;
    };
    Some(FabricId([a, b, c, d, e]))
}

/// Strict 1:1 WireGuard interface peer binding (`AllowedIPs = peer_underlay_ula/128`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgUnderlayPeer {
    pub wg_iface: String,
    pub host_id: HostId,
    pub underlay_id: String,
    pub peer_underlay_ula: Ipv6Addr,
    pub prefix_len: u8,
    pub wg_mtu: u16,
    pub inner_mtu: u16,
}

#[derive(Debug, Default)]
pub struct UlaIpam {
    /// Active 1:1 underlay bindings keyed by `(host_id, underlay_id)`.
    underlays: BTreeMap<(HostId, String), WgUnderlayPeer>,
    /// Tracks assigned IPs per interface to fail cleanly on duplicate address (`-EEXIST`).
    assigned_per_iface: BTreeMap<String, Vec<Ipv6Addr>>,
    /// `(underlay_ula, wg_vip)` for every `wg_vip` that may be the inner source of a packet from that `underlay_ula`. A host has many workloads, and an underlay for each of its links.
    vip_owners: BTreeSet<(Ipv6Addr, Ipv6Addr)>,
}

impl UlaIpam {
    pub fn validate_mtus(wg_mtu: u16, inner_mtu: u16) -> FabricResult<()> {
        if wg_mtu < MIN_WG_MTU {
            return Err(FabricError::InvalidState(format!(
                "wg_mtu {wg_mtu} below required minimum {MIN_WG_MTU}"
            )));
        }
        if inner_mtu < MIN_INNER_MTU || inner_mtu > wg_mtu.saturating_sub(40) {
            return Err(FabricError::InvalidState(format!(
                "invalid inner_mtu {inner_mtu} for wg_mtu {wg_mtu}"
            )));
        }
        Ok(())
    }

    pub fn bind_underlay_peer(
        &mut self,
        fabric_id: FabricId,
        host_id: HostId,
        underlay_id: &str,
        wg_iface: &str,
        wg_mtu: u16,
        inner_mtu: u16,
    ) -> FabricResult<WgUnderlayPeer> {
        Self::validate_mtus(wg_mtu, inner_mtu)?;
        if !wg_iface.starts_with(WG_INTERFACE_PREFIX) {
            return Err(FabricError::InvalidState(format!(
                "WireGuard underlay interface '{wg_iface}' must carry 'wg-*' prefix"
            )));
        }
        let ula = derive_underlay_ula(fabric_id, &host_id, underlay_id);
        let iface_addrs = self
            .assigned_per_iface
            .entry(wg_iface.to_string())
            .or_default();
        if iface_addrs.contains(&ula)
            && !self
                .underlays
                .contains_key(&(host_id, underlay_id.to_string()))
        {
            return Err(FabricError::AlreadyExists(format!(
                "underlay ULA {ula} collision (-EEXIST) on {wg_iface}"
            )));
        }
        if !iface_addrs.contains(&ula) {
            iface_addrs.push(ula);
        }

        let peer = WgUnderlayPeer {
            wg_iface: wg_iface.to_string(),
            host_id,
            underlay_id: underlay_id.to_string(),
            peer_underlay_ula: ula,
            prefix_len: 128,
            wg_mtu,
            inner_mtu,
        };
        self.underlays
            .insert((host_id, underlay_id.to_string()), peer.clone());
        Ok(peer)
    }

    /// Lets packets from `underlay_ula` carry `wg_vip` as their inner source, next to every other `wg_vip` it already may.
    pub fn associate_vip(&mut self, underlay_ula: Ipv6Addr, wg_vip: Ipv6Addr) {
        self.vip_owners.insert((underlay_ula, wg_vip));
    }

    pub fn dissociate_vip(&mut self, underlay_ula: Ipv6Addr, wg_vip: Ipv6Addr) {
        self.vip_owners.remove(&(underlay_ula, wg_vip));
    }

    pub fn owns_vip(&self, underlay_ula: Ipv6Addr, wg_vip: Ipv6Addr) -> bool {
        self.vip_owners.contains(&(underlay_ula, wg_vip))
    }

    /// Makes the underlays of `to` the only ones whose packets may carry `wg_vip` as their inner source.
    pub fn transfer_vip(&mut self, wg_vip: Ipv6Addr, to: HostId) {
        self.vip_owners.retain(|(_, owned)| *owned != wg_vip);
        for ((host, _), peer) in &self.underlays {
            if *host == to {
                self.vip_owners.insert((peer.peer_underlay_ula, wg_vip));
            }
        }
    }

    /// The peer that WireGuard authenticates as `underlay_ula`.
    pub fn host_of_ula(&self, underlay_ula: Ipv6Addr) -> Option<HostId> {
        self.underlays
            .values()
            .find(|peer| peer.peer_underlay_ula == underlay_ula)
            .map(|peer| peer.host_id)
    }

    /// `(underlay_ula, wg_vip)` for every address that [`Self::owns_vip`].
    pub(crate) fn vip_owners(&self) -> impl Iterator<Item = (Ipv6Addr, Ipv6Addr)> + '_ {
        self.vip_owners.iter().copied()
    }

    /// Every underlay of `host`.
    pub(crate) fn ulas_of(&self, host: HostId) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.underlays
            .iter()
            .filter(move |((owner, _), _)| *owner == host)
            .map(|(_, peer)| peer.peer_underlay_ula)
    }

    pub fn get_underlay(&self, host_id: HostId, underlay_id: &str) -> Option<&WgUnderlayPeer> {
        self.underlays.get(&(host_id, underlay_id.to_string()))
    }

    pub fn translate_nat46_v6_to_cgnat_v4(wg_vip: Ipv6Addr) -> Ipv4Addr {
        derive_nat64_cgnat_v4(wg_vip)
    }

    pub fn translate_v4_to_nat64_v6(v4: Ipv4Addr) -> Ipv6Addr {
        ipv4_to_nat64_v6(v4)
    }

    pub fn compute_vip(fabric_id: FabricId, entity_id: EntityId) -> Ipv6Addr {
        derive_wg_vip(fabric_id, &entity_id)
    }
}
