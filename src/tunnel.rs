//! `ip6tnl external` encapsulation policy, `bpf_skb_get_tunnel_key()` outer->inner
//! admission (`VIP-Moved` hairpin & `PeeringGrant` anti-spoof), and `MPTCP_PM_TYPE_USERSPACE`.

use crate::ipam::{fabric_of, UlaIpam, WG_INTERFACE_PREFIX};
use crate::vip::VipMovedWindows;
use ed25519_dalek::VerifyingKey;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{CoseSignEnvelope, PeeringGrant};
use fabric_schema::identity::{FabricId, HostId};
use fabric_traits::{FabricError, FabricResult};
use overwire_common::{AdmitKey, INNER_DESTINATION, INNER_SOURCE};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

pub use overwire_common::IPPROTO_IPV6 as IPPROTO_IPV6_ENCAP;

const NANOS_PER_MILLI: u64 = 1_000_000;
/// A `PeeringGrant` is between two fabrics, and each has to have signed it.
const SIDES_OF_A_GRANT: usize = 2;

/// External AAD that every signature on a `PeeringGrant` covers. The control plane and the ledger check the same envelope with the same bytes, so one grant is enough for all of them.
pub const PEERING_GRANT_AAD: &[u8] = b"fabric/control/peering-grant/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ip6TnlExternalConfig {
    pub iface_name: String,
    pub encaplimit_none: bool,
    pub wg_mtu: u16,
    pub inner_mtu: u16,
}

impl Ip6TnlExternalConfig {
    pub fn validate(&self) -> FabricResult<()> {
        if !self.encaplimit_none {
            return Err(FabricError::InvalidState(
                "ip6tnl external requires encaplimit none".into(),
            ));
        }
        UlaIpam::validate_mtus(self.wg_mtu, self.inner_mtu)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelAdmitVerdict {
    DirectSrcMatch,
    /// The departing host forwarded a packet for a `wg_vip` that moved to this host.
    HairpinVipMoved(HostId),
    /// The packet comes from an address that this other fabric owns and a grant names.
    PeeringGrantAccepted(FabricId),
}

/// Addresses of a packet that arrived through a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngressPacket<'a> {
    pub ingress_iface: &'a str,
    pub ip_proto: u8,
    /// Source of the outer header, which WireGuard authenticated.
    pub outer_src_ula: Ipv6Addr,
    pub inner_src_wg_vip: Ipv6Addr,
    pub inner_dst_wg_vip: Ipv6Addr,
}

#[derive(Debug)]
struct InstalledGrant {
    grant: PeeringGrant,
    /// Hosts that signed the grant, the only ones that may send under it.
    signers: Vec<HostId>,
    /// The one of its two fabrics that the granted address belongs to. The other may send to the address, and not from it.
    owner: FabricId,
}

impl InstalledGrant {
    /// Whether the host at `underlay_ula` is of the fabric that may send from the granted address.
    fn admits(&self, underlay_ula: Ipv6Addr) -> bool {
        fabric_of(underlay_ula) == Some(self.owner)
    }
}

/// Evaluates `ip6tnl` outer->inner admission simulating `bpf_skb_get_tunnel_key()` + `VIP-Moved` + `PeeringGrant`.
#[derive(Debug, Default)]
pub struct TunnelPolicyTable {
    local_fabric_id: Option<FabricId>,
    vip_moved: VipMovedWindows,
    /// Validated cross-fabric bilateral `PeeringGrant`s by `grant_id`.
    peering_grants: BTreeMap<[u8; 16], InstalledGrant>,
}

impl TunnelPolicyTable {
    pub fn set_local_fabric(&mut self, fabric_id: FabricId) {
        self.local_fabric_id = Some(fabric_id);
    }

    /// Lets `from` forward packets for `wg_vip` to `to`, its new owner, for a bounded time.
    pub fn record_vip_moved(&mut self, wg_vip: Ipv6Addr, from: HostId, to: HostId, now: BootTime) {
        self.vip_moved.open(wg_vip, from, to, now);
    }

    /// Admit and install a bilateral `COSE_Sign` `PeeringGrant`, enforcing `peering_hop = 0`
    /// and rejecting same-`fabric_id` spoofing attacks!
    ///
    /// The caller has established that `required_signers` holds a host that speaks for each of the two fabrics. Fewer than two distinct hosts are refused, and so is a grant for an address that belongs to neither fabric.
    pub fn install_peering_grant(
        &mut self,
        env: &CoseSignEnvelope,
        keys: &BTreeMap<HostId, VerifyingKey>,
        required_signers: &[HostId],
        now_ms: u64,
    ) -> FabricResult<PeeringGrant> {
        let distinct: BTreeSet<_> = required_signers.iter().collect();
        if distinct.len() < SIDES_OF_A_GRANT {
            return Err(FabricError::Denied(
                "a PeeringGrant needs a signer of each of its two fabrics".into(),
            ));
        }
        env.verify_ed25519_all(keys, required_signers, PEERING_GRANT_AAD)
            .map_err(|e| FabricError::Denied(format!("COSE_Sign PeeringGrant rejected: {e}")))?;
        let grant: PeeringGrant = minicbor::decode(&env.payload)
            .map_err(|e| FabricError::Denied(format!("decode PeeringGrant: {e}")))?;
        grant.validate(now_ms)?;

        if grant.issuer_fabric_id == grant.peer_fabric_id {
            return Err(FabricError::Denied(
                "PeeringGrant same-fabric_id spoof rejected".into(),
            ));
        }
        if let Some(local) = self.local_fabric_id {
            if grant.issuer_fabric_id != local && grant.peer_fabric_id != local {
                return Err(FabricError::Denied(
                    "PeeringGrant does not name local fabric_id (no transitive merge)".into(),
                ));
            }
        }
        let owner = fabric_of(Ipv6Addr::from(grant.bilateral_wg_vip))
            .filter(|owner| [grant.issuer_fabric_id, grant.peer_fabric_id].contains(owner))
            .ok_or_else(|| {
                FabricError::Denied(
                    "the address of the PeeringGrant belongs to neither of its fabrics".into(),
                )
            })?;
        self.peering_grants
            .retain(|_, installed| now_ms < installed.grant.expires_at_ms);
        self.peering_grants.insert(
            grant.grant_id,
            InstalledGrant {
                grant: grant.clone(),
                signers: required_signers.to_vec(),
                owner,
            },
        );
        Ok(grant)
    }

    /// Withdraw the grant `grant_id` before it expires, so that no packet is admitted under it from then on. Returns whether it was installed.
    pub fn remove_peering_grant(&mut self, grant_id: [u8; 16]) -> bool {
        self.peering_grants.remove(&grant_id).is_some()
    }

    /// Enforce `ip6tnl external` packet admission:
    /// 1. Drop proto-41 arriving from non-`wg-*` interfaces.
    /// 2. Admit an inner source that the outer `underlay_ula` owns, or
    /// 3. an inner destination that moved here from the host of the outer `underlay_ula` while its `VIP-Moved` window is open, or
    /// 4. an inner source named by a valid bilateral `PeeringGrant` that the host of the outer `underlay_ula` signed, when the address belongs to the fabric of that host.
    ///
    /// `now_ms` is the wall clock that a grant expires by, and `now_boot` the clock of the `VIP-Moved` windows.
    pub fn evaluate_ingress(
        &self,
        ipam: &UlaIpam,
        packet: &IngressPacket<'_>,
        now_ms: u64,
        now_boot: BootTime,
    ) -> FabricResult<TunnelAdmitVerdict> {
        let IngressPacket {
            ingress_iface,
            ip_proto,
            outer_src_ula,
            inner_src_wg_vip,
            inner_dst_wg_vip,
        } = *packet;
        if ip_proto == IPPROTO_IPV6_ENCAP && !ingress_iface.starts_with(WG_INTERFACE_PREFIX) {
            return Err(FabricError::Denied(format!(
                "dropped raw proto-41 packet off non-wg interface '{ingress_iface}'"
            )));
        }

        if ipam.owns_vip(outer_src_ula, inner_src_wg_vip) {
            return Ok(TunnelAdmitVerdict::DirectSrcMatch);
        }

        if let Some(sender) = ipam.host_of_ula(outer_src_ula) {
            if let Some(owner) = self.vip_moved.new_owner(inner_dst_wg_vip, sender, now_boot) {
                return Ok(TunnelAdmitVerdict::HairpinVipMoved(owner));
            }
            for installed in self.peering_grants.values() {
                if now_ms < installed.grant.expires_at_ms
                    && installed.grant.bilateral_wg_vip == inner_src_wg_vip.octets()
                    && installed.signers.contains(&sender)
                    && installed.admits(outer_src_ula)
                {
                    return Ok(TunnelAdmitVerdict::PeeringGrantAccepted(installed.owner));
                }
            }
        }

        Err(FabricError::Denied(format!(
            "unauthenticated inner packet {inner_src_wg_vip} -> {inner_dst_wg_vip} from outer {outer_src_ula}"
        )))
    }

    /// What [`Self::evaluate_ingress`] admits at `now_boot` or later, as the rules of the filter in the kernel: each with the nanoseconds of `CLOCK_BOOTTIME` at which it ends, or `u64::MAX`.
    ///
    /// A `PeeringGrant` expires by the wall clock, whose reading at `now_boot` is `now_ms`. After a step of the wall clock the rules have to be made again.
    pub fn admission_rules(
        &self,
        ipam: &UlaIpam,
        now_ms: u64,
        now_boot: BootTime,
    ) -> BTreeMap<AdmitKey, u64> {
        let key = |outer: Ipv6Addr, inner: [u8; 16], field| AdmitKey {
            outer: outer.octets(),
            inner,
            field,
        };
        let ends_at = |boot_ms: u64| boot_ms.saturating_mul(NANOS_PER_MILLI);
        let owned = ipam
            .vip_owners()
            .map(|(ula, wg_vip)| (key(ula, wg_vip.octets(), INNER_SOURCE), u64::MAX));
        let moved = self
            .vip_moved
            .open_windows(now_boot)
            .flat_map(|(wg_vip, from, until)| {
                ipam.ulas_of(from).map(move |ula| {
                    (
                        key(ula, wg_vip.octets(), INNER_DESTINATION),
                        ends_at(until.as_millis()),
                    )
                })
            });
        let peered = self
            .peering_grants
            .values()
            .filter(|installed| now_ms < installed.grant.expires_at_ms)
            .flat_map(|installed| {
                let grant = &installed.grant;
                let left_ms = grant.expires_at_ms - now_ms;
                let expiry = ends_at(now_boot.as_millis().saturating_add(left_ms));
                installed
                    .signers
                    .iter()
                    .flat_map(|signer| ipam.ulas_of(*signer))
                    .filter(move |ula| installed.admits(*ula))
                    .map(move |ula| (key(ula, grant.bilateral_wg_vip, INNER_SOURCE), expiry))
            });
        let mut rules = BTreeMap::new();
        for (key, expiry) in owned.chain(moved).chain(peered) {
            // An address may be owned and peered, or peered twice, and the rule that ends last counts.
            let latest = rules.entry(key).or_insert(expiry);
            *latest = expiry.max(*latest);
        }
        rules
    }
}

/// Userspace MPTCP path manager (`MPTCP_PM_TYPE_USERSPACE`) avoiding `-EEXIST` collisions
/// and supporting `0 ms` graceful drain on physical underlay loss (e.g. Thunderbolt cable pull).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MptcpSubflowPath {
    pub addr_id: u8,
    pub underlay_id: String,
    pub local_ula: Ipv6Addr,
    pub active: bool,
    pub backup: bool,
}

#[derive(Debug, Default)]
pub struct MptcpPathManager {
    subflows: BTreeMap<String, MptcpSubflowPath>,
    next_id: u8,
}

impl MptcpPathManager {
    /// Register an underlay path (`ADD_ADDR`) assigning a unique non-colliding `addr_id`. An underlay that was drained and came back serves again under the `addr_id` it had.
    pub fn add_addr(
        &mut self,
        underlay_id: &str,
        local_ula: Ipv6Addr,
        backup: bool,
    ) -> FabricResult<u8> {
        if let Some(existing) = self.subflows.get(underlay_id).filter(|path| path.active) {
            return Ok(existing.addr_id);
        }
        if self
            .subflows
            .values()
            .any(|s| s.local_ula == local_ula && s.active)
        {
            return Err(FabricError::AlreadyExists(format!(
                "duplicate active MPTCP local ULA {local_ula} (-EEXIST prevented)"
            )));
        }
        let id = match self.subflows.get(underlay_id) {
            Some(drained) => drained.addr_id,
            None => {
                self.next_id = self.next_id.wrapping_add(1).max(1);
                self.next_id
            }
        };
        self.subflows.insert(
            underlay_id.to_string(),
            MptcpSubflowPath {
                addr_id: id,
                underlay_id: underlay_id.to_string(),
                local_ula,
                active: true,
                backup,
            },
        );
        Ok(id)
    }

    /// `addr_id` of every subflow path that is not drained.
    pub fn active_addr_ids(&self) -> Vec<u8> {
        self.subflows
            .values()
            .filter(|path| path.active)
            .map(|path| path.addr_id)
            .collect()
    }

    /// Execute `0 ms` failover when an underlay disappears (e.g. Thunderbolt unplug),
    /// returning remaining active subflow IDs without terminating the TCP/MPTCP connection.
    pub fn pull_underlay_0ms_drain(&mut self, lost_underlay_id: &str) -> Vec<u8> {
        if let Some(sub) = self.subflows.get_mut(lost_underlay_id) {
            sub.active = false;
        }
        let mut promoted = Vec::new();
        for sub in self.subflows.values_mut() {
            if sub.active {
                sub.backup = false;
                promoted.push(sub.addr_id);
            }
        }
        promoted
    }
}
