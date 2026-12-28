#![forbid(unsafe_code)]
//! `overwire` — Mesh L3 WireGuard & ip6tnl Tunnel Controller for Fabric
//!
//! Derives self-certifying `underlay_ula/128` and `wg_vip` addresses, configures 1:1 WireGuard tunnels and `ip6tnl external` encapsulation (`encaplimit none`, proto-41 drop, bilateral `PeeringGrant` binding), manages `MPTCP_PM_TYPE_USERSPACE` / ECMP subflows, NAT46/NAT64, blind UDP relays, `.fabric.internal` DNS, out-of-band `PSK_*` rotation, and `P0`–`P5` QoS shaping (implementing `WgVipController`).
//!
//! Instrumentation adheres strictly to the OpenTelemetry API boundary.

pub mod direct_links;
pub mod dns_qos;
pub mod dns_server;
pub mod ipam;
pub mod linux_netlink;
pub mod macos_utun;
pub mod multipath;
pub mod prober;
pub mod psk;
pub mod route_table;
pub mod tunnel;
#[cfg(all(feature = "loader", target_os = "linux"))]
pub mod tunnel_filter;
pub mod underlay;
pub mod vip;
#[cfg(unix)]
pub mod vz_bridge;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{CoseSignEnvelope, PeeringGrant};
use fabric_schema::identity::{EndpointRecord, EntityId, FabricId, HostId};
use fabric_traits::{FabricError, FabricResult, PskProposal, QosClass, WgVipController};
use overwire_common::AdmitKey;

pub use direct_links::{DirectLinkMonitor, LinkdUnderlays};
pub use dns_qos::{BlindRelayNode, DnsAnswer, FabricServiceDirectory, WfqQosShaper};
pub use ipam::{UlaIpam, WgUnderlayPeer, MIN_INNER_MTU, MIN_WG_MTU, WG_INTERFACE_PREFIX};
pub use multipath::{MultipathRouter, DIRECT_LINK_RTT};
pub use prober::{DirectLinkProbe, DirectLinkProber, PeerUnderlays, ProbeOutcome, ProbeSession};
pub use psk::{
    PskCoordinator, PskWatchdogAction, HANDSHAKE_STALLED_MS, MAX_RESYNC_BACKOFF_MS,
    PSK_RETRY_INTERVAL_MS, PSK_WATCHDOG_TIMEOUT_MS,
};
pub use route_table::HostRouteTable;
pub use tunnel::{
    IngressPacket, Ip6TnlExternalConfig, MptcpPathManager, MptcpSubflowPath, TunnelAdmitVerdict,
    TunnelPolicyTable, IPPROTO_IPV6_ENCAP, PEERING_GRANT_AAD,
};
#[cfg(all(feature = "loader", target_os = "linux"))]
pub use tunnel_filter::{TunnelFilter, TunnelFilterError};
pub use underlay::{
    advertised_underlays, classify_underlay_path, reachable_underlays, UnderlayAddr, UnderlayTier,
};
pub use vip::{derive_vm_vip, VipMovedRecord, VipOwners, VIP_MOVED_WINDOW_MS};

/// Crate contract revision aligned with Milestone M2 (`Spike S5` complete).
pub const CONTRACT_REVISION: &str = "m2-overwire-s5";

#[derive(Debug)]
struct OverwireState {
    fabric_id: FabricId,
    oob_iface: String,
    now_boot_override: Option<BootTime>,
    ipam: UlaIpam,
    tunnel: TunnelPolicyTable,
    psk: PskCoordinator,
    directory: FabricServiceDirectory,
    mptcp: MptcpPathManager,
    qos: WfqQosShaper,
    vip_to_entity: BTreeMap<[u8; 16], EntityId>,
}

/// Stateful, thread-safe L3 WireGuard & `ip6tnl external` controller implementing [`WgVipController`].
#[derive(Debug, Clone)]
pub struct OverwireController {
    inner: Arc<Mutex<OverwireState>>,
}

impl OverwireController {
    /// Construct a new controller bound to `(fabric_id, local_host_id)` with a physical OOB interface.
    pub fn new(fabric_id: FabricId, local_host_id: HostId, oob_iface: impl Into<String>) -> Self {
        let mut tunnel = TunnelPolicyTable::default();
        tunnel.set_local_fabric(fabric_id);
        Self {
            inner: Arc::new(Mutex::new(OverwireState {
                fabric_id,
                oob_iface: oob_iface.into(),
                now_boot_override: None,
                ipam: UlaIpam::default(),
                tunnel,
                psk: PskCoordinator::new(local_host_id),
                directory: FabricServiceDirectory::default(),
                mptcp: MptcpPathManager::default(),
                qos: WfqQosShaper::default(),
                vip_to_entity: BTreeMap::new(),
            })),
        }
    }

    fn current_boot_time(state: &OverwireState) -> BootTime {
        state.now_boot_override.unwrap_or_else(BootTime::now)
    }

    /// Override `CLOCK_BOOTTIME` deterministically in tests.
    pub fn set_boot_time_for_test(&self, now_boot: Option<BootTime>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.now_boot_override = now_boot;
        }
    }

    /// Set the physical out-of-band interface used when [`WgVipController::propose_psk`] or
    /// [`WgVipController::ack_psk`] are invoked without an explicit interface name.
    pub fn set_oob_iface(&self, oob_iface: impl Into<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.oob_iface = oob_iface.into();
        }
    }

    /// Bind a strict 1:1 WireGuard underlay peer (`AllowedIPs = peer_underlay_ula/128`).
    pub fn bind_underlay_peer(
        &self,
        host_id: HostId,
        underlay_id: &str,
        wg_iface: &str,
        wg_mtu: u16,
        inner_mtu: u16,
    ) -> FabricResult<WgUnderlayPeer> {
        let fabric_id = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?
            .fabric_id;
        self.bind_foreign_underlay_peer(
            fabric_id,
            host_id,
            underlay_id,
            wg_iface,
            wg_mtu,
            inner_mtu,
        )
    }

    /// Bind a peer as [`Self::bind_underlay_peer`] does, for a host of the fabric `fabric_id`, which derives its underlay address from the id of that fabric. Such a host may only send from the addresses that a `PeeringGrant` names.
    pub fn bind_foreign_underlay_peer(
        &self,
        fabric_id: FabricId,
        host_id: HostId,
        underlay_id: &str,
        wg_iface: &str,
        wg_mtu: u16,
        inner_mtu: u16,
    ) -> FabricResult<WgUnderlayPeer> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard
            .ipam
            .bind_underlay_peer(fabric_id, host_id, underlay_id, wg_iface, wg_mtu, inner_mtu)
    }

    /// Associate a remote `underlay_ula` with one more permitted source `wg_vip` for `ip6tnl` admission. [`WgVipController::handoff_vip`] moves the association along with the `wg_vip`.
    pub fn associate_vip(&self, underlay_ula: Ipv6Addr, wg_vip: Ipv6Addr) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.ipam.associate_vip(underlay_ula, wg_vip);
        Ok(())
    }

    /// Bind a workload/service endpoint along with its `.fabric.internal` hostname and `entity_id`.
    pub fn bind_named_endpoint(
        &self,
        name_fqdn: Option<&str>,
        record: EndpointRecord,
        entity_id: EntityId,
    ) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.vip_to_entity.insert(record.wg_vip, entity_id);
        guard.directory.bind_endpoint(name_fqdn, record, entity_id);
        Ok(())
    }

    /// Resolve `*.fabric.internal` returning coupled AAAA + CGNAT A + SRV targets.
    pub fn resolve_internal_dns(&self, fqdn: &str) -> FabricResult<DnsAnswer> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.directory.resolve_internal_dns(fqdn)
    }

    /// Install a bilateral `COSE_Sign` `PeeringGrant` (`peering_hop = 0`, anti-spoof checked).
    pub fn install_peering_grant(
        &self,
        env: &CoseSignEnvelope,
        keys: &BTreeMap<HostId, VerifyingKey>,
        required_signers: &[HostId],
        now_ms: u64,
    ) -> FabricResult<PeeringGrant> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard
            .tunnel
            .install_peering_grant(env, keys, required_signers, now_ms)
    }

    /// Withdraw a grant as [`TunnelPolicyTable::remove_peering_grant`] does.
    pub fn remove_peering_grant(&self, grant_id: [u8; 16]) -> FabricResult<bool> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        Ok(guard.tunnel.remove_peering_grant(grant_id))
    }

    /// Evaluate `ip6tnl external` packet admission as [`TunnelPolicyTable::evaluate_ingress`] does, with `now_ms` as the wall clock that a `PeeringGrant` expires by.
    pub fn evaluate_ingress(
        &self,
        packet: &IngressPacket<'_>,
        now_ms: u64,
    ) -> FabricResult<TunnelAdmitVerdict> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        let now_boot = Self::current_boot_time(&guard);
        guard
            .tunnel
            .evaluate_ingress(&guard.ipam, packet, now_ms, now_boot)
    }

    /// The rules of the filter in the kernel, as [`TunnelPolicyTable::admission_rules`] makes them. They change with every call that changes an owner, a move or a grant.
    pub fn admission_rules(&self, now_ms: u64) -> FabricResult<BTreeMap<AdmitKey, u64>> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        let now_boot = Self::current_boot_time(&guard);
        Ok(guard.tunnel.admission_rules(&guard.ipam, now_ms, now_boot))
    }

    /// Add an `MPTCP_PM_TYPE_USERSPACE` subflow path (`ADD_ADDR`) guarding against `-EEXIST`.
    pub fn add_mptcp_path(
        &self,
        underlay_id: &str,
        local_ula: Ipv6Addr,
        backup: bool,
    ) -> FabricResult<u8> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.mptcp.add_addr(underlay_id, local_ula, backup)
    }

    /// `addr_id` of every MPTCP subflow path that carries traffic.
    pub fn active_mptcp_paths(&self) -> FabricResult<Vec<u8>> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        Ok(guard.mptcp.active_addr_ids())
    }

    /// Drain a lost underlay path at `0 ms` and promote remaining active subflows.
    pub fn pull_underlay_0ms_drain(&self, lost_underlay_id: &str) -> FabricResult<Vec<u8>> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        Ok(guard.mptcp.pull_underlay_0ms_drain(lost_underlay_id))
    }

    /// Explicit OOB `PSK_PROPOSE` on a specified physical underlay/mailbox interface.
    pub fn propose_psk_on(
        &self,
        oob_iface: &str,
        proposal: PskProposal,
        now_boot: BootTime,
    ) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.psk.propose(oob_iface, proposal, now_boot)
    }

    /// Explicit OOB `PSK_ACK` on a specified physical underlay/mailbox interface.
    pub fn ack_psk_on(
        &self,
        oob_iface: &str,
        peer_id: HostId,
        boot_nonce: [u8; 16],
        psk_epoch: u64,
    ) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.psk.ack(oob_iface, peer_id, boot_nonce, psk_epoch)
    }

    /// Tell the watchdog the `last_handshake` that WireGuard just reported for `peer_id`, `None` when there never was one. On Linux it comes from [`linux_netlink::query_wg_device_genetlink`].
    pub fn observe_last_handshake(
        &self,
        peer_id: HostId,
        last_handshake: Option<SystemTime>,
    ) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        let now_boot = Self::current_boot_time(&guard);
        guard
            .psk
            .observe_handshake(peer_id, last_handshake, SystemTime::now(), now_boot);
        Ok(())
    }

    /// Tell the watchdog that a packet or an in-tunnel probe was sent to `peer_id`, as [`PskCoordinator::record_demand`] says.
    pub fn record_tunnel_demand(&self, peer_id: HostId) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        let now_boot = Self::current_boot_time(&guard);
        guard.psk.record_demand(peer_id, now_boot);
        Ok(())
    }

    /// Poll the OOB `PSK_*` `CLOCK_BOOTTIME` watchdog (`5 s` retry, `PSK_RESYNC_REQ` after `15 s` of demand on a stalled `last_handshake`).
    pub fn poll_psk_watchdog(&self, now_boot: BootTime) -> FabricResult<Vec<PskWatchdogAction>> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        Ok(guard.psk.poll_watchdog(now_boot))
    }

    /// Register a blind UDP relay node in the catalog.
    pub fn register_blind_relay(&self, relay: BlindRelayNode) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.directory.register_blind_relay(relay);
        Ok(())
    }

    /// Select a blind UDP relay honoring `residency_allow` (fail-closed if none match).
    pub fn select_blind_relay(&self, residency_allow: &[String]) -> FabricResult<BlindRelayNode> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.directory.select_blind_relay(residency_allow).cloned()
    }

    /// Credit a principal's WFQ token bucket.
    pub fn refill_qos_principal(&self, principal: HostId, credit_bytes: u64) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.qos.refill_principal(principal, credit_bytes);
        Ok(())
    }

    /// Enqueue a packet under `P0`–`P5` WFQ QoS shaping.
    pub fn enqueue_qos(
        &self,
        principal: HostId,
        qos: QosClass,
        packet: Vec<u8>,
    ) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.qos.enqueue(principal, qos, packet)
    }

    /// Strict-priority `P0`->`P5` WFQ dequeue.
    pub fn dequeue_qos(&self) -> FabricResult<Option<(QosClass, HostId, Vec<u8>)>> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        Ok(guard.qos.dequeue_next())
    }
}

#[async_trait]
impl WgVipController for OverwireController {
    fn derive_ula_ip(&self, fabric_id: FabricId, host_id: HostId, underlay_id: &str) -> Ipv6Addr {
        fabric_schema::identity::derive_underlay_ula(fabric_id, &host_id, underlay_id)
    }

    fn allocate_vip(&self, fabric_id: FabricId, entity_id: EntityId) -> Ipv6Addr {
        let vip = UlaIpam::compute_vip(fabric_id, entity_id);
        if let Ok(mut guard) = self.inner.lock() {
            guard.vip_to_entity.insert(vip.octets(), entity_id);
        }
        vip
    }

    async fn bind_vip(&self, record: EndpointRecord) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        let entity_id = guard
            .vip_to_entity
            .get(&record.wg_vip)
            .copied()
            .unwrap_or_else(|| {
                let hash = blake3::hash(&record.wg_vip);
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(hash.as_bytes());
                EntityId(bytes)
            });
        guard.vip_to_entity.insert(record.wg_vip, entity_id);
        guard.directory.bind_endpoint(None, record, entity_id);
        Ok(())
    }

    async fn handoff_vip(
        &self,
        entity_id: EntityId,
        dst_host: HostId,
        epoch: u64,
    ) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        let wg_vip = guard.directory.vip_of(entity_id)?;
        guard.directory.handoff_vip(entity_id, dst_host, epoch)?;
        guard.ipam.transfer_vip(wg_vip, dst_host);
        Ok(())
    }

    /// Lets the hosts that `dst_wg_vip`, the address of `entity_id`, just left forward packets for it to the new owner, for [`VIP_MOVED_WINDOW_MS`]. The move itself comes from [`WgVipController::handoff_vip`], which has to be called first, and announcing it again does not make the window longer.
    async fn notify_vip_moved(
        &self,
        entity_id: EntityId,
        dst_wg_vip: Ipv6Addr,
    ) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        let Some(moved) = guard.directory.announce_move(entity_id, dst_wg_vip)? else {
            return Ok(());
        };
        let now = Self::current_boot_time(&guard);
        for from in moved.from {
            guard
                .tunnel
                .record_vip_moved(dst_wg_vip, from, moved.to, now);
        }
        Ok(())
    }

    async fn hrw_wake_dormant(&self, entity_id: EntityId) -> FabricResult<HostId> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard.directory.hrw_wake_dormant(entity_id)
    }

    async fn propose_psk(&self, proposal: PskProposal) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        let iface = guard.oob_iface.clone();
        let now_boot = Self::current_boot_time(&guard);
        guard.psk.propose(&iface, proposal, now_boot)
    }

    async fn ack_psk(
        &self,
        peer_id: HostId,
        boot_nonce: [u8; 16],
        psk_epoch: u64,
    ) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        let iface = guard.oob_iface.clone();
        guard.psk.ack(&iface, peer_id, boot_nonce, psk_epoch)
    }

    async fn set_cidr_route(
        &self,
        cidr_v4: Ipv4Addr,
        prefix_len: u8,
        via_host: HostId,
    ) -> FabricResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("overwire lock poisoned".into()))?;
        guard
            .directory
            .set_cidr_route(cidr_v4, prefix_len, via_host)
    }
}
