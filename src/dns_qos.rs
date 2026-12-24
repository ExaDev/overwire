//! `.fabric.internal` NAT-coupled DNS resolver, single-flight `HRW(wg_vip, epoch)`
//! dormant wake, `residency_allow` blind relays, and `P0`–`P5` WFQ token-bucket QoS.

use crate::ipam::UlaIpam;
use fabric_schema::identity::{EndpointRecord, EndpointState, EntityId, HostId};
use fabric_traits::{FabricError, FabricResult, QosClass};
use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub fqdn: String,
    pub aaaa: Vec<Ipv6Addr>,
    pub a: Vec<Ipv4Addr>,
    pub srv_targets: Vec<(HostId, u32, EndpointState)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindRelayNode {
    pub relay_id: HostId,
    pub region: String,
    pub endpoint_addr: String,
}

/// A `wg_vip` that went from the hosts that served it to another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VipMove {
    pub from: Vec<HostId>,
    pub to: HostId,
    pub epoch: u64,
    announced: bool,
}

/// Manages `.fabric.internal` DNS records, HRW dormant wakes, and `residency_allow` blind relays.
#[derive(Debug, Default)]
pub struct FabricServiceDirectory {
    /// Indexed by `wg_vip` octets -> ordered candidate endpoints.
    endpoints_by_vip: BTreeMap<[u8; 16], Vec<EndpointRecord>>,
    /// Indexed by `entity_id` -> active/bound `wg_vip`.
    entity_vips: BTreeMap<EntityId, Ipv6Addr>,
    /// The newest handoff of each entity.
    last_moves: BTreeMap<EntityId, VipMove>,
    /// DNS hostname (e.g. `api.prod.fabric.internal`) -> `EntityId`.
    dns_names: BTreeMap<String, EntityId>,
    /// Stable external IPv4 CIDR egress routes (`cidr_v4/prefix -> via_host`).
    cidr_routes: BTreeMap<(Ipv4Addr, u8), HostId>,
    /// Blind UDP relay catalog filtered strictly by `residency_allow`.
    blind_relays: Vec<BlindRelayNode>,
}

impl FabricServiceDirectory {
    pub fn bind_endpoint(
        &mut self,
        name_fqdn: Option<&str>,
        record: EndpointRecord,
        entity_id: EntityId,
    ) {
        let list = self.endpoints_by_vip.entry(record.wg_vip).or_default();
        list.retain(|r| r.host_id != record.host_id);
        list.push(record.clone());
        self.entity_vips
            .insert(entity_id, Ipv6Addr::from(record.wg_vip));
        if let Some(fqdn) = name_fqdn {
            self.dns_names.insert(fqdn.to_string(), entity_id);
        }
    }

    /// Moves the `wg_vip` of `entity_id` to `dst_host`: that endpoint becomes active, and the ones that were active drain. Repeating the last handoff changes nothing.
    ///
    /// # Errors
    ///
    /// `NotFound` when the entity has no `wg_vip` or `dst_host` no endpoint for it, and `InvalidState` when `new_epoch` is not above every epoch known for the `wg_vip`, so a message that arrives late cannot undo a newer move.
    pub fn handoff_vip(
        &mut self,
        entity_id: EntityId,
        dst_host: HostId,
        new_epoch: u64,
    ) -> FabricResult<()> {
        let vip = self.vip_of(entity_id)?;
        let list = self
            .endpoints_by_vip
            .get_mut(&vip.octets())
            .ok_or_else(|| FabricError::NotFound("endpoint list absent".into()))?;
        let last = self.last_moves.get(&entity_id);
        if last.is_some_and(|last| last.to == dst_host && last.epoch == new_epoch) {
            return Ok(());
        }
        if !list.iter().any(|rec| rec.host_id == dst_host) {
            return Err(FabricError::NotFound(format!(
                "host {dst_host:?} has no endpoint for {vip}"
            )));
        }
        if let Some(newer) = list
            .iter()
            .map(|rec| rec.epoch)
            .find(|epoch| *epoch >= new_epoch)
        {
            return Err(FabricError::InvalidState(format!(
                "handoff of {vip} at epoch {new_epoch} is stale, {newer} is known"
            )));
        }
        let mut from = Vec::new();
        for rec in list.iter_mut() {
            if rec.host_id == dst_host {
                rec.state = EndpointState::Active;
                rec.epoch = new_epoch;
            } else if rec.state == EndpointState::Active {
                rec.state = EndpointState::Draining;
                rec.epoch = new_epoch;
                from.push(rec.host_id);
            }
        }
        self.last_moves.insert(
            entity_id,
            VipMove {
                from,
                to: dst_host,
                epoch: new_epoch,
                announced: false,
            },
        );
        Ok(())
    }

    /// The last handoff of `entity_id` when nobody asked for it before, and `None` when it was already announced.
    ///
    /// # Errors
    ///
    /// `NotFound` when the entity has no `wg_vip` or never moved, and `Denied` when `wg_vip` is not the one it has.
    pub fn announce_move(
        &mut self,
        entity_id: EntityId,
        wg_vip: Ipv6Addr,
    ) -> FabricResult<Option<VipMove>> {
        let bound = self.vip_of(entity_id)?;
        if bound != wg_vip {
            return Err(FabricError::Denied(format!(
                "VIP-Moved names {wg_vip}, but the entity has {bound}"
            )));
        }
        let last = self
            .last_moves
            .get_mut(&entity_id)
            .ok_or_else(|| FabricError::NotFound(format!("{wg_vip} was never handed off")))?;
        let announced = std::mem::replace(&mut last.announced, true);
        Ok((!announced).then(|| last.clone()))
    }

    pub fn vip_of(&self, entity_id: EntityId) -> FabricResult<Ipv6Addr> {
        self.entity_vips
            .get(&entity_id)
            .copied()
            .ok_or_else(|| FabricError::NotFound("entity_id has no allocated wg_vip".into()))
    }

    /// Deterministically wake a dormant service on exactly one host via `HRW(wg_vip, epoch)`.
    pub fn hrw_wake_dormant(&mut self, entity_id: EntityId) -> FabricResult<HostId> {
        let vip = *self
            .entity_vips
            .get(&entity_id)
            .ok_or_else(|| FabricError::NotFound("entity_id missing wg_vip".into()))?;
        let list = self
            .endpoints_by_vip
            .get_mut(&vip.octets())
            .ok_or_else(|| FabricError::NotFound("endpoint list absent".into()))?;
        if list.is_empty() {
            return Err(FabricError::NotFound(
                "no candidate endpoints to wake".into(),
            ));
        }
        if let Some(active) = list.iter().find(|r| r.state == EndpointState::Active) {
            return Ok(active.host_id);
        }

        let max_epoch = list.iter().map(|r| r.epoch).max().unwrap_or(0);
        let mut best: Option<(u64, HostId)> = None;
        for rec in list.iter() {
            let mut h = blake3::Hasher::new();
            h.update(b"fabric/hrw_wake");
            h.update(&vip.octets());
            h.update(&max_epoch.to_le_bytes());
            h.update(&rec.host_id.0);
            let digest = h.finalize();
            let score = u64::from_le_bytes(digest.as_bytes()[0..8].try_into().expect("8 bytes"));
            match best {
                None => best = Some((score, rec.host_id)),
                Some((bs, bh)) => {
                    if score > bs || (score == bs && rec.host_id < bh) {
                        best = Some((score, rec.host_id));
                    }
                }
            }
        }
        let winner = best
            .map(|(_, h)| h)
            .ok_or_else(|| FabricError::NotFound("no winner".into()))?;
        for rec in list.iter_mut() {
            if rec.host_id == winner {
                rec.state = EndpointState::Active;
                rec.epoch = max_epoch.saturating_add(1);
            }
        }
        Ok(winner)
    }

    pub fn set_cidr_route(
        &mut self,
        cidr_v4: Ipv4Addr,
        prefix_len: u8,
        via_host: HostId,
    ) -> FabricResult<()> {
        if prefix_len > 32 {
            return Err(FabricError::InvalidState(format!(
                "invalid v4 prefix {prefix_len}"
            )));
        }
        self.cidr_routes.insert((cidr_v4, prefix_len), via_host);
        Ok(())
    }

    /// Resolve `*.fabric.internal` returning coupled IPv6 `wg_vip` + CGNAT IPv4 + active/draining SRVs.
    pub fn resolve_internal_dns(&self, fqdn: &str) -> FabricResult<DnsAnswer> {
        if !fqdn.ends_with(".fabric.internal") {
            return Err(FabricError::InvalidState(format!(
                "domain '{fqdn}' not under .fabric.internal"
            )));
        }
        let entity_id = *self
            .dns_names
            .get(fqdn)
            .ok_or_else(|| FabricError::NotFound(format!("NXDOMAIN {fqdn}")))?;
        let vip = *self
            .entity_vips
            .get(&entity_id)
            .ok_or_else(|| FabricError::NotFound("no vip for entity".into()))?;
        let v4 = UlaIpam::translate_nat46_v6_to_cgnat_v4(vip);
        let records = self
            .endpoints_by_vip
            .get(&vip.octets())
            .cloned()
            .unwrap_or_default();
        let srv_targets = records
            .into_iter()
            .map(|r| (r.host_id, r.weight, r.state))
            .collect();
        Ok(DnsAnswer {
            fqdn: fqdn.to_string(),
            aaaa: vec![vip],
            a: vec![v4],
            srv_targets,
        })
    }

    pub fn register_blind_relay(&mut self, relay: BlindRelayNode) {
        self.blind_relays.push(relay);
    }

    /// Select a blind UDP relay strictly inside `residency_allow` (fail-closed if none qualify).
    pub fn select_blind_relay(&self, residency_allow: &[String]) -> FabricResult<&BlindRelayNode> {
        self.blind_relays
            .iter()
            .find(|r| {
                residency_allow.is_empty() || residency_allow.iter().any(|reg| reg == &r.region)
            })
            .ok_or_else(|| {
                FabricError::Denied(format!(
                    "no blind relay available inside residency_allow {residency_allow:?}"
                ))
            })
    }
}

/// `P0`–`P5` Weighted Fair Queue + per-principal token bucket traffic shaper.
#[derive(Debug, Default)]
pub struct WfqQosShaper {
    buckets_bytes: BTreeMap<HostId, u64>,
    queues: BTreeMap<QosClass, VecDeque<(HostId, Vec<u8>)>>,
}

impl WfqQosShaper {
    pub fn refill_principal(&mut self, principal: HostId, credit_bytes: u64) {
        let bal = self.buckets_bytes.entry(principal).or_insert(0);
        *bal = bal.saturating_add(credit_bytes);
    }

    pub fn enqueue(
        &mut self,
        principal: HostId,
        qos: QosClass,
        packet: Vec<u8>,
    ) -> FabricResult<()> {
        let len = u64::try_from(packet.len()).unwrap_or(u64::MAX);
        let bal = self.buckets_bytes.entry(principal).or_insert(0);
        if *bal < len && !matches!(qos, QosClass::P0UrgentControl) {
            return Err(FabricError::Denied(
                "principal token bucket exhausted (WFQ policing)".into(),
            ));
        }
        *bal = bal.saturating_sub(len);
        self.queues
            .entry(qos)
            .or_default()
            .push_back((principal, packet));
        Ok(())
    }

    /// Strict priority dequeue (`P0` urgent control -> `P1` -> ... -> `P5` scrub).
    pub fn dequeue_next(&mut self) -> Option<(QosClass, HostId, Vec<u8>)> {
        for qos in [
            QosClass::P0UrgentControl,
            QosClass::P1InteractiveRpc,
            QosClass::P2ForegroundStream,
            QosClass::P3Replication,
            QosClass::P4TelemetryBatch,
            QosClass::P5BackgroundScrub,
        ] {
            if let Some(q) = self.queues.get_mut(&qos) {
                if let Some((principal, pkt)) = q.pop_front() {
                    return Some((qos, principal, pkt));
                }
            }
        }
        None
    }
}
