#![forbid(unsafe_code)]
//! Which tunnel packets a host admits while a `wg_vip` moves, and under a `PeeringGrant`. The rules for the filter in the kernel have to give the same answers.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use ed25519_dalek::SigningKey;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{CoseSignEnvelope, PeeringGrant};
use fabric_schema::identity::{
    EndpointRecord, EndpointState, EntityId, FabricId, FaultDomainTuple, HostId, MemberId,
};
use fabric_traits::{FabricError, FabricResult, WgVipController};
use overwire::{
    IngressPacket, OverwireController, TunnelAdmitVerdict, IPPROTO_IPV6_ENCAP, PEERING_GRANT_AAD,
    VIP_MOVED_WINDOW_MS,
};
use overwire_common::is_admitted;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FABRIC: FabricId = FabricId([1; 5]);
const LOCAL: HostId = HostId([1; 32]);
const DEPARTING: HostId = HostId([2; 32]);
const BYSTANDER: HostId = HostId([3; 32]);
const THIRD: HostId = HostId([4; 32]);
const VM: EntityId = EntityId([7; 32]);
const MOVED_AT: u64 = 1_000;

struct Bench {
    controller: OverwireController,
    /// Address of the virtual machine.
    vm: Ipv6Addr,
    /// Address of a workload that no peer in these tests owns.
    client: Ipv6Addr,
    now: Cell<u64>,
    /// The fabric of the peers, from whose id their underlay addresses are derived.
    peers_of: Cell<FabricId>,
}

impl Bench {
    /// The virtual machine runs on [`DEPARTING`], and every other host has an endpoint ready for it.
    async fn new() -> FabricResult<Self> {
        let controller = OverwireController::new(FABRIC, LOCAL, "eth0");
        controller.set_boot_time_for_test(Some(BootTime::from_millis(MOVED_AT)));
        let vm = controller.allocate_vip(FABRIC, VM);
        for host in [DEPARTING, BYSTANDER, THIRD] {
            controller.bind_underlay_peer(host, "lan0", "wg-lan0", 1420, 1280)?;
        }
        for (host, state) in [
            (DEPARTING, EndpointState::Active),
            (LOCAL, EndpointState::Dormant),
            (THIRD, EndpointState::Dormant),
        ] {
            let fault_domain = FaultDomainTuple {
                site: "site".into(),
                host: "example-host".into(),
                rack_or_switch: None,
                shared_domain_id: None,
                asn: None,
            };
            controller
                .bind_vip(EndpointRecord {
                    wg_vip: vm.octets(),
                    host_id: host,
                    member_id: MemberId(host.0),
                    weight: 1,
                    state,
                    epoch: 1,
                    fault_domain,
                })
                .await?;
        }
        controller.associate_vip(controller.derive_ula_ip(FABRIC, DEPARTING, "lan0"), vm)?;
        Ok(Self {
            client: controller.allocate_vip(FABRIC, EntityId([8; 32])),
            now: Cell::new(MOVED_AT),
            peers_of: Cell::new(FABRIC),
            controller,
            vm,
        })
    }

    fn ula(&self, host: HostId) -> Ipv6Addr {
        self.controller
            .derive_ula_ip(self.peers_of.get(), host, "lan0")
    }

    /// Makes `peers` hosts of the other fabric `fabric`.
    fn join(&self, peers: &[HostId], fabric: FabricId) -> FabricResult<()> {
        for host in peers {
            self.controller
                .bind_foreign_underlay_peer(fabric, *host, "lan0", "wg-lan0", 1420, 1280)?;
        }
        self.peers_of.set(fabric);
        Ok(())
    }

    fn admit(
        &self,
        outer: HostId,
        src: Ipv6Addr,
        dst: Ipv6Addr,
    ) -> FabricResult<TunnelAdmitVerdict> {
        let packet = IngressPacket {
            ingress_iface: "wg-lan0",
            ip_proto: IPPROTO_IPV6_ENCAP,
            outer_src_ula: self.ula(outer),
            inner_src_wg_vip: src,
            inner_dst_wg_vip: dst,
        };
        let verdict = self.controller.evaluate_ingress(&packet, 0);
        assert_eq!(
            self.kernel_admits(0, outer, src, dst)?,
            verdict.is_ok(),
            "the kernel does not agree with {verdict:?}"
        );
        verdict
    }

    /// What the filter in the kernel does with rules made now, when the wall clock reads `wall`.
    fn kernel_admits(
        &self,
        wall: u64,
        outer: HostId,
        src: Ipv6Addr,
        dst: Ipv6Addr,
    ) -> FabricResult<bool> {
        let rules = self.controller.admission_rules(wall)?;
        Ok(is_admitted(
            self.ula(outer).octets(),
            src.octets(),
            dst.octets(),
            self.now.get() * 1_000_000,
            |key| rules.get(key).copied(),
        ))
    }

    fn at(&self, millis: u64) {
        self.now.set(millis);
        self.controller
            .set_boot_time_for_test(Some(BootTime::from_millis(millis)));
    }

    async fn move_to(&self, host: HostId, epoch: u64) -> FabricResult<()> {
        self.controller.handoff_vip(VM, host, epoch).await?;
        self.controller.notify_vip_moved(VM, self.vm).await
    }
}

#[tokio::test]
async fn only_the_departing_host_may_forward_and_only_to_the_address_that_moved() -> TestResult {
    let bench = Bench::new().await?;
    assert!(bench.admit(DEPARTING, bench.client, bench.vm).is_err());
    bench.move_to(LOCAL, 2).await?;
    assert_eq!(
        bench.admit(DEPARTING, bench.client, bench.vm)?,
        TunnelAdmitVerdict::HairpinVipMoved(LOCAL)
    );
    // Another host says it forwards for the same address.
    assert!(bench.admit(BYSTANDER, bench.client, bench.vm).is_err());
    // The departing host forwards to another address.
    assert!(bench.admit(DEPARTING, bench.client, bench.client).is_err());
    // The address that moved is the source and not the destination.
    assert!(bench.admit(BYSTANDER, bench.vm, bench.client).is_err());
    Ok(())
}

#[tokio::test]
async fn the_window_ends_and_announcing_the_move_again_does_not_extend_it() -> TestResult {
    let bench = Bench::new().await?;
    bench.move_to(LOCAL, 2).await?;
    bench.at(MOVED_AT + VIP_MOVED_WINDOW_MS - 1);
    assert!(bench.admit(DEPARTING, bench.client, bench.vm).is_ok());
    bench.move_to(LOCAL, 2).await?;
    bench.at(MOVED_AT + VIP_MOVED_WINDOW_MS);
    assert!(bench.admit(DEPARTING, bench.client, bench.vm).is_err());
    bench.move_to(LOCAL, 2).await?;
    assert!(bench.admit(DEPARTING, bench.client, bench.vm).is_err());
    Ok(())
}

#[tokio::test]
async fn the_address_moves_with_the_machine() -> TestResult {
    let bench = Bench::new().await?;
    assert_eq!(
        bench.admit(DEPARTING, bench.vm, bench.client)?,
        TunnelAdmitVerdict::DirectSrcMatch
    );
    bench.move_to(THIRD, 2).await?;
    assert_eq!(
        bench.admit(THIRD, bench.vm, bench.client)?,
        TunnelAdmitVerdict::DirectSrcMatch
    );
    assert!(bench.admit(DEPARTING, bench.vm, bench.client).is_err());
    Ok(())
}

#[tokio::test]
async fn a_chain_of_moves_leads_to_the_last_host() -> TestResult {
    let bench = Bench::new().await?;
    bench.move_to(THIRD, 2).await?;
    bench.move_to(LOCAL, 3).await?;
    for host in [DEPARTING, THIRD] {
        assert_eq!(
            bench.admit(host, bench.client, bench.vm)?,
            TunnelAdmitVerdict::HairpinVipMoved(LOCAL)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_late_or_unfounded_move_is_refused() -> TestResult {
    let bench = Bench::new().await?;
    let unannounced = bench.controller.notify_vip_moved(VM, bench.vm).await;
    assert!(
        matches!(unannounced, Err(FabricError::NotFound(_))),
        "{unannounced:?}"
    );
    let nowhere = bench.controller.handoff_vip(VM, BYSTANDER, 2).await;
    assert!(
        matches!(nowhere, Err(FabricError::NotFound(_))),
        "{nowhere:?}"
    );
    bench.move_to(LOCAL, 5).await?;
    for (host, epoch) in [(THIRD, 4), (THIRD, 5), (LOCAL, 4)] {
        let late = bench.controller.handoff_vip(VM, host, epoch).await;
        assert!(
            matches!(late, Err(FabricError::InvalidState(_))),
            "{epoch}: {late:?}"
        );
    }
    let other = bench.controller.notify_vip_moved(VM, bench.client).await;
    assert!(matches!(other, Err(FabricError::Denied(_))), "{other:?}");
    Ok(())
}

#[tokio::test]
async fn one_host_may_own_many_addresses() -> TestResult {
    let bench = Bench::new().await?;
    let ula = bench.ula(DEPARTING);
    bench.controller.associate_vip(ula, bench.client)?;
    for src in [bench.vm, bench.client] {
        assert_eq!(
            bench.admit(DEPARTING, src, bench.vm)?,
            TunnelAdmitVerdict::DirectSrcMatch
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_peering_grant_admits_only_the_hosts_that_signed_it() -> TestResult {
    let bench = Bench::new().await?;
    let keys = [
        (LOCAL, SigningKey::from_bytes(&[7; 32])),
        (THIRD, SigningKey::from_bytes(&[8; 32])),
    ];
    let verifying: BTreeMap<_, _> = keys
        .iter()
        .map(|(host, key)| (*host, key.verifying_key()))
        .collect();
    let peer_fabric = FabricId([2; 5]);
    bench.join(&[THIRD, BYSTANDER], peer_fabric)?;
    let service = bench
        .controller
        .allocate_vip(peer_fabric, EntityId([9; 32]));
    let grant = PeeringGrant {
        grant_id: [3; 16],
        peering_hop: 0,
        issuer_fabric_id: FABRIC,
        peer_fabric_id: peer_fabric,
        residency_allow: vec!["region".into()],
        bilateral_wg_vip: service.octets(),
        expires_at_ms: 100_000,
    };
    let signers = [(LOCAL, &keys[0].1), (THIRD, &keys[1].1)];
    let envelope = CoseSignEnvelope::sign_ed25519_multi(
        &signers,
        Some("application/fabric-peering-grant+cbor"),
        minicbor::to_vec(&grant)?,
        PEERING_GRANT_AAD,
    )?;
    bench
        .controller
        .install_peering_grant(&envelope, &verifying, &[LOCAL, THIRD], 0)?;
    assert_eq!(
        bench.admit(THIRD, service, bench.vm)?,
        TunnelAdmitVerdict::PeeringGrantAccepted(peer_fabric)
    );
    assert!(bench.admit(BYSTANDER, service, bench.vm).is_err());

    // The grant ends by the wall clock, and the kernel looks at the boot clock.
    let rules = bench.controller.admission_rules(40_000)?;
    let ends_at = (MOVED_AT + 60_000) * 1_000_000;
    let ula = bench.ula(THIRD).octets();
    for (now_ns, expected) in [(ends_at - 1, true), (ends_at, false)] {
        let (src, dst) = (service.octets(), bench.vm.octets());
        assert_eq!(
            is_admitted(ula, src, dst, now_ns, |key| rules.get(key).copied()),
            expected
        );
    }
    assert!(!bench.kernel_admits(100_000, THIRD, service, bench.vm)?);
    Ok(())
}

#[tokio::test]
async fn rules_made_during_a_window_end_with_it() -> TestResult {
    let bench = Bench::new().await?;
    bench.move_to(LOCAL, 2).await?;
    let rules = bench.controller.admission_rules(0)?;
    let ula = bench.ula(DEPARTING).octets();
    let ends_at = (MOVED_AT + VIP_MOVED_WINDOW_MS) * 1_000_000;
    for (now_ns, expected) in [(ends_at - 1, true), (ends_at, false)] {
        let (src, dst) = (bench.client.octets(), bench.vm.octets());
        assert_eq!(
            is_admitted(ula, src, dst, now_ns, |key| rules.get(key).copied()),
            expected
        );
    }
    Ok(())
}
