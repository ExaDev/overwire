//! Spike S5 verification suite for `overwire`:
//! - 1:1 `peer_underlay_ula/128` & MTU enforcement (`wg_mtu >= 1320`, `inner_mtu >= 1280`)
//! - `ip6tnl external` (`encaplimit none`, proto-41 drop on non-`wg-*`, `VIP-Moved`, `PeeringGrant` anti-spoof)
//! - `MPTCP_PM_TYPE_USERSPACE` (`-EEXIST` guard + Thunderbolt unplug `0 ms` drain)
//! - Out-of-band `PSK_*` rotation + `CLOCK_BOOTTIME` watchdog (`5 s` retry / `15 s` `PSK_RESYNC_REQ`)
//! - `.fabric.internal` DNS + NAT46/NAT64 + `HRW(wg_vip, epoch)` dormant wake + `residency_allow` blind relays + `P0–P5` WFQ QoS

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{CoseSignEnvelope, PeeringGrant};
use fabric_schema::identity::{
    EndpointRecord, EndpointState, EntityId, FabricId, FaultDomainTuple, HostId, MemberId,
};
use fabric_traits::{FabricError, PskProposal, QosClass, WgVipController};
use overwire::{
    BlindRelayNode, IngressPacket, Ip6TnlExternalConfig, OverwireController, PskWatchdogAction,
    TunnelAdmitVerdict, UlaIpam, IPPROTO_IPV6_ENCAP, PEERING_GRANT_AAD,
};

fn host(byte: u8) -> HostId {
    HostId([byte; 32])
}

fn fabric(byte: u8) -> FabricId {
    FabricId([byte; 5])
}

fn entity(byte: u8) -> EntityId {
    EntityId([byte; 32])
}

fn fault_domain(host_name: &str) -> FaultDomainTuple {
    FaultDomainTuple {
        site: "lon-dc1".into(),
        host: host_name.into(),
        rack_or_switch: Some("tor-1".into()),
        shared_domain_id: None,
        asn: Some(64512),
    }
}

fn packet(
    ingress_iface: &str,
    outer_src_ula: Ipv6Addr,
    inner_src_wg_vip: Ipv6Addr,
    inner_dst_wg_vip: Ipv6Addr,
) -> IngressPacket<'_> {
    IngressPacket {
        ingress_iface,
        ip_proto: IPPROTO_IPV6_ENCAP,
        outer_src_ula,
        inner_src_wg_vip,
        inner_dst_wg_vip,
    }
}

#[tokio::test]
async fn spike_s5_ula_ipam_mtu_and_ip6tnl_admission() {
    let fab_a = fabric(0x11);
    let fab_b = fabric(0x22);
    let h_a = host(0x01);
    let h_b = host(0x02);
    let e_a = entity(0xAA);
    let e_b = entity(0xBB);

    let ctrl = OverwireController::new(fab_a, h_a, "eth0");

    // 1. Validate ip6tnl external config requires encaplimit_none + proper MTUs.
    assert!(Ip6TnlExternalConfig {
        iface_name: "ip6tnl-fab".into(),
        encaplimit_none: false,
        wg_mtu: 1420,
        inner_mtu: 1280,
    }
    .validate()
    .is_err());
    assert!(Ip6TnlExternalConfig {
        iface_name: "ip6tnl-fab".into(),
        encaplimit_none: true,
        wg_mtu: 1420,
        inner_mtu: 1280,
    }
    .validate()
    .is_ok());

    // 2. Bind strict 1:1 wg-* underlay peer and reject non-wg-* / low-MTU bindings.
    assert!(matches!(
        ctrl.bind_underlay_peer(h_b, "lan0", "eth0", 1420, 1280),
        Err(FabricError::InvalidState(_))
    ));
    assert!(matches!(
        ctrl.bind_underlay_peer(h_b, "lan0", "wg-lan0", 1280, 1240),
        Err(FabricError::InvalidState(_))
    ));

    let peer = ctrl
        .bind_underlay_peer(h_b, "lan0", "wg-lan0", 1420, 1280)
        .expect("bind valid 1:1 wg-lan0 peer");
    assert_eq!(peer.prefix_len, 128);
    assert_eq!(
        peer.peer_underlay_ula,
        ctrl.derive_ula_ip(fab_a, h_b, "lan0")
    );

    // Associate remote underlay ULA -> remote entity wg_vip.
    let vip_b = ctrl.allocate_vip(fab_a, e_b);
    let vip_a = ctrl.allocate_vip(fab_a, e_a);
    ctrl.associate_vip(peer.peer_underlay_ula, vip_b).unwrap();

    // 3. Drop raw proto-41 off physical eth0.
    assert!(matches!(
        ctrl.evaluate_ingress(&packet("eth0", peer.peer_underlay_ula, vip_b, vip_a), 1_000),
        Err(FabricError::Denied(_))
    ));

    // 4. Admit valid inner wg_vip over wg-lan0.
    assert_eq!(
        ctrl.evaluate_ingress(
            &packet("wg-lan0", peer.peer_underlay_ula, vip_b, vip_a),
            1_000
        )
        .unwrap(),
        TunnelAdmitVerdict::DirectSrcMatch
    );

    // 5. Reject unauthenticated spoofed inner wg_vip until VIP-Moved or PeeringGrant exists.
    assert!(matches!(
        ctrl.evaluate_ingress(
            &packet("wg-lan0", peer.peer_underlay_ula, vip_a, vip_a),
            1_000
        ),
        Err(FabricError::Denied(_))
    ));

    // 6. Bilateral COSE_Sign PeeringGrant (`peering_hop = 0`) + same-fabric spoof rejection.
    let sk_a = SigningKey::from_bytes(&[7u8; 32]);
    let sk_b = SigningKey::from_bytes(&[8u8; 32]);
    let mut keys: BTreeMap<HostId, VerifyingKey> = BTreeMap::new();
    keys.insert(h_a, sk_a.verifying_key());
    keys.insert(h_b, sk_b.verifying_key());

    let peer_fab_vip = ctrl.allocate_vip(fab_b, e_b);
    let sign_grant = |grant: &PeeringGrant| -> CoseSignEnvelope {
        let payload = minicbor::to_vec(grant).unwrap();
        CoseSignEnvelope::sign_ed25519_multi(
            &[(h_a, &sk_a), (h_b, &sk_b)],
            Some("application/fabric-peering-grant+cbor"),
            payload,
            PEERING_GRANT_AAD,
        )
        .unwrap()
    };

    // Reject same-fabric_id spoofing attack even if cryptographically signed.
    let spoof_grant = PeeringGrant {
        grant_id: [1u8; 16],
        peering_hop: 0,
        issuer_fabric_id: fab_a,
        peer_fabric_id: fab_a,
        residency_allow: vec!["uk-lon".into()],
        bilateral_wg_vip: peer_fab_vip.octets(),
        expires_at_ms: 100_000,
    };
    let spoof_env = sign_grant(&spoof_grant);
    assert!(matches!(
        ctrl.install_peering_grant(&spoof_env, &keys, &[h_a, h_b], 1_000),
        Err(FabricError::Denied(_))
    ));

    // Reject transitive hop > 0.
    let hop_grant = PeeringGrant {
        grant_id: [2u8; 16],
        peering_hop: 1,
        issuer_fabric_id: fab_a,
        peer_fabric_id: fab_b,
        residency_allow: vec!["uk-lon".into()],
        bilateral_wg_vip: peer_fab_vip.octets(),
        expires_at_ms: 100_000,
    };
    let hop_env = sign_grant(&hop_grant);
    assert!(ctrl
        .install_peering_grant(&hop_env, &keys, &[h_a, h_b], 1_000)
        .is_err());

    // Valid bilateral grant accepted & opens tunnel admission for `peer_fab_vip`.
    let valid_grant = PeeringGrant {
        grant_id: [3u8; 16],
        peering_hop: 0,
        issuer_fabric_id: fab_a,
        peer_fabric_id: fab_b,
        residency_allow: vec!["uk-lon".into()],
        bilateral_wg_vip: peer_fab_vip.octets(),
        expires_at_ms: 100_000,
    };
    let valid_env = sign_grant(&valid_grant);
    ctrl.install_peering_grant(&valid_env, &keys, &[h_a, h_b], 1_000)
        .unwrap();
    let peer = ctrl
        .bind_foreign_underlay_peer(fab_b, h_b, "lan0", "wg-lan0", 1420, 1280)
        .unwrap();
    assert_eq!(
        ctrl.evaluate_ingress(
            &packet("wg-lan0", peer.peer_underlay_ula, peer_fab_vip, vip_a),
            5_000
        )
        .unwrap(),
        TunnelAdmitVerdict::PeeringGrantAccepted(fab_b)
    );
    // Expired grant rejected cleanly.
    assert!(ctrl
        .evaluate_ingress(
            &packet("wg-lan0", peer.peer_underlay_ula, peer_fab_vip, vip_a),
            100_000
        )
        .is_err());
}

#[test]
fn spike_s5_mptcp_thunderbolt_pull_0ms_drain_and_eexist_guard() {
    let ctrl = OverwireController::new(fabric(1), host(1), "eth0");
    let ula_tb: Ipv6Addr = "fd00:10::1".parse().unwrap();
    let ula_lan: Ipv6Addr = "fd00:10::2".parse().unwrap();

    let id_tb = ctrl.add_mptcp_path("tb0", ula_tb, false).unwrap();
    let id_lan = ctrl.add_mptcp_path("lan0", ula_lan, true).unwrap();
    assert_ne!(id_tb, id_lan);

    // Duplicate ULA under a distinct path triggers `-EEXIST` guard cleanly.
    assert!(matches!(
        ctrl.add_mptcp_path("tb1-dup", ula_tb, true),
        Err(FabricError::AlreadyExists(_))
    ));

    // Thunderbolt unplug triggers instant 0 ms drain and promotes `lan0`.
    let promoted = ctrl.pull_underlay_0ms_drain("tb0").unwrap();
    assert_eq!(promoted, vec![id_lan]);
}

#[tokio::test]
async fn spike_s5_oob_psk_rotation_and_clock_boottime_watchdog() {
    let h_small = host(0x01);
    let h_large = host(0xFF);
    let ctrl_small = OverwireController::new(fabric(1), h_small, "eth0");
    let ctrl_large = OverwireController::new(fabric(1), h_large, "eth0");

    let prop = PskProposal {
        peer_id: h_large,
        boot_nonce: [0x5A; 16],
        psk_epoch: 1,
        initiator_host_id: h_small,
    };

    // 1. Over-tunnel wg-* must fail (deadlock prevention invariant).
    assert!(matches!(
        ctrl_small.propose_psk_on("wg-lan0", prop.clone(), BootTime::from_millis(1_000)),
        Err(FabricError::InvalidState(_))
    ));

    // 2. Larger node_id acting as initiator is rejected (asymmetric node_id_A < node_id_B rule).
    let rev_prop = PskProposal {
        peer_id: h_small,
        boot_nonce: [0x5A; 16],
        psk_epoch: 1,
        initiator_host_id: h_large,
    };
    assert!(matches!(
        ctrl_large.propose_psk_on("eth0", rev_prop, BootTime::from_millis(1_000)),
        Err(FabricError::Denied(_))
    ));

    // 3. Propose via WgVipController at CLOCK_BOOTTIME 1_000 ms.
    ctrl_small.set_boot_time_for_test(Some(BootTime::from_millis(1_000)));
    ctrl_small.propose_psk(prop.clone()).await.unwrap();

    // At +4_999 ms -> no watchdog action yet.
    assert!(ctrl_small
        .poll_psk_watchdog(BootTime::from_millis(5_999))
        .unwrap()
        .is_empty());

    // At +5_000 ms -> RetryProposal.
    assert_eq!(
        ctrl_small
            .poll_psk_watchdog(BootTime::from_millis(6_000))
            .unwrap(),
        vec![PskWatchdogAction::RetryProposal {
            peer_id: h_large,
            psk_epoch: 1,
        }]
    );

    // Traffic from 6_000 ms on that never gets a handshake -> EmitPskResyncReq 15_000 ms later.
    ctrl_small.observe_last_handshake(h_large, None).unwrap();
    for sent in [6_000, 13_000, 20_000] {
        ctrl_small.set_boot_time_for_test(Some(BootTime::from_millis(sent)));
        ctrl_small.record_tunnel_demand(h_large).unwrap();
    }
    assert_eq!(
        ctrl_small
            .poll_psk_watchdog(BootTime::from_millis(21_000))
            .unwrap(),
        vec![
            PskWatchdogAction::RetryProposal {
                peer_id: h_large,
                psk_epoch: 1,
            },
            PskWatchdogAction::EmitPskResyncReq {
                peer_id: h_large,
                psk_epoch: 1,
            }
        ]
    );

    // OOB ack ends the retries, and a handshake the resyncs.
    ctrl_small.ack_psk(h_large, [0x5A; 16], 1).await.unwrap();
    ctrl_small
        .observe_last_handshake(h_large, Some(std::time::SystemTime::now()))
        .unwrap();
    assert!(ctrl_small
        .poll_psk_watchdog(BootTime::from_millis(36_000))
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn spike_s5_dns_nat46_hrw_wake_residency_relay_and_qos() {
    let fab = fabric(0x33);
    let h1 = host(0x10);
    let h2 = host(0x20);
    let svc = entity(0x55);

    let ctrl = OverwireController::new(fab, h1, "eth0");
    let vip = ctrl.allocate_vip(fab, svc);
    let cgnat_v4 = UlaIpam::translate_nat46_v6_to_cgnat_v4(vip);
    assert_eq!(cgnat_v4.octets()[0], 100);
    assert!(cgnat_v4.octets()[1] >= 64 && cgnat_v4.octets()[1] < 128);

    let nat64 = UlaIpam::translate_v4_to_nat64_v6(Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(nat64.segments()[0], 0x0064);
    assert_eq!(nat64.segments()[1], 0xff9b);

    ctrl.bind_named_endpoint(
        Some("api.prod.fabric.internal"),
        EndpointRecord {
            wg_vip: vip.octets(),
            host_id: h1,
            member_id: MemberId([1u8; 32]),
            state: EndpointState::Dormant,
            epoch: 3,
            weight: 100,
            fault_domain: fault_domain("host-1"),
        },
        svc,
    )
    .unwrap();
    ctrl.bind_named_endpoint(
        Some("api.prod.fabric.internal"),
        EndpointRecord {
            wg_vip: vip.octets(),
            host_id: h2,
            member_id: MemberId([2u8; 32]),
            state: EndpointState::Dormant,
            epoch: 3,
            weight: 100,
            fault_domain: fault_domain("host-2"),
        },
        svc,
    )
    .unwrap();

    // DNS rejects outside .fabric.internal and returns coupled AAAA + A + SRV inside it.
    assert!(ctrl.resolve_internal_dns("example.com").is_err());
    let dns = ctrl
        .resolve_internal_dns("api.prod.fabric.internal")
        .unwrap();
    assert_eq!(dns.aaaa, vec![vip]);
    assert_eq!(dns.a, vec![cgnat_v4]);
    assert_eq!(dns.srv_targets.len(), 2);

    // HRW dormant wake deterministically activates one host & idempotently returns it on re-calls.
    let woken1 = ctrl.hrw_wake_dormant(svc).await.unwrap();
    let woken2 = ctrl.hrw_wake_dormant(svc).await.unwrap();
    assert_eq!(woken1, woken2);

    let target_host = if woken1 == h1 { h2 } else { h1 };
    ctrl.handoff_vip(svc, target_host, 5).await.unwrap();
    assert_eq!(ctrl.hrw_wake_dormant(svc).await.unwrap(), target_host);

    // Stable external CIDR egress route binding.
    ctrl.set_cidr_route(Ipv4Addr::new(198, 51, 100, 0), 24, h1)
        .await
        .unwrap();
    assert!(ctrl
        .set_cidr_route(Ipv4Addr::new(198, 51, 100, 0), 33, h1)
        .await
        .is_err());

    // Blind relay residency_allow fail-closed check.
    ctrl.register_blind_relay(BlindRelayNode {
        relay_id: host(0x90),
        region: "us-east".into(),
        endpoint_addr: "198.51.100.1:443".into(),
    })
    .unwrap();
    assert!(matches!(
        ctrl.select_blind_relay(&["eu-west".into()]),
        Err(FabricError::Denied(_))
    ));
    assert_eq!(
        ctrl.select_blind_relay(&["eu-west".into(), "us-east".into()])
            .unwrap()
            .region,
        "us-east"
    );

    // P0–P5 WFQ priority & token-bucket policing.
    ctrl.refill_qos_principal(h1, 100).unwrap();
    ctrl.enqueue_qos(h1, QosClass::P5BackgroundScrub, vec![1; 50])
        .unwrap();
    // P1 exceeds remaining 50 bytes -> policed!
    assert!(matches!(
        ctrl.enqueue_qos(h1, QosClass::P1InteractiveRpc, vec![2; 60]),
        Err(FabricError::Denied(_))
    ));
    // P0 bypasses token bucket starvation to keep heartbeats alive!
    ctrl.enqueue_qos(h1, QosClass::P0UrgentControl, vec![9; 20])
        .unwrap();

    let (cls1, _, _) = ctrl.dequeue_qos().unwrap().unwrap();
    let (cls2, _, _) = ctrl.dequeue_qos().unwrap().unwrap();
    assert_eq!(cls1, QosClass::P0UrgentControl);
    assert_eq!(cls2, QosClass::P5BackgroundScrub);
    assert!(ctrl.dequeue_qos().unwrap().is_none());
}
