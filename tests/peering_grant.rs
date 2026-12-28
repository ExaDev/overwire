//! One signed `PeeringGrant` opens the tunnel and the route of the control plane alike.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_control::zero_trust::PeeringGrantRegistry;
use fabric_schema::cose::{CoseSignEnvelope, PeeringGrant};
use fabric_schema::identity::{derive_wg_vip, EntityId, FabricId, HostId};
use fabric_traits::{FabricError, FabricResult, WgVipController};
use overwire::{
    IngressPacket, OverwireController, TunnelAdmitVerdict, IPPROTO_IPV6_ENCAP, PEERING_GRANT_AAD,
};

const HERE: FabricId = FabricId([1; 5]);
const THERE: FabricId = FabricId([2; 5]);

struct Signer {
    host: HostId,
    key: SigningKey,
}

impl Signer {
    fn new(seed: u8) -> Self {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let host = HostId(key.verifying_key().to_bytes());
        Self { host, key }
    }

    fn party(&self) -> (HostId, VerifyingKey) {
        (self.host, self.key.verifying_key())
    }
}

fn vip(fabric: FabricId) -> Ipv6Addr {
    derive_wg_vip(fabric, &EntityId([9; 32]))
}

fn signed(signers: &[&Signer], aad: &[u8]) -> CoseSignEnvelope {
    signed_for(vip(HERE), signers, aad)
}

fn signed_for(wg_vip: Ipv6Addr, signers: &[&Signer], aad: &[u8]) -> CoseSignEnvelope {
    let grant = PeeringGrant {
        grant_id: [3; 16],
        peering_hop: 0,
        issuer_fabric_id: HERE,
        peer_fabric_id: THERE,
        residency_allow: vec!["region".into()],
        bilateral_wg_vip: wg_vip.octets(),
        expires_at_ms: 100,
    };
    let signers: Vec<_> = signers
        .iter()
        .map(|signer| (signer.host, &signer.key))
        .collect();
    let payload = minicbor::to_vec(&grant).unwrap();
    CoseSignEnvelope::sign_ed25519_multi(&signers, None, payload, aad).unwrap()
}

fn install(envelope: &CoseSignEnvelope, signers: &[&Signer]) -> FabricResult<PeeringGrant> {
    let keys: BTreeMap<_, _> = signers.iter().map(|signer| signer.party()).collect();
    let hosts: Vec<_> = signers.iter().map(|signer| signer.host).collect();
    OverwireController::new(HERE, signers[0].host, "eth0")
        .install_peering_grant(envelope, &keys, &hosts, 0)
}

#[test]
fn the_control_plane_and_the_tunnel_take_the_same_envelope() {
    let (here, there) = (Signer::new(1), Signer::new(2));
    let register = |envelope: &CoseSignEnvelope| {
        PeeringGrantRegistry::default().register_grant(envelope, here.party(), there.party(), 0)
    };
    let grant = signed(&[&here, &there], PEERING_GRANT_AAD);
    assert_eq!(
        install(&grant, &[&here, &there]).unwrap(),
        register(&grant).unwrap()
    );

    let of_another_context = signed(&[&here, &there], b"fabric/another-context");
    assert!(install(&of_another_context, &[&here, &there]).is_err());
    assert!(register(&of_another_context).is_err());
}

#[test]
fn a_grant_needs_a_signer_of_each_fabric() {
    let (here, there) = (Signer::new(1), Signer::new(2));
    let of_one = signed(&[&here], PEERING_GRANT_AAD);
    let of_both = signed(&[&here, &there], PEERING_GRANT_AAD);
    for (envelope, signers) in [
        (&of_one, vec![&here]),
        (&of_one, vec![&here, &here]),
        (&of_one, vec![&here, &there]),
        (&of_both, vec![&here]),
    ] {
        let refused = install(envelope, &signers);
        assert!(
            matches!(refused, Err(FabricError::Denied(_))),
            "{refused:?}"
        );
    }
    install(&of_both, &[&here, &there]).unwrap();
}

/// What a host of [`HERE`] decides about packets from `sender`, a host of the fabric `of`, once it has a grant for `wg_vip`.
fn verdict(of: FabricId, wg_vip: Ipv6Addr) -> Option<TunnelAdmitVerdict> {
    let (here, there) = (Signer::new(1), Signer::new(2));
    let controller = OverwireController::new(HERE, here.host, "eth0");
    controller
        .bind_foreign_underlay_peer(of, there.host, "lan0", "wg-lan0", 1420, 1280)
        .unwrap();
    let envelope = signed_for(wg_vip, &[&here, &there], PEERING_GRANT_AAD);
    let keys = BTreeMap::from([here.party(), there.party()]);
    controller
        .install_peering_grant(&envelope, &keys, &[here.host, there.host], 0)
        .unwrap();
    let outer_src_ula = controller.derive_ula_ip(of, there.host, "lan0");
    let packet = IngressPacket {
        ingress_iface: "wg-lan0",
        ip_proto: IPPROTO_IPV6_ENCAP,
        outer_src_ula,
        inner_src_wg_vip: wg_vip,
        inner_dst_wg_vip: derive_wg_vip(HERE, &EntityId([8; 32])),
    };
    let verdict = controller.evaluate_ingress(&packet, 0).ok();
    let in_the_kernel = controller
        .admission_rules(0)
        .unwrap()
        .keys()
        .any(|rule| rule.outer == outer_src_ula.octets() && rule.inner == wg_vip.octets());
    assert_eq!(in_the_kernel, verdict.is_some());
    verdict
}

#[test]
fn a_granted_address_is_only_sent_from_by_the_fabric_that_it_belongs_to() {
    assert_eq!(
        verdict(THERE, vip(THERE)),
        Some(TunnelAdmitVerdict::PeeringGrantAccepted(THERE))
    );
    // The other fabric may send to an address of this one, and never from it.
    assert_eq!(verdict(THERE, vip(HERE)), None);
    // A host of this fabric signed too, and does not speak for the other.
    assert_eq!(verdict(HERE, vip(THERE)), None);
}

#[test]
fn a_grant_for_an_address_of_neither_fabric_is_refused() {
    let (here, there) = (Signer::new(1), Signer::new(2));
    for stranger in [vip(FabricId([5; 5])), Ipv6Addr::LOCALHOST] {
        let envelope = signed_for(stranger, &[&here, &there], PEERING_GRANT_AAD);
        let refused = install(&envelope, &[&here, &there]);
        assert!(
            matches!(refused, Err(FabricError::Denied(_))),
            "{refused:?}"
        );
    }
}

#[test]
fn a_withdrawn_grant_admits_nothing_before_it_expires() {
    let (here, there) = (Signer::new(1), Signer::new(2));
    let controller = OverwireController::new(HERE, here.host, "eth0");
    controller
        .bind_foreign_underlay_peer(THERE, there.host, "lan0", "wg-lan0", 1420, 1280)
        .unwrap();
    let envelope = signed_for(vip(THERE), &[&here, &there], PEERING_GRANT_AAD);
    let keys = BTreeMap::from([here.party(), there.party()]);
    let grant = controller
        .install_peering_grant(&envelope, &keys, &[here.host, there.host], 0)
        .unwrap();
    let admits = || {
        let rules = controller.admission_rules(0).unwrap();
        rules.keys().any(|rule| rule.inner == vip(THERE).octets())
    };
    assert!(admits());
    assert!(controller.remove_peering_grant(grant.grant_id).unwrap());
    assert!(!admits());
    assert!(!controller.remove_peering_grant(grant.grant_id).unwrap());
}
