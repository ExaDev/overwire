//! One signed `PeeringGrant` opens the tunnel and the route of the control plane alike.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_control::zero_trust::PeeringGrantRegistry;
use fabric_schema::cose::{CoseSignEnvelope, PeeringGrant};
use fabric_schema::identity::{FabricId, HostId};
use fabric_traits::{FabricError, FabricResult};
use overwire::{OverwireController, PEERING_GRANT_AAD};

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

fn signed(signers: &[&Signer], aad: &[u8]) -> CoseSignEnvelope {
    let grant = PeeringGrant {
        grant_id: [3; 16],
        peering_hop: 0,
        issuer_fabric_id: HERE,
        peer_fabric_id: THERE,
        residency_allow: vec!["region".into()],
        bilateral_wg_vip: Ipv6Addr::LOCALHOST.octets(),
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
