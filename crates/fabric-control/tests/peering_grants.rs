//! Which `PeeringGrant` authorises a route between two fabrics.

use ed25519_dalek::SigningKey;
use fabric_control::zero_trust::PeeringGrantRegistry;
use fabric_schema::cose::{CoseSignEnvelope, PeeringGrant, PEERING_GRANT_AAD};
use fabric_schema::identity::{FabricId, HostId};
use fabric_traits::FabricResult;

const HERE: FabricId = FabricId([1; 5]);
const THERE: FabricId = FabricId([2; 5]);

fn signer(seed: u8) -> (HostId, SigningKey) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    (HostId(key.verifying_key().to_bytes()), key)
}

fn grant(grant_id: u8, region: &str, expires_at_ms: u64) -> PeeringGrant {
    PeeringGrant {
        grant_id: [grant_id; 16],
        peering_hop: 0,
        issuer_fabric_id: HERE,
        peer_fabric_id: THERE,
        residency_allow: vec![region.into()],
        bilateral_wg_vip: [0; 16],
        expires_at_ms,
    }
}

/// Register `grant` at time zero, signed by the hosts with the seeds `issuer` and `peer`.
fn register(registry: &PeeringGrantRegistry, grant: &PeeringGrant, issuer: u8, peer: u8) -> FabricResult<PeeringGrant> {
    let ((a, a_key), (b, b_key)) = (signer(issuer), signer(peer));
    let payload = minicbor::to_vec(grant).unwrap();
    let envelope =
        CoseSignEnvelope::sign_ed25519_multi(&[(a, &a_key), (b, &b_key)], None, payload, PEERING_GRANT_AAD)
            .unwrap();
    registry.register_grant(&envelope, (a, a_key.verifying_key()), (b, b_key.verifying_key()), 0)
}

#[test]
fn any_valid_grant_of_the_pair_authorises_the_route() {
    let registry = PeeringGrantRegistry::default();
    // The registry holds the grants in the order of their ids, so the valid one comes last.
    register(&registry, &grant(1, "eu-west", 100), 1, 2).unwrap();
    register(&registry, &grant(2, "us-east", 300), 1, 2).unwrap();
    register(&registry, &grant(3, "eu-west", 200), 1, 2).unwrap();

    let route = |region, now_ms| registry.authorize_cross_fabric_route(THERE, HERE, region, 0, now_ms);
    assert_eq!(route("eu-west", 150).unwrap().grant_id, [3; 16]);
    assert!(route("eu-west", 250).is_err());
    assert_eq!(route("us-east", 250).unwrap().grant_id, [2; 16]);
    assert!(route("us-east", 300).is_err());
}

#[test]
fn one_host_cannot_sign_for_both_fabrics() {
    let registry = PeeringGrantRegistry::default();
    assert!(register(&registry, &grant(1, "eu-west", 100), 1, 1).is_err());
}
