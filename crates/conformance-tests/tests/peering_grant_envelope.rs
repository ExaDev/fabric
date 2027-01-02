//! One signed `PeeringGrant` counts in the tunnel of overwire, for the routes of the control plane and in the ledger, or in none of them. Each of the three reads the envelope with its own code, and overwire is pinned apart from the others.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_control::zero_trust::PeeringGrantRegistry;
use fabric_ledger::{FabricLedger, LedgerPolicy};
use fabric_schema::cose::{CoseSignEnvelope, PEERING_GRANT_AAD, PeeringGrant};
use fabric_schema::identity::{EntityId, FabricId, HostId, derive_wg_vip};
use fabric_traits::WgVipController;
use overwire::{IPPROTO_IPV6_ENCAP, IngressPacket, OverwireController, TunnelAdmitVerdict};

const HERE: FabricId = FabricId([1; 5]);
const THERE: FabricId = FabricId([2; 5]);
const NOW_MS: u64 = 1_000;
const ENDS_AT_MS: u64 = 2_000;
const UNDERLAY: &str = "lan0";
const TUNNEL: &str = "wg-lan0";

struct Host(SigningKey);

impl Host {
    fn new(seed: u8) -> Self {
        Self(SigningKey::from_bytes(&[seed; 32]))
    }

    fn id(&self) -> HostId {
        HostId(self.0.verifying_key().to_bytes())
    }

    fn party(&self) -> (HostId, VerifyingKey) {
        (self.id(), self.0.verifying_key())
    }
}

fn address(fabric: FabricId) -> Ipv6Addr {
    derive_wg_vip(fabric, &EntityId([9; 32]))
}

/// Lets a microVM of [`THERE`] send to this fabric.
fn grant() -> PeeringGrant {
    PeeringGrant {
        grant_id: [3; 16],
        peering_hop: 0,
        issuer_fabric_id: THERE,
        peer_fabric_id: HERE,
        residency_allow: vec![],
        bilateral_wg_vip: address(THERE).octets(),
        expires_at_ms: ENDS_AT_MS,
    }
}

fn signed(grant: &PeeringGrant, signers: &[&Host], aad: &[u8]) -> CoseSignEnvelope {
    let signers: Vec<_> = signers.iter().map(|host| (host.id(), &host.0)).collect();
    CoseSignEnvelope::sign_ed25519_multi(&signers, None, minicbor::to_vec(grant).unwrap(), aad).unwrap()
}

/// A host of [`HERE`] with a tunnel to a host of [`THERE`].
struct Site {
    here: Host,
    there: Host,
    overlay: OverwireController,
    routes: PeeringGrantRegistry,
    ledger: FabricLedger,
}

impl Site {
    fn new() -> Self {
        let [here, there] = [1, 2].map(Host::new);
        let overlay = OverwireController::new(HERE, here.id(), "eth0");
        overlay.bind_foreign_underlay_peer(THERE, there.id(), UNDERLAY, TUNNEL, 1420, 1280).unwrap();
        let ledger = FabricLedger::new(LedgerPolicy::default());
        Self { here, there, overlay, routes: PeeringGrantRegistry::default(), ledger }
    }

    /// Whether the tunnel, the routes and the ledger take `envelope`, in this order.
    fn offer(&self, envelope: &CoseSignEnvelope) -> [bool; 3] {
        let [issuer, peer] = [self.there.party(), self.here.party()];
        let keys = BTreeMap::from([issuer, peer]);
        [
            self.overlay.install_peering_grant(envelope, &keys, &[issuer.0, peer.0], NOW_MS).is_ok(),
            self.routes.register_grant(envelope, issuer, peer, NOW_MS).is_ok(),
            self.ledger.register_peering_grant(envelope, issuer, peer, HERE, NOW_MS).is_ok(),
        ]
    }

    fn tunnel_admits(&self, now_ms: u64) -> bool {
        let packet = IngressPacket {
            ingress_iface: TUNNEL,
            ip_proto: IPPROTO_IPV6_ENCAP,
            outer_src_ula: self.overlay.derive_ula_ip(THERE, self.there.id(), UNDERLAY),
            inner_src_wg_vip: address(THERE),
            inner_dst_wg_vip: address(HERE),
        };
        matches!(self.overlay.evaluate_ingress(&packet, now_ms), Ok(TunnelAdmitVerdict::PeeringGrantAccepted(THERE)))
    }

    fn route_is_open(&self, now_ms: u64) -> bool {
        self.routes.authorize_cross_fabric_route(THERE, HERE, "region", 0, now_ms).is_ok()
    }
}

#[test]
fn a_grant_that_one_part_takes_counts_in_all_of_them() {
    let site = Site::new();
    assert!(!site.tunnel_admits(NOW_MS) && !site.route_is_open(NOW_MS));

    assert_eq!(site.offer(&signed(&grant(), &[&site.there, &site.here], PEERING_GRANT_AAD)), [true; 3]);
    assert!(site.tunnel_admits(NOW_MS) && site.route_is_open(NOW_MS));

    assert!(!site.tunnel_admits(ENDS_AT_MS) && !site.route_is_open(ENDS_AT_MS));
}

#[test]
fn a_grant_that_one_part_refuses_counts_in_none_of_them() {
    let site = Site::new();
    let both = [&site.there, &site.here];
    let another_host = Host::new(3);
    let refused = [
        ("signed by the other fabric alone", grant(), &both[..1], PEERING_GRANT_AAD),
        ("signed by this fabric alone", grant(), &both[1..], PEERING_GRANT_AAD),
        ("signed by a host that speaks for no side", grant(), &[&site.there, &another_host][..], PEERING_GRANT_AAD),
        ("signed for another purpose", grant(), &both[..], b"fabric/another-purpose".as_slice()),
        ("over a second hop", PeeringGrant { peering_hop: 1, ..grant() }, &both[..], PEERING_GRANT_AAD),
        ("over already", PeeringGrant { expires_at_ms: NOW_MS, ..grant() }, &both[..], PEERING_GRANT_AAD),
        ("of one fabric with itself", PeeringGrant { peer_fabric_id: THERE, ..grant() }, &both[..], PEERING_GRANT_AAD),
    ];
    for (case, grant, signers, aad) in refused {
        assert_eq!(site.offer(&signed(&grant, signers, aad)), [false; 3], "{case}");
        assert!(!site.tunnel_admits(NOW_MS) && !site.route_is_open(NOW_MS), "{case}");
    }
}
