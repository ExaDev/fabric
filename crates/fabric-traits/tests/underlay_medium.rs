//! Underlay descriptors are ranked and recognised by physical medium alone.

use std::net::IpAddr;

use fabric_schema::resources::PairwiseLinkTier;
use fabric_traits::{TransitRoute, UnderlayMedium, UnderlayPath};

const MEDIA: [(UnderlayMedium, PairwiseLinkTier, bool); 5] = [
    (UnderlayMedium::Thunderbolt, PairwiseLinkTier::ThunderboltUsb4, true),
    (UnderlayMedium::UsbNcm, PairwiseLinkTier::ThunderboltUsb4, true),
    (UnderlayMedium::DirectEthernet, PairwiseLinkTier::LanDirect, true),
    (UnderlayMedium::Lan, PairwiseLinkTier::LanDirect, false),
    (UnderlayMedium::Wan, PairwiseLinkTier::WanDirect, false),
];

fn path(medium: Option<UnderlayMedium>, local_addr: &str) -> UnderlayPath {
    UnderlayPath {
        underlay_id: "link0".into(),
        interface_name: "link0".into(),
        medium,
        local_addr: local_addr.parse::<IpAddr>().unwrap(),
        mtu: 9000,
        transit_routes: vec![TransitRoute {
            destination: "192.0.2.7".parse().unwrap(),
            via: "169.254.9.2".parse().unwrap(),
        }],
    }
}

#[test]
fn each_medium_has_one_tier_and_only_cables_are_direct() {
    for (medium, tier, cable) in MEDIA {
        assert_eq!(medium.link_tier(), tier, "{medium:?}");
        assert_eq!(medium.is_direct_cable(), cable, "{medium:?}");
    }
}

#[test]
fn link_local_cable_needs_both_a_cable_and_a_link_local_address() {
    for (medium, _, cable) in MEDIA {
        for addr in ["169.254.9.1", "fe80::1"] {
            assert_eq!(path(Some(medium), addr).is_link_local_cable(), cable, "{medium:?} {addr}");
        }
        for addr in ["192.0.2.1", "2001:db8::1"] {
            assert!(!path(Some(medium), addr).is_link_local_cable(), "{medium:?} {addr}");
        }
    }
    assert!(!path(None, "169.254.9.1").is_link_local_cable());
}
