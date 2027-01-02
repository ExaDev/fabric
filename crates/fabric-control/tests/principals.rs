//! Who signs for users and for groups of them (Architecture Section 6.6).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_control::principals::MAX_PRINCIPAL_DEPTH;
use fabric_control::ControlQuorum;
use fabric_schema::cose::CoseSignEnvelope;
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::ownership::{PrincipalAuthority, PrincipalKeyset};
use fabric_traits::FabricError;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(seed: u8) -> HostId {
    HostId(key(seed).verifying_key().to_bytes())
}

fn name(raw: &str) -> PrincipalId {
    PrincipalId(raw.into())
}

fn keyset(principal: &str, keyset_epoch: u64, authority: PrincipalAuthority) -> PrincipalKeyset {
    PrincipalKeyset { principal: name(principal), keyset_epoch, authority }
}

fn devices(seeds: &[u8]) -> PrincipalAuthority {
    PrincipalAuthority::User { device_keys: seeds.iter().map(|seed| id(*seed)).collect() }
}

fn group(threshold: u32, members: &[&str]) -> PrincipalAuthority {
    PrincipalAuthority::Group { threshold, members: members.iter().map(|member| name(member)).collect() }
}

struct Directory {
    quorum: ControlQuorum,
    registry: MachineOwnershipRegistry,
}

impl Directory {
    /// Three users, each with the device of its number: alice 1 and 11, bob 2, carol 3.
    fn new() -> Self {
        let mut directory = Self {
            quorum: ControlQuorum::new(id(100), vec![id(100)], BTreeMap::new()),
            registry: MachineOwnershipRegistry::default(),
        };
        for (user, seeds) in [("alice", &[1, 11][..]), ("bob", &[2]), ("carol", &[3])] {
            directory.register(user, devices(seeds)).unwrap();
        }
        directory
    }

    fn register(&mut self, principal: &str, authority: PrincipalAuthority) -> Result<(), FabricError> {
        self.quorum.register_principal(&mut self.registry, keyset(principal, 1, authority))
    }

    fn replace(&mut self, keyset: &CoseSignEnvelope) -> Result<(), FabricError> {
        self.quorum.replace_principal_keyset(&mut self.registry, keyset)
    }

    fn signs(&self, principal: &str, signers: &[u8]) -> bool {
        let signers: BTreeSet<_> = signers.iter().map(|seed| id(*seed)).collect();
        self.registry.principals().authorises(&name(principal), &signers)
    }
}

#[test]
fn a_group_signs_with_a_threshold_of_distinct_members() {
    let mut d = Directory::new();
    d.register("team", group(2, &["alice", "bob", "carol"])).unwrap();
    assert!(!d.signs("team", &[]));
    assert!(!d.signs("team", &[1]));
    assert!(!d.signs("team", &[1, 11]), "two devices of one member count once");
    assert!(!d.signs("team", &[1, 99]), "a key of nobody does not count");
    assert!(d.signs("team", &[11, 3]));

    d.register("org", group(2, &["team", "alice"])).unwrap();
    assert!(!d.signs("org", &[2, 3]), "the team alone");
    assert!(!d.signs("org", &[1]), "alice alone");
    assert!(d.signs("org", &[1, 2]));
}

#[test]
fn groups_nest_without_a_cycle_up_to_a_limit() {
    let mut d = Directory::new();
    assert!(d.register("g", group(1, &["dave"])).is_err(), "a member that is not recorded");
    assert!(d.register("g", group(1, &["g"])).is_err(), "a group in itself");

    let mut member = "alice".to_owned();
    for level in 2..=MAX_PRINCIPAL_DEPTH {
        let parent = format!("g{level}");
        d.register(&parent, group(1, &[&member])).unwrap();
        member = parent;
    }
    assert!(d.signs(&member, &[1]), "the signature of the user reaches the top");
    let recorded = d.registry.clone();
    assert!(d.register("top", group(1, &[&member])).is_err(), "one level too many");

    let cycle = keyset("g2", 2, group(1, &["g3"])).sign(&[&key(1)]).unwrap();
    assert!(d.replace(&cycle).is_err(), "a cycle through a replacement");
    assert_eq!(d.registry, recorded);
}

#[test]
fn a_group_needs_a_threshold_that_its_members_reach() {
    let mut d = Directory::new();
    for (authority, case) in [
        (group(0, &["alice"]), "no threshold"),
        (group(2, &["alice"]), "more than its members"),
        (group(2, &["alice", "alice"]), "one member twice"),
        (group(1, &["Alice"]), "an invalid member"),
    ] {
        assert!(matches!(d.register("team", authority), Err(FabricError::Schema(_))), "{case} is accepted");
    }
}

#[test]
fn the_present_keys_replace_a_keyset_once() {
    let mut d = Directory::new();
    let recorded = d.registry.clone();
    let next = keyset("alice", 2, devices(&[11, 12]));
    for (envelope, case) in [
        (next.sign(&[&key(2)]).unwrap(), "signed by another user"),
        (next.sign(&[&key(12)]).unwrap(), "signed by the new key alone"),
        (keyset("alice", 1, devices(&[12])).sign(&[&key(1)]).unwrap(), "the same epoch"),
        (keyset("alice", 3, devices(&[12])).sign(&[&key(1)]).unwrap(), "an epoch left out"),
        (keyset("alice", 2, devices(&[2])).sign(&[&key(1)]).unwrap(), "a key of bob"),
        (keyset("dave", 2, devices(&[12])).sign(&[&key(12)]).unwrap(), "a principal without a keyset"),
    ] {
        assert!(d.replace(&envelope).is_err(), "{case} is accepted");
        assert_eq!(d.registry, recorded, "{case}");
    }

    let signed = next.sign(&[&key(1)]).unwrap();
    d.replace(&signed).unwrap();
    assert!(d.signs("alice", &[12]));
    assert!(!d.signs("alice", &[1]), "a device that was taken out");
    assert!(d.replace(&signed).is_err(), "the same replacement again");
    let stored = d.registry.to_cbor().unwrap();
    assert_eq!(MachineOwnershipRegistry::from_cbor(&stored).unwrap(), d.registry);
}

#[test]
fn a_group_changes_its_members_with_its_present_threshold() {
    let mut d = Directory::new();
    d.register("team", group(2, &["alice", "bob"])).unwrap();
    let next = keyset("team", 2, group(1, &["carol"]));
    assert!(d.replace(&next.sign(&[&key(1), &key(3)]).unwrap()).is_err());
    d.replace(&next.sign(&[&key(1), &key(2)]).unwrap()).unwrap();
    assert!(d.signs("team", &[3]));
    assert!(!d.signs("team", &[1, 2]));
}

#[test]
fn a_keyset_changes_only_with_a_majority_of_the_voters() {
    let mut d = Directory::new();
    let signed = keyset("alice", 2, devices(&[12])).sign(&[&key(1)]).unwrap();
    d.quorum.set_voter_offline(id(100), true);
    assert!(d.replace(&signed).is_err());
    d.quorum.set_voter_offline(id(100), false);
    d.replace(&signed).unwrap();
}
