//! Secrets that are encrypted with the key of a vault.

use std::collections::BTreeSet;

use fabric_control::vault::{SealedSecret, VaultId, VaultKey, create_vault};
use fabric_schema::identity::HostId;
use fabric_traits::FabricError;

const SECRET: &[u8] = b"made-up credential";
const PURPOSE: &[u8] = b"route";

fn holders(count: u8) -> BTreeSet<HostId> {
    (1..=count).map(|n| HostId([n; 32])).collect()
}

fn new_key() -> VaultKey {
    create_vault(VaultId::random().unwrap(), 1, &holders(1)).unwrap().0
}

fn assert_does_not_open(key: &VaultKey, sealed: &SealedSecret, purpose: &[u8]) {
    let refusal = key.open(sealed, purpose).unwrap_err();
    assert!(matches!(refusal, FabricError::Denied(_)), "{refusal}");
}

#[test]
fn enough_holders_open_a_secret_and_fewer_do_not() {
    for (threshold, count) in [(1, 1), (1, 3), (2, 3), (3, 5)] {
        let (key, sharing, mut shares) =
            create_vault(VaultId::random().unwrap(), threshold, &holders(count)).unwrap();
        let sealed = key.seal(SECRET, PURPOSE).unwrap();
        for _ in 0..count {
            shares.rotate_left(1);
            let threshold = usize::from(threshold);
            let recovered = VaultKey::recover(&sharing, &shares[..threshold]).unwrap();
            assert_eq!(recovered.open(&sealed, PURPOSE).unwrap().as_slice(), SECRET);
            assert!(VaultKey::recover(&sharing, &shares[..threshold - 1]).is_err());
        }
    }
}

#[test]
fn a_secret_opens_only_with_its_key_and_for_its_purpose() {
    let key = new_key();
    let sealed = key.seal(SECRET, PURPOSE).unwrap();
    assert_does_not_open(&key, &sealed, b"another route");
    assert_does_not_open(&new_key(), &sealed, PURPOSE);
    let stored = minicbor::to_vec(&sealed).unwrap();
    assert!(!stored.windows(SECRET.len()).any(|part| part == SECRET));
    assert_eq!(minicbor::decode::<SealedSecret>(&stored).unwrap(), sealed);
}

#[test]
fn the_same_secret_is_sealed_differently_each_time() {
    let key = new_key();
    assert_ne!(key.seal(SECRET, PURPOSE).unwrap(), key.seal(SECRET, PURPOSE).unwrap());
}

#[test]
fn a_share_is_checked_against_its_sharing() {
    let vault_id = VaultId::random().unwrap();
    let (_, sharing, shares) = create_vault(vault_id, 2, &holders(3)).unwrap();
    let (_, other_sharing, _) = create_vault(vault_id, 2, &holders(3)).unwrap();
    for share in &shares {
        sharing.check(share).unwrap();
        assert!(matches!(other_sharing.check(share), Err(FabricError::Denied(_))));
    }
    let (_, elsewhere, _) = create_vault(VaultId::random().unwrap(), 2, &holders(3)).unwrap();
    assert!(elsewhere.check(&shares[0]).unwrap_err().to_string().contains("another sharing"));
}
