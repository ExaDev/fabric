//! A new sharing of the secret of a vault after a machine that held a share is revoked (Architecture Section 6.6).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use fabric_control::ControlQuorum;
use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_control::vault::{
    Commitment, VAULT_STATEMENT_AAD, VaultEvent, VaultId, VaultKey, VaultRegistry, VaultReshare,
    VaultReshareChange, VaultShare, VaultStatement, VaultSubShare, create_vault,
};
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::{HostId, MachineOwnership, PrincipalId};
use fabric_schema::ownership::{
    MachineEnrolmentProof, MachineOwnershipCertificate, MachineRevocation, PrincipalAuthority,
    PrincipalKeyset, statement_digest,
};
use fabric_traits::{FabricError, FabricResult};

const OWNER: u8 = 100;
const VAULT: VaultId = VaultId([7; 16]);

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(seed: u8) -> HostId {
    HostId(key(seed).verifying_key().to_bytes())
}

fn ids(seeds: &[u8]) -> BTreeSet<HostId> {
    seeds.iter().map(|seed| id(*seed)).collect()
}

/// Shares by the seed of their holder.
type Shares = BTreeMap<u8, VaultShare>;

/// Machines 1 to 5 of one owner, and a vault that some of them hold.
struct Fixture {
    quorum: ControlQuorum,
    owners: MachineOwnershipRegistry,
    vaults: VaultRegistry,
    key: VaultKey,
}

impl Fixture {
    fn new(threshold: u16, holders: &[u8]) -> (Self, Shares) {
        let machines = 1..=5;
        let trusted = machines.clone().map(|seed| (id(seed), key(seed).verifying_key())).collect();
        let quorum = ControlQuorum::new(id(OWNER), vec![id(OWNER)], trusted);
        let mut owners = MachineOwnershipRegistry::default();
        let keyset = PrincipalKeyset {
            principal: PrincipalId("owner".into()),
            keyset_epoch: 1,
            authority: PrincipalAuthority::User { device_keys: vec![id(OWNER)] },
        };
        quorum.register_principal(&mut owners, keyset).unwrap();
        for seed in machines {
            let owner_principal = PrincipalId("owner".into());
            let proof = MachineEnrolmentProof {
                host_id: id(seed),
                owner_principal: owner_principal.clone(),
                challenge: quorum.issue_enrolment_challenge(id(seed)).unwrap(),
            }
            .sign(&key(seed))
            .unwrap();
            let certificate = MachineOwnershipCertificate {
                host_id: id(seed),
                owner_principal,
                ownership_epoch: MachineOwnership::DAY0_EPOCH,
                follows: statement_digest(&proof.payload),
                signer_keyset_epoch: 1,
            }
            .sign(&[&key(OWNER)])
            .unwrap();
            quorum.enrol_machine(&mut owners, &proof, certificate).unwrap();
        }
        let (key, sharing, shares) = create_vault(VAULT, threshold, &ids(holders)).unwrap();
        let mut vaults = VaultRegistry::default();
        quorum.register_vault(&mut vaults, &owners, sharing, ids(holders)).unwrap();
        (Self { quorum, owners, vaults, key }, by_seed(shares))
    }

    fn revoke(&mut self, seed: u8) {
        let revocation = MachineRevocation {
            host_id: id(seed),
            follows: statement_digest(&self.owners.certificate(&id(seed)).unwrap().payload),
            signer_keyset_epoch: 1,
        }
        .sign(&[&key(OWNER)])
        .unwrap();
        self.quorum.revoke_machine(&mut self.owners, revocation, &[], 0).unwrap();
    }

    /// Start the reshare that the revocations call for.
    fn begin(&mut self) -> FabricResult<VaultReshare> {
        let mut begun = self.quorum.reshare_after_revocation(&mut self.vaults, &self.owners);
        assert_eq!(begun.len(), 1);
        let (vault_id, reshare) = begun.remove(0);
        assert_eq!(vault_id, VAULT);
        reshare
    }

    fn record(&mut self, envelope: &CoseSign1Envelope) -> FabricResult<()> {
        self.quorum.record_vault_statement(&mut self.vaults, &self.owners, envelope)
    }

    /// Have `dealers` deal in the reshare under way, and return all sub-shares.
    fn deal(&mut self, shares: &Shares, dealers: &[u8]) -> Vec<VaultSubShare> {
        let reshare = self.vaults.reshare(&VAULT).unwrap().clone();
        let mut all = Vec::new();
        for dealer in dealers {
            let (statement, sub_shares) = shares[dealer].deal(&reshare, &key(*dealer)).unwrap();
            self.record(&statement).unwrap();
            all.extend(sub_shares);
        }
        all
    }

    /// Have `recipients` combine their sub-shares and state that they hold the new share.
    fn receive(&mut self, sub_shares: &[VaultSubShare], recipients: &[u8]) -> Shares {
        let reshare = self.vaults.reshare(&VAULT).unwrap().clone();
        let mut shares = Shares::new();
        for recipient in recipients {
            let share = reshare.receive(id(*recipient), sub_shares).unwrap();
            self.record(&share.receipt(&key(*recipient)).unwrap()).unwrap();
            shares.insert(*recipient, share);
        }
        shares
    }

    fn finish(&mut self) -> FabricResult<()> {
        self.quorum.finish_reshare(&mut self.vaults, &self.owners, VAULT).map(drop)
    }

    /// Recover the key from the shares of `holders` in the sharing that is in force.
    fn recover(&self, shares: &Shares, holders: &[u8]) -> FabricResult<[u8; 32]> {
        let given: Vec<VaultShare> = holders.iter().map(|holder| copy(&shares[holder])).collect();
        VaultKey::recover(self.vaults.sharing(&VAULT).unwrap(), &given).map(|key| *key.as_bytes())
    }
}

fn copy(share: &VaultShare) -> VaultShare {
    VaultShare::from_cbor(&share.to_cbor().unwrap()).unwrap()
}

fn by_seed(shares: Vec<VaultShare>) -> Shares {
    shares
        .into_iter()
        .map(|share| ((1..=5).find(|seed| id(*seed) == share.holder()).unwrap(), share))
        .collect()
}

fn assert_denied<T>(result: FabricResult<T>, reason: &str) {
    match result {
        Err(FabricError::Denied(why)) => assert!(why.contains(reason), "'{why}' is not '{reason}'"),
        Err(other) => panic!("'{other}' is not a denial for '{reason}'"),
        Ok(_) => panic!("allowed, although {reason}"),
    }
}

#[test]
fn a_revoked_share_is_worthless_after_the_reshare() {
    let (mut f, old) = Fixture::new(3, &[1, 2, 3, 4, 5]);
    assert_eq!(f.recover(&old, &[1, 3, 5]).unwrap(), *f.key.as_bytes());
    assert_denied(f.recover(&old, &[1, 3]), "2 of 3 shares");
    // A holder that gives a wrong share is found out, and the others get no wrong key.
    let (_, _, wrong) = create_vault(VAULT, 3, &ids(&[1, 2, 3])).unwrap();
    assert_denied(f.recover(&by_seed(wrong), &[1, 2, 3]), "does not match the commitments");
    assert_eq!(f.vaults.need_reshare(&f.owners), []);

    f.revoke(1);
    assert_eq!(f.vaults.need_reshare(&f.owners), [VAULT]);
    let reshare = f.begin().unwrap();
    assert_eq!(reshare.dealers(), &ids(&[2, 3, 4, 5]));
    assert_eq!(reshare.recipients(), &ids(&[2, 3, 4, 5]));
    assert_eq!(f.vaults.need_reshare(&f.owners), [], "it is under way");

    let dealt = f.deal(&old, &[2, 4, 5]);
    let present = f.vaults.reshare(&VAULT).unwrap();
    assert_denied(present.receive(id(1), &dealt), "not a recipient");
    let mut new = f.receive(&dealt, &[2, 3, 4, 5]);
    // The old sharing stays in force, and nobody deletes a share, until the new one takes its place.
    assert_eq!(f.recover(&old, &[2, 3, 4]).unwrap(), *f.key.as_bytes());
    assert_eq!(f.vaults.due_purges(&id(2)), []);
    f.finish().unwrap();
    assert_eq!(f.vaults.need_reshare(&f.owners), []);

    assert_eq!(f.recover(&new, &[2, 3, 4]).unwrap(), *f.key.as_bytes());
    assert_eq!(f.recover(&new, &[5, 4, 3]).unwrap(), *f.key.as_bytes());
    new.insert(1, copy(&old[&1]));
    assert_denied(f.recover(&new, &[1, 2, 3]), "of another sharing");

    // Two old shares may stay, with that of the revoked machine among them.
    for (holder, share) in old.into_iter().filter(|(holder, _)| [2, 3, 4].contains(holder)) {
        assert_eq!(f.vaults.due_purges(&id(5)), [(VAULT, 1)]);
        assert_eq!(f.vaults.due_purges(&id(holder)), [(VAULT, 1)]);
        f.record(&share.purge(&key(holder)).unwrap()).unwrap();
        assert_eq!(f.vaults.due_purges(&id(holder)), []);
    }
    assert_eq!(f.vaults.due_purges(&id(5)), []);
}

#[test]
fn a_sub_share_that_does_not_match_stops_the_reshare_before_a_purge() {
    let (mut f, old) = Fixture::new(2, &[1, 2, 3, 4]);
    f.revoke(1);
    let reshare = f.begin().unwrap();
    let mut dealt = f.deal(&old, &[2, 3]);
    // Dealer 2 sends host 4 a sub-share of another polynomial than the one it committed to.
    let (_, others) = old[&2].deal(&reshare, &key(2)).unwrap();
    let other = others.into_iter().find(|sub_share| sub_share.recipient() == id(4)).unwrap();
    let genuine = dealt.iter().position(|sub_share| sub_share.recipient() == id(4)).unwrap();
    dealt[genuine] = other;

    let present = f.vaults.reshare(&VAULT).unwrap().clone();
    assert_denied(present.receive(id(4), &dealt), "matches its commitments");
    let first = f.receive(&dealt, &[3]);
    assert!(matches!(f.finish(), Err(FabricError::InvalidState(_))), "one new share is too few");
    assert_eq!(f.vaults.due_purges(&id(2)), []);
    assert_eq!(f.recover(&old, &[2, 3]).unwrap(), *f.key.as_bytes());

    // Without the dealer it goes through, and what the first attempt left has to go too.
    let change = VaultReshareChange { without: ids(&[2]), ..VaultReshareChange::default() };
    f.quorum.begin_reshare(&mut f.vaults, &f.owners, VAULT, &change).unwrap();
    let dealt = f.deal(&old, &[3, 4]);
    let new = f.receive(&dealt, &[3, 4]);
    f.finish().unwrap();
    assert_eq!(f.recover(&new, &[3, 4]).unwrap(), *f.key.as_bytes());
    assert_eq!(f.vaults.due_purges(&id(3)), [(VAULT, 1), (VAULT, 2)]);
    drop(first);
}

#[test]
fn a_dealer_deals_out_its_own_share_or_nothing() {
    let (mut f, old) = Fixture::new(2, &[1, 2, 3, 4]);
    f.revoke(1);
    let reshare = f.begin().unwrap();
    let (_, _, foreign) = create_vault(VAULT, 2, &ids(&[2, 3, 4])).unwrap();
    let foreign = by_seed(foreign);
    let (statement, _) = foreign[&2].deal(&reshare, &key(2)).unwrap();
    assert_denied(f.record(&statement), "something else than its share");

    assert_denied(old[&1].deal(&reshare, &key(1)), "does not deal");
    assert_denied(old[&2].deal(&reshare, &key(3)), "not that of the host");
    let (statement, _) = old[&2].deal(&reshare, &key(2)).unwrap();
    f.record(&statement).unwrap();
    f.record(&statement).unwrap();
    let (again, _) = old[&2].deal(&reshare, &key(2)).unwrap();
    assert_denied(f.record(&again), "has dealt already");
    f.deal(&old, &[3]);
    let (late, _) = old[&4].deal(&reshare, &key(4)).unwrap();
    assert_denied(f.record(&late), "enough others");
}

#[test]
fn a_dealing_commits_to_a_polynomial_of_the_threshold_in_the_group() {
    let (mut f, old) = Fixture::new(2, &[1, 2, 3]);
    f.revoke(1);
    let reshare = f.begin().unwrap();
    let (dealing, _) = old[&2].deal(&reshare, &key(2)).unwrap();
    let statement: VaultStatement = minicbor::decode(&dealing.payload).unwrap();
    let VaultEvent::Dealt { commitments } = statement.event.clone() else {
        panic!("not a dealing");
    };
    // The point of order two, which the base point does not generate.
    let mut outside = [255; 32];
    (outside[0], outside[31]) = (236, 127);
    let longer = [&commitments[..], &commitments[1..]].concat();
    for (commitments, case) in [
        (commitments[..1].to_vec(), "a lower threshold"),
        (longer, "a higher threshold"),
        (vec![commitments[0], Commitment(outside)], "a point outside the group"),
    ] {
        let event = VaultEvent::Dealt { commitments };
        let payload = minicbor::to_vec(VaultStatement { event, ..statement.clone() }).unwrap();
        let signed =
            CoseSign1Envelope::sign_ed25519(&key(2), id(2), None, payload, VAULT_STATEMENT_AAD);
        assert!(f.record(&signed.unwrap()).is_err(), "{case} is accepted");
    }
    f.record(&dealing).unwrap();
}

#[test]
fn a_vault_is_registered_once_with_its_first_sharing() {
    let (mut f, _) = Fixture::new(2, &[1, 2, 3]);
    for threshold in [0, 3] {
        let created = create_vault(VAULT, threshold, &ids(&[1, 2]));
        assert!(matches!(created, Err(FabricError::InvalidState(_))), "{threshold} of 2 holders");
    }
    let before = f.vaults.clone();
    let mut register = |sharing, holders: &[u8]| {
        f.quorum.register_vault(&mut f.vaults, &f.owners, sharing, ids(holders)).unwrap_err()
    };
    let (_, again, _) = create_vault(VAULT, 2, &ids(&[1, 2])).unwrap();
    assert!(matches!(register(again.clone(), &[1, 2]), FabricError::AlreadyExists(_)));
    let mut other = again;
    other.vault_id = VaultId([8; 16]);
    assert!(matches!(register(other.clone(), &[1]), FabricError::InvalidState(_)), "too few holders");
    other.epoch = 2;
    assert!(matches!(register(other.clone(), &[1, 2]), FabricError::InvalidState(_)), "a later epoch");
    (other.epoch, other.commitments) = (1, Vec::new());
    assert!(matches!(register(other, &[1, 2]), FabricError::InvalidState(_)), "no commitments");
    assert_eq!(f.vaults, before);
}

#[test]
fn a_statement_counts_only_from_a_host_that_has_a_part_in_the_sharing() {
    let (mut f, old) = Fixture::new(2, &[1, 2, 3]);
    let receipt = old[&1].receipt(&key(1)).unwrap();
    f.record(&receipt).unwrap();
    assert_denied(f.record(&VaultStatement::purged(VAULT, 1, &key(2)).unwrap()), "not retired");
    let (_, _, foreign) = create_vault(VAULT, 1, &ids(&[5])).unwrap();
    assert_denied(f.record(&foreign[0].receipt(&key(5)).unwrap()), "not a recipient");
    f.revoke(1);
    assert_denied(f.record(&receipt), "revoked");

    let mut forged = old[&2].receipt(&key(2)).unwrap();
    forged.payload = old[&3].receipt(&key(3)).unwrap().payload;
    let before = f.vaults.clone();
    assert!(f.record(&forged).is_err(), "signed by another host");
    assert_eq!(f.vaults, before);
}

#[test]
fn a_reshare_outlives_a_restart_and_a_recipient_may_come_late() {
    let (mut f, old) = Fixture::new(2, &[1, 2, 3, 4]);
    f.revoke(1);
    // The quorum stopped after the revocation. What it stored still calls for the reshare.
    let restart = |f: &mut Fixture| {
        let owners = MachineOwnershipRegistry::from_cbor(&f.owners.to_cbor().unwrap()).unwrap();
        let vaults = VaultRegistry::from_cbor(&f.vaults.to_cbor().unwrap()).unwrap();
        assert_eq!(vaults, f.vaults);
        (f.owners, f.vaults) = (owners, vaults);
    };
    restart(&mut f);
    let change = VaultReshareChange { joining: ids(&[5]), ..VaultReshareChange::default() };
    f.quorum.begin_reshare(&mut f.vaults, &f.owners, VAULT, &change).unwrap();
    let mut dealt = f.deal(&old, &[2]);
    restart(&mut f);
    dealt.extend(f.deal(&old, &[4]));
    let reshare = f.vaults.reshare(&VAULT).unwrap().clone();
    let mut new = f.receive(&dealt, &[2, 5]);
    f.finish().unwrap();
    restart(&mut f);

    let late = reshare.receive(id(3), &dealt).unwrap();
    f.record(&late.receipt(&key(3)).unwrap()).unwrap();
    new.insert(3, late);
    assert_eq!(f.recover(&new, &[3, 5]).unwrap(), *f.key.as_bytes());
    for holder in [2, 3, 4] {
        f.record(&VaultStatement::purged(VAULT, 1, &key(holder)).unwrap()).unwrap();
    }
    // It deals like any other holder in the next one.
    f.revoke(2);
    assert_eq!(f.begin().unwrap().dealers(), &ids(&[3, 5]));
}

#[test]
fn a_recipient_that_is_revoked_meanwhile_is_left_out() {
    let (mut f, old) = Fixture::new(2, &[1, 2, 3, 4]);
    f.revoke(1);
    let change = VaultReshareChange { joining: ids(&[5]), without: ids(&[4]) };
    f.quorum.begin_reshare(&mut f.vaults, &f.owners, VAULT, &change).unwrap();
    let dealt = f.deal(&old, &[2, 3]);
    f.receive(&dealt, &[2, 5]);
    f.revoke(5);
    // Only host 2 is left of the two that hold a new share.
    assert!(matches!(f.finish(), Err(FabricError::InvalidState(_))));

    let reshare = f.begin().unwrap();
    assert_eq!(reshare.recipients(), &ids(&[2, 3]), "host 4 stays out");
    assert_eq!(f.vaults.due_purges(&id(2)), [(VAULT, 2)], "the share of the first attempt");
    assert_eq!(f.vaults.due_purges(&id(4)), []);
}

#[test]
fn a_revocation_takes_effect_when_no_reshare_can_follow() {
    for (threshold, holders, revoked, reason) in [
        (3, vec![1, 2, 3], vec![1], "2 holders are left to deal and 3 are needed"),
        (2, vec![1, 2, 3, 4], vec![1, 2], "enough shares to recover the secret"),
        (1, vec![1, 2], vec![1], "enough shares to recover the secret"),
    ] {
        let (mut f, _) = Fixture::new(threshold, &holders);
        for seed in &revoked {
            f.revoke(*seed);
        }
        let before = f.vaults.clone();
        assert_denied(f.begin(), reason);
        assert_eq!(f.vaults, before);
        assert_eq!(f.owners.revoked_hosts().copied().collect::<BTreeSet<_>>(), ids(&revoked));
        assert_eq!(f.vaults.need_reshare(&f.owners), [VAULT], "the need stays on record");
    }
}

#[test]
fn a_vault_stays_on_the_list_when_hosts_of_an_old_sharing_can_recover_it() {
    for finished in [false, true] {
        let (mut f, old) = Fixture::new(2, &[1, 2, 3, 4]);
        f.revoke(1);
        // Host 4 gets no new share, but has its old one.
        let change = VaultReshareChange { without: ids(&[4]), ..VaultReshareChange::default() };
        f.quorum.begin_reshare(&mut f.vaults, &f.owners, VAULT, &change).unwrap();
        let dealt = f.deal(&old, &[2, 3]);
        f.receive(&dealt, &[2, 3]);
        if finished {
            f.finish().unwrap();
        }
        assert_eq!(f.vaults.need_reshare(&f.owners), []);
        f.revoke(4);
        assert_eq!(f.vaults.need_reshare(&f.owners), [VAULT], "finished: {finished}");
        assert_denied(f.begin(), "enough shares to recover the secret");

        // It leaves the list once another vault has taken its place.
        f.quorum.remove_vault(&mut f.vaults, VAULT).unwrap();
        assert_eq!(f.vaults.need_reshare(&f.owners), []);
        let gone = f.quorum.remove_vault(&mut f.vaults, VAULT);
        assert!(matches!(gone, Err(FabricError::NotFound(_))));
    }
}

#[test]
fn a_host_without_an_owner_holds_no_share() {
    let (mut f, _) = Fixture::new(2, &[1, 2, 3]);
    let change = VaultReshareChange { joining: ids(&[9]), ..VaultReshareChange::default() };
    let begun = f.quorum.begin_reshare(&mut f.vaults, &f.owners, VAULT, &change);
    assert_denied(begun, "nobody owns");
    f.revoke(4);
    let (_, sharing, _) = create_vault(VaultId([8; 16]), 1, &ids(&[4])).unwrap();
    let registered = f.quorum.register_vault(&mut f.vaults, &f.owners, sharing, ids(&[4]));
    assert_denied(registered, "nobody owns");
}

#[test]
fn a_vault_change_needs_a_majority_of_the_voters() {
    let (mut f, old) = Fixture::new(2, &[1, 2, 3]);
    f.revoke(1);
    f.quorum.set_voter_offline(id(OWNER), true);
    let before = f.vaults.clone();
    let lost = |error: FabricError| assert!(error.to_string().contains("control quorum lost"));
    lost(f.begin().unwrap_err());
    lost(f.record(&old[&2].receipt(&key(2)).unwrap()).unwrap_err());
    lost(f.finish().unwrap_err());
    lost(f.quorum.remove_vault(&mut f.vaults, VAULT).unwrap_err());
    let (_, sharing, _) = create_vault(VaultId([8; 16]), 1, &ids(&[2])).unwrap();
    lost(f.quorum.register_vault(&mut f.vaults, &f.owners, sharing, ids(&[2])).unwrap_err());
    assert_eq!(f.vaults, before);
}
