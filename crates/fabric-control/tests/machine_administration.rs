//! Transfer and revocation of an enrolled machine by its owner or a `machine.admin` delegate (Architecture Section 6.6).

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_control::sealed::MessageKey;
use fabric_control::{BootQuotePayload, ControlQuorum};
use fabric_schema::cose::{CoseSign1Envelope, CoseSignEnvelope};
use fabric_schema::identity::{HostId, MachineOwnership, PoolPath, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::ownership::{
    statement_digest, MachineAdminDelegation, MachineEnrolmentProof, MachineOwnershipCertificate,
    MachineBudget, MachinePools, MachineRevocation, PrincipalAuthority, PrincipalKeyset,
};
use fabric_traits::{AttestationVerifier, FabricError};

const MACHINE: u8 = 1;
const ALICE: u8 = 10;
const BOB: u8 = 20;
const CAROL: u8 = 30;
const VOTER: u8 = 100;
const NOW_MS: u64 = 1_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(seed: u8) -> HostId {
    HostId(key(seed).verifying_key().to_bytes())
}

fn principal(name: &str) -> PrincipalId {
    PrincipalId(name.into())
}

fn user(name: &str, keyset_epoch: u64, device: u8) -> PrincipalKeyset {
    PrincipalKeyset {
        principal: principal(name),
        keyset_epoch,
        authority: PrincipalAuthority::User { device_keys: vec![id(device)] },
    }
}

fn digest(statement: &CoseSignEnvelope) -> Digest32 {
    statement_digest(&statement.payload)
}

fn owned_by(owner: &str, ownership_epoch: u64) -> MachineOwnership {
    MachineOwnership { host_id: id(MACHINE), owner_principal: principal(owner), ownership_epoch }
}

/// A machine that Alice has enrolled, with Bob and Carol as other principals.
struct Fixture {
    quorum: ControlQuorum,
    registry: MachineOwnershipRegistry,
}

impl Fixture {
    fn new() -> Self {
        let trusted = BTreeMap::from([(id(MACHINE), key(MACHINE).verifying_key())]);
        let mut f = Self {
            quorum: ControlQuorum::new(id(VOTER), vec![id(VOTER)], trusted),
            registry: MachineOwnershipRegistry::default(),
        };
        for (name, device) in [("alice", ALICE), ("bob", BOB), ("carol", CAROL)] {
            f.quorum.register_principal(&mut f.registry, user(name, 1, device)).unwrap();
        }
        f.enrol("alice", ALICE).unwrap();
        f
    }

    fn enrol(&mut self, owner: &str, device: u8) -> Result<MachineOwnership, FabricError> {
        let challenge = self.quorum.issue_enrolment_challenge(id(MACHINE))?;
        let proof =
            MachineEnrolmentProof { host_id: id(MACHINE), owner_principal: principal(owner), challenge }
                .sign(&key(MACHINE))?;
        let certificate = MachineOwnershipCertificate {
            host_id: id(MACHINE),
            owner_principal: principal(owner),
            ownership_epoch: MachineOwnership::DAY0_EPOCH,
            follows: statement_digest(&proof.payload),
            signer_keyset_epoch: 1,
        }
        .sign(&[&key(device)])?;
        self.quorum.enrol_machine(&mut self.registry, &proof, certificate)
    }

    /// Digest of the present certificate.
    fn present(&self) -> Digest32 {
        digest(self.registry.certificate(&id(MACHINE)).unwrap())
    }

    /// The certificate that gives the machine to `owner` next.
    fn next(&self, owner: &str) -> MachineOwnershipCertificate {
        let present = self.registry.owners().next().unwrap();
        MachineOwnershipCertificate {
            host_id: id(MACHINE),
            owner_principal: principal(owner),
            ownership_epoch: present.ownership_epoch + 1,
            follows: self.present(),
            signer_keyset_epoch: 1,
        }
    }

    fn revocation(&self) -> MachineRevocation {
        MachineRevocation { host_id: id(MACHINE), follows: self.present(), signer_keyset_epoch: 1 }
    }

    /// A delegation by the owner that is valid for one more millisecond.
    fn delegation(&self, delegate: &str) -> MachineAdminDelegation {
        MachineAdminDelegation {
            host_id: id(MACHINE),
            follows: self.present(),
            delegate: principal(delegate),
            signer_keyset_epoch: 1,
            expires_at_ms: NOW_MS + 1,
            further_hops: 0,
        }
    }

    fn transfer(
        &mut self,
        certificate: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
    ) -> Result<MachineOwnership, FabricError> {
        self.quorum.transfer_machine(&mut self.registry, certificate, delegations, NOW_MS)
    }

    fn groups(&self, revision: u64, pools: &[&str]) -> MachinePools {
        MachinePools {
            host_id: id(MACHINE),
            follows: self.present(),
            revision,
            pools: pools.iter().map(|path| pool(path)).collect(),
            signer_keyset_epoch: 1,
        }
    }

    /// Set the machine groups with a statement that the device signs.
    fn set_pools(&mut self, groups: &MachinePools, device: u8) -> Result<(), FabricError> {
        let signed = groups.sign(&[&key(device)]).unwrap();
        self.quorum.set_machine_pools(&mut self.registry, signed, &[], NOW_MS)
    }

    /// A budget that limits CPU alone.
    fn budget(&self, revision: u64, cpu_millis: u64) -> MachineBudget {
        MachineBudget {
            host_id: id(MACHINE),
            follows: self.present(),
            revision,
            cpu_millis: Some(cpu_millis),
            mem_bytes: None,
            owner_preempt: false,
            signer_keyset_epoch: 1,
        }
    }

    /// Set the budget with a statement that the device signs.
    fn set_budget(&mut self, budget: &MachineBudget, device: u8) -> Result<(), FabricError> {
        let signed = budget.sign(&[&key(device)]).unwrap();
        self.quorum.set_machine_budget(&mut self.registry, signed, &[], NOW_MS)
    }

    fn budgets(&self) -> Vec<MachineBudget> {
        self.registry.budgets().cloned().collect()
    }

    fn is_in(&self, path: &str) -> bool {
        let path = pool(path);
        let machines: Vec<_> = self.registry.machines_in(&path).collect();
        machines == [&id(MACHINE)]
    }

    fn revoke(&mut self, revocation: CoseSignEnvelope) -> Result<HostId, FabricError> {
        self.quorum.revoke_machine(&mut self.registry, revocation, &[], NOW_MS)
    }

    /// A transfer that has to be refused for `reason` without a change.
    fn refuse(&mut self, certificate: CoseSignEnvelope, delegations: &[CoseSignEnvelope], reason: &str) {
        let before = self.registry.clone();
        let error = self.transfer(certificate, delegations).expect_err(reason).to_string();
        assert!(error.contains(reason), "refused with '{error}' instead of '{reason}'");
        assert_eq!(self.registry, before);
    }
}

fn pool(path: &str) -> PoolPath {
    PoolPath(path.into())
}

fn by(device: u8, certificate: &MachineOwnershipCertificate) -> CoseSignEnvelope {
    certificate.sign(&[&key(device)]).unwrap()
}

#[test]
fn an_owner_transfers_a_machine_one_epoch_at_a_time() {
    let mut f = Fixture::new();
    let to_bob = by(ALICE, &f.next("bob"));
    assert_eq!(f.transfer(to_bob.clone(), &[]).unwrap(), owned_by("bob", 2));
    assert_eq!(f.registry.owners().collect::<Vec<_>>(), [&owned_by("bob", 2)]);
    assert_eq!(f.registry.certificate(&id(MACHINE)), Some(&to_bob));

    let back = f.next("alice");
    f.refuse(by(ALICE, &back), &[], "'bob' did not sign");
    f.transfer(by(BOB, &back), &[]).unwrap();
    f.refuse(to_bob, &[], "does not follow the present one");

    let stored = f.registry.to_cbor().unwrap();
    assert_eq!(MachineOwnershipRegistry::from_cbor(&stored).unwrap(), f.registry);
}

#[test]
fn a_certificate_that_does_not_continue_the_present_one_transfers_nothing() {
    let mut f = Fixture::new();
    let valid = f.next("bob");
    f.refuse(by(BOB, &valid), &[], "'alice' did not sign");
    for epoch in [1, 3] {
        let other = MachineOwnershipCertificate { ownership_epoch: epoch, ..valid.clone() };
        f.refuse(by(ALICE, &other), &[], "does not follow the present one");
    }
    let other = MachineOwnershipCertificate { follows: Digest32([9; 32]), ..valid.clone() };
    f.refuse(by(ALICE, &other), &[], "does not follow the present one");
    let other = MachineOwnershipCertificate { signer_keyset_epoch: 2, ..valid.clone() };
    f.refuse(by(ALICE, &other), &[], "under another keyset");
    let other = MachineOwnershipCertificate { host_id: id(2), ..valid };
    f.refuse(by(ALICE, &other), &[], "no ownership certificate");
    let other = f.next("dave");
    f.refuse(by(ALICE, &other), &[], "'dave' has no keyset");
}

#[test]
fn a_machine_of_a_group_moves_with_the_threshold_of_the_group() {
    let mut f = Fixture::new();
    let members = ["bob", "carol"].map(principal).to_vec();
    let team = PrincipalKeyset {
        principal: principal("team"),
        keyset_epoch: 1,
        authority: PrincipalAuthority::Group { threshold: 2, members },
    };
    f.quorum.register_principal(&mut f.registry, team).unwrap();
    f.transfer(by(ALICE, &f.next("team")), &[]).unwrap();
    let back = f.next("alice");
    f.refuse(by(BOB, &back), &[], "'team' did not sign");
    f.transfer(back.sign(&[&key(BOB), &key(CAROL)]).unwrap(), &[]).unwrap();
}

#[test]
fn a_key_that_the_owner_took_out_transfers_nothing() {
    let mut f = Fixture::new();
    let replacement = user("alice", 2, 11).sign(&[&key(ALICE)]).unwrap();
    f.quorum.replace_principal_keyset(&mut f.registry, &replacement).unwrap();
    let old = f.next("bob");
    f.refuse(by(ALICE, &old), &[], "under another keyset");
    let new = MachineOwnershipCertificate { signer_keyset_epoch: 2, ..old };
    f.refuse(by(ALICE, &new), &[], "'alice' did not sign");
    f.transfer(by(11, &new), &[]).unwrap();
}

#[test]
fn a_delegate_transfers_until_the_delegation_expires_or_the_owner_ends_it() {
    let mut f = Fixture::new();
    let next = by(BOB, &f.next("carol"));
    let delegation = f.delegation("bob");
    let signed = [delegation.sign(&[&key(ALICE)]).unwrap()];
    f.refuse(next.clone(), &[], "'alice' did not sign");
    f.refuse(by(ALICE, &f.next("carol")), &signed, "'bob' did not sign");
    f.refuse(next.clone(), &[delegation.sign(&[&key(BOB)]).unwrap()], "'alice' did not sign");
    let expired = MachineAdminDelegation { expires_at_ms: NOW_MS, ..delegation.clone() };
    f.refuse(next.clone(), &[expired.sign(&[&key(ALICE)]).unwrap()], "expired");
    let other_host = MachineAdminDelegation { host_id: id(2), ..delegation };
    f.refuse(next.clone(), &[other_host.sign(&[&key(ALICE)]).unwrap()], "does not follow");

    // The owner certifies itself again, which leaves the delegation behind.
    let delegated = f.registry.clone();
    f.transfer(by(ALICE, &f.next("alice")), &[]).unwrap();
    f.refuse(by(BOB, &f.next("carol")), &signed, "does not follow");

    f.registry = delegated;
    assert_eq!(f.transfer(next, &signed).unwrap(), owned_by("carol", 2));
}

#[test]
fn a_delegate_passes_on_no_more_than_it_has() {
    let mut f = Fixture::new();
    let sign = |delegation: &MachineAdminDelegation, device| delegation.sign(&[&key(device)]).unwrap();
    let next = by(CAROL, &f.next("carol"));
    let first = MachineAdminDelegation { further_hops: 1, ..f.delegation("bob") };
    let bob = sign(&first, ALICE);
    let second = MachineAdminDelegation { follows: digest(&bob), ..f.delegation("carol") };

    let later = MachineAdminDelegation { expires_at_ms: NOW_MS + 2, ..second.clone() };
    f.refuse(next.clone(), &[bob.clone(), sign(&later, BOB)], "gives more");
    let deeper = MachineAdminDelegation { further_hops: 1, ..second.clone() };
    f.refuse(next.clone(), &[bob.clone(), sign(&deeper, BOB)], "gives more");
    f.refuse(next.clone(), &[bob.clone(), sign(&second, CAROL)], "'bob' did not sign");
    f.refuse(next.clone(), &[sign(&second, BOB)], "does not follow");
    let last = sign(&f.delegation("bob"), ALICE);
    let past_last = MachineAdminDelegation { follows: digest(&last), ..second.clone() };
    f.refuse(next.clone(), &[last, sign(&past_last, BOB)], "gives more");

    f.transfer(next, &[bob, sign(&second, BOB)]).unwrap();
}

#[test]
fn a_revoked_machine_has_no_owner_and_never_gets_one() {
    let mut f = Fixture::new();
    let recorded = f.registry.clone();
    let revocation = f.revocation();
    let other = MachineRevocation { follows: Digest32([9; 32]), ..revocation.clone() };
    for (envelope, case) in [
        (revocation.sign(&[&key(BOB)]).unwrap(), "signed by another principal"),
        (other.sign(&[&key(ALICE)]).unwrap(), "of another certificate"),
    ] {
        assert!(matches!(f.revoke(envelope), Err(FabricError::Denied(_))), "{case} is accepted");
        assert_eq!(f.registry, recorded, "{case}");
    }

    let to_bob = by(ALICE, &f.next("bob"));
    assert_eq!(f.revoke(revocation.sign(&[&key(ALICE)]).unwrap()).unwrap(), id(MACHINE));
    assert_eq!(f.registry.owners().count(), 0);
    assert_eq!(f.registry.revoked_hosts().collect::<Vec<_>>(), [&id(MACHINE)]);

    let stored = f.registry.to_cbor().unwrap();
    f.registry = MachineOwnershipRegistry::from_cbor(&stored).unwrap();
    assert!(f.transfer(to_bob, &[]).is_err());
    assert!(f.enrol("alice", ALICE).unwrap_err().to_string().contains("revoked"));
}

#[test]
fn a_delegate_revokes_a_machine() {
    let mut f = Fixture::new();
    let delegation = f.delegation("bob").sign(&[&key(ALICE)]).unwrap();
    let revocation = f.revocation().sign(&[&key(BOB)]).unwrap();
    f.quorum.revoke_machine(&mut f.registry, revocation, &[delegation], NOW_MS).unwrap();
    assert_eq!(f.registry.owners().count(), 0);
}

#[test]
fn an_owner_enrols_a_machine_in_nested_groups() {
    let mut f = Fixture::new();
    let first = f.groups(1, &["pool/org/lab/gpu", "pool/batch"]);
    f.set_pools(&first, ALICE).unwrap();
    assert_eq!(f.registry.pools_of(&id(MACHINE)), [pool("pool/org/lab/gpu"), pool("pool/batch")]);
    for path in ["pool/org", "pool/org/lab", "pool/org/lab/gpu", "pool/batch"] {
        assert!(f.is_in(path), "{path}");
    }
    for path in ["pool/org/lab/gpu/large", "pool/org/la", "pool/other"] {
        assert!(!f.is_in(path), "{path}");
    }
    let stored = f.registry.to_cbor().unwrap();
    assert_eq!(MachineOwnershipRegistry::from_cbor(&stored).unwrap(), f.registry);

    f.set_pools(&f.groups(2, &[]), ALICE).unwrap();
    assert!(!f.is_in("pool/org"));
    assert!(f.set_pools(&first, ALICE).is_err(), "an earlier statement again");
}

#[test]
fn a_statement_of_groups_that_the_owner_did_not_make_next_changes_nothing() {
    let mut f = Fixture::new();
    f.set_pools(&f.groups(1, &["pool/org"]), ALICE).unwrap();
    let recorded = f.registry.clone();
    let next = f.groups(2, &["pool/batch"]);
    for (groups, device, case) in [
        (next.clone(), BOB, "signed by another principal"),
        (MachinePools { revision: 1, ..next.clone() }, ALICE, "the same revision"),
        (MachinePools { revision: 3, ..next.clone() }, ALICE, "a revision left out"),
        (MachinePools { follows: Digest32([9; 32]), ..next.clone() }, ALICE, "of another certificate"),
        (MachinePools { signer_keyset_epoch: 2, ..next.clone() }, ALICE, "under another keyset"),
        (f.groups(2, &["batch"]), ALICE, "no machine group"),
        (f.groups(2, &["pool/batch", "pool/batch"]), ALICE, "one group twice"),
    ] {
        assert!(f.set_pools(&groups, device).is_err(), "{case} is accepted");
        assert_eq!(f.registry, recorded, "{case}");
    }

    let delegation = f.delegation("bob").sign(&[&key(ALICE)]).unwrap();
    let signed = next.sign(&[&key(BOB)]).unwrap();
    f.quorum.set_machine_pools(&mut f.registry, signed, &[delegation], NOW_MS).unwrap();
    assert!(f.is_in("pool/batch"));
}

#[test]
fn a_machine_leaves_its_groups_when_its_owner_gives_it_up() {
    let mut f = Fixture::new();
    f.set_pools(&f.groups(1, &["pool/org"]), ALICE).unwrap();
    let mut transferred = Fixture::new();
    transferred.registry = f.registry.clone();
    let old = transferred.groups(2, &["pool/org"]);
    transferred.transfer(by(ALICE, &transferred.next("bob")), &[]).unwrap();
    assert!(!transferred.is_in("pool/org"));
    assert!(transferred.set_pools(&old, ALICE).is_err(), "a statement of the owner before");
    transferred.set_pools(&transferred.groups(1, &["pool/other"]), BOB).unwrap();

    f.revoke(f.revocation().sign(&[&key(ALICE)]).unwrap()).unwrap();
    assert!(!f.is_in("pool/org"));
}

#[test]
fn a_budget_that_the_owner_did_not_set_next_changes_nothing() {
    let mut f = Fixture::new();
    let first = f.budget(1, 1_000);
    f.set_budget(&first, ALICE).unwrap();
    assert_eq!(f.budgets(), std::slice::from_ref(&first));
    let stored = f.registry.to_cbor().unwrap();
    assert_eq!(MachineOwnershipRegistry::from_cbor(&stored).unwrap(), f.registry);

    let recorded = f.registry.clone();
    let next = MachineBudget { owner_preempt: true, ..f.budget(2, 2_000) };
    for (budget, device, case) in [
        (next.clone(), BOB, "signed by another principal"),
        (MachineBudget { revision: 1, ..next.clone() }, ALICE, "the same revision"),
        (MachineBudget { revision: 3, ..next.clone() }, ALICE, "a revision left out"),
        (MachineBudget { follows: Digest32([9; 32]), ..next.clone() }, ALICE, "of another certificate"),
        (MachineBudget { signer_keyset_epoch: 2, ..next.clone() }, ALICE, "under another keyset"),
    ] {
        assert!(f.set_budget(&budget, device).is_err(), "{case} is accepted");
        assert_eq!(f.registry, recorded, "{case}");
    }

    let delegation = f.delegation("bob").sign(&[&key(ALICE)]).unwrap();
    let signed = next.sign(&[&key(BOB)]).unwrap();
    f.quorum.set_machine_budget(&mut f.registry, signed, &[delegation], NOW_MS).unwrap();
    assert_eq!(f.budgets(), [next]);
    assert!(f.set_budget(&first, ALICE).is_err(), "an earlier budget again");
}

#[test]
fn a_budget_ends_with_the_ownership_that_set_it() {
    let mut f = Fixture::new();
    f.set_budget(&f.budget(1, 1_000), ALICE).unwrap();
    let old = f.budget(2, 2_000);
    f.transfer(by(ALICE, &f.next("bob")), &[]).unwrap();
    assert_eq!(f.budgets(), []);
    assert!(f.set_budget(&old, ALICE).is_err(), "a budget of the owner before");
    f.set_budget(&f.budget(1, 3_000), BOB).unwrap();

    f.revoke(f.revocation().sign(&[&key(BOB)]).unwrap()).unwrap();
    assert_eq!(f.budgets(), []);
}

const KEK: [u8; 32] = [0x5a; 32];

fn quote(nonce: [u8; 32]) -> Vec<u8> {
    let payload = BootQuotePayload {
        host_id: id(MACHINE),
        nonce,
        profile_kind: "signed-worker-quote".into(),
        measurements_digest: Digest32([5; 32]),
        ephemeral_public_key: MessageKey::new().unwrap().public_key().to_vec(),
    };
    let envelope = CoseSign1Envelope::sign_ed25519(
        &key(MACHINE),
        id(MACHINE),
        None,
        minicbor::to_vec(payload).unwrap(),
        b"fabric-boot-quote",
    )
    .unwrap();
    minicbor::to_vec(envelope).unwrap()
}

#[tokio::test]
async fn a_revoked_machine_gets_no_kek() {
    let mut f = Fixture::new();
    let nonce = f.quorum.issue_attestation_nonce(id(MACHINE)).await.unwrap();
    f.quorum.release_kek(id(MACHINE), &quote(nonce), &KEK).await.unwrap();

    // A nonce from before the revocation is worth nothing after it.
    let nonce = f.quorum.issue_attestation_nonce(id(MACHINE)).await.unwrap();
    f.revoke(f.revocation().sign(&[&key(ALICE)]).unwrap()).unwrap();
    assert!(f.quorum.release_kek(id(MACHINE), &quote(nonce), &KEK).await.is_err());
    assert!(f.quorum.verify_boot_quote(&quote(nonce), &nonce).await.is_err());
    assert!(f.quorum.issue_attestation_nonce(id(MACHINE)).await.is_err());

    // A quorum that starts again trusts the key only until it has read the registry.
    let restarted = Fixture::new().quorum;
    let nonce = restarted.issue_attestation_nonce(id(MACHINE)).await.unwrap();
    restarted.load_revocations(&f.registry).unwrap();
    assert!(restarted.release_kek(id(MACHINE), &quote(nonce), &KEK).await.is_err());
    assert!(restarted.issue_attestation_nonce(id(MACHINE)).await.is_err());
}

#[test]
fn a_transfer_and_a_revocation_need_a_majority_of_the_voters() {
    let mut f = Fixture::new();
    f.quorum.set_voter_offline(id(VOTER), true);
    f.refuse(by(ALICE, &f.next("bob")), &[], "control quorum lost");
    let error = f.set_pools(&f.groups(1, &["pool/org"]), ALICE).unwrap_err();
    assert!(error.to_string().contains("control quorum lost"));
    let error = f.set_budget(&f.budget(1, 1_000), ALICE).unwrap_err();
    assert!(error.to_string().contains("control quorum lost"));
    let revocation = f.revocation().sign(&[&key(ALICE)]).unwrap();
    assert!(f.revoke(revocation.clone()).unwrap_err().to_string().contains("control quorum lost"));
    f.quorum.set_voter_offline(id(VOTER), false);
    f.revoke(revocation).unwrap();
}
