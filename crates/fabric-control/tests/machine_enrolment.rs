//! Day-0 enrolment of a machine under an owner that signs for it (Architecture Section 6.6).

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_control::ControlQuorum;
use fabric_schema::cose::{CoseSign1Envelope, CoseSignEnvelope};
use fabric_schema::identity::{HostId, MachineOwnership, PrincipalId};
use fabric_schema::ownership::{
    statement_digest, MachineEnrolmentProof, MachineOwnershipCertificate, PrincipalAuthority,
    PrincipalKeyset,
};
use fabric_traits::{AttestationVerifier, FabricError};

const MACHINE: u8 = 1;
const ALICE_LAPTOP: u8 = 10;
const ALICE_PHONE: u8 = 11;
const BOB: u8 = 20;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(seed: u8) -> HostId {
    HostId(key(seed).verifying_key().to_bytes())
}

fn principal(name: &str) -> PrincipalId {
    PrincipalId(name.into())
}

fn user(name: &str, devices: &[u8]) -> PrincipalKeyset {
    PrincipalKeyset {
        principal: principal(name),
        keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        authority: PrincipalAuthority::User { device_keys: devices.iter().map(|d| id(*d)).collect() },
    }
}

fn voters() -> Vec<HostId> {
    [101, 102, 103].map(id).to_vec()
}

struct Fixture {
    quorum: ControlQuorum,
    registry: MachineOwnershipRegistry,
}

impl Fixture {
    fn new() -> Self {
        Self::over(MachineOwnershipRegistry::default())
    }

    /// A fixture whose machines have the owners that `registry` holds already.
    fn over(mut registry: MachineOwnershipRegistry) -> Self {
        let quorum = ControlQuorum::new(voters()[0], voters(), BTreeMap::new());
        quorum.register_principal(&mut registry, user("alice", &[ALICE_LAPTOP, ALICE_PHONE])).unwrap();
        quorum.register_principal(&mut registry, user("bob", &[BOB])).unwrap();
        Self { quorum, registry }
    }

    /// The proof of the machine that it joins under `owner`, for a new challenge.
    fn proof(&self, owner: &str) -> CoseSign1Envelope {
        let challenge = self.quorum.issue_enrolment_challenge(id(MACHINE)).unwrap();
        proof_for(owner, challenge)
    }

    fn enrol(
        &mut self,
        proof: &CoseSign1Envelope,
        certificate: CoseSignEnvelope,
    ) -> Result<MachineOwnership, FabricError> {
        self.quorum.enrol_machine(&mut self.registry, proof, certificate)
    }

    /// Enrol with a request that has to be refused, and check that it changed nothing.
    fn refuse(&mut self, proof: &CoseSign1Envelope, certificate: CoseSignEnvelope, reason: &str) {
        let before = self.registry.clone();
        let error = self.enrol(proof, certificate).expect_err(reason).to_string();
        assert!(error.contains(reason), "refused with '{error}' instead of '{reason}'");
        assert_eq!(self.registry, before);
    }
}

fn proof_for(owner: &str, challenge: [u8; 32]) -> CoseSign1Envelope {
    MachineEnrolmentProof { host_id: id(MACHINE), owner_principal: principal(owner), challenge }
        .sign(&key(MACHINE))
        .unwrap()
}

fn certificate(owner: &str, proof: &CoseSign1Envelope) -> MachineOwnershipCertificate {
    MachineOwnershipCertificate {
        host_id: id(MACHINE),
        owner_principal: principal(owner),
        ownership_epoch: MachineOwnership::DAY0_EPOCH,
        follows: statement_digest(&proof.payload),
        signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
    }
}

fn owned_by(owner: &str) -> MachineOwnership {
    MachineOwnership { host_id: id(MACHINE), owner_principal: principal(owner), ownership_epoch: 1 }
}

#[test]
fn any_device_of_the_owner_certifies_a_machine_that_proves_its_key() {
    for device in [ALICE_LAPTOP, ALICE_PHONE] {
        let mut f = Fixture::new();
        let proof = f.proof("alice");
        let signed = certificate("alice", &proof).sign(&[&key(device)]).unwrap();
        assert_eq!(f.enrol(&proof, signed.clone()).unwrap(), owned_by("alice"));
        assert_eq!(f.registry.owners().collect::<Vec<_>>(), [&owned_by("alice")]);
        assert_eq!(f.registry.certificate(&id(MACHINE)), Some(&signed));

        let stored = f.registry.to_cbor().unwrap();
        assert_eq!(MachineOwnershipRegistry::from_cbor(&stored).unwrap(), f.registry);
    }
}

#[test]
fn a_challenge_enrols_one_machine_once() {
    let mut f = Fixture::new();
    let stale = f.proof("alice");
    let proof = f.proof("alice");
    let sign = |proof: &CoseSign1Envelope| certificate("alice", proof).sign(&[&key(ALICE_LAPTOP)]).unwrap();
    f.refuse(&stale, sign(&stale), "answers no open challenge");

    // A refused attempt leaves the challenge open.
    f.refuse(&proof, certificate("alice", &proof).sign(&[&key(BOB)]).unwrap(), "'alice' did not sign");
    let empty = f.registry.clone();
    f.enrol(&proof, sign(&proof)).unwrap();

    f.registry = empty;
    f.refuse(&proof, sign(&proof), "answers no open challenge");
}

#[tokio::test]
async fn an_attestation_nonce_and_an_enrolment_challenge_do_not_replace_each_other() {
    let mut f = Fixture::new();
    let proof = f.proof("alice");
    let nonce = f.quorum.issue_attestation_nonce(id(MACHINE)).await.unwrap();
    let answered = proof_for("alice", nonce);
    let sign = |proof: &CoseSign1Envelope| certificate("alice", proof).sign(&[&key(ALICE_LAPTOP)]).unwrap();
    f.refuse(&answered, sign(&answered), "answers no open challenge");
    f.enrol(&proof, sign(&proof)).unwrap();
}

#[test]
fn a_certificate_that_does_not_follow_the_proof_is_refused() {
    let mut f = Fixture::new();
    let proof = f.proof("alice");
    let valid = certificate("alice", &proof);
    let alice = key(ALICE_LAPTOP);

    // Bob takes the proof that names Alice and certifies the machine for himself.
    f.refuse(&proof, certificate("bob", &proof).sign(&[&key(BOB)]).unwrap(), "does not follow the proof");
    let other_host = MachineOwnershipCertificate { host_id: id(2), ..valid.clone() };
    f.refuse(&proof, other_host.sign(&[&alice]).unwrap(), "does not follow the proof");
    let other_proof = MachineOwnershipCertificate { follows: statement_digest(b"another"), ..valid.clone() };
    f.refuse(&proof, other_proof.sign(&[&alice]).unwrap(), "does not follow the proof");
    let later = MachineOwnershipCertificate { ownership_epoch: 2, ..valid.clone() };
    f.refuse(&proof, later.sign(&[&alice]).unwrap(), "not one of Day 0");
    let other_keyset = MachineOwnershipCertificate { signer_keyset_epoch: 2, ..valid };
    f.refuse(&proof, other_keyset.sign(&[&alice]).unwrap(), "under another keyset");

    let proof = f.proof("carol");
    f.refuse(&proof, certificate("carol", &proof).sign(&[&alice]).unwrap(), "'carol' has no keyset");
}

#[test]
fn a_machine_keeps_its_owner_with_or_without_a_certificate() {
    // A stored registry in which the machine has an owner and no certificate: key 1 holds the owners.
    let stored = minicbor::to_vec(BTreeMap::from([(1_u8, [owned_by("alice")])])).unwrap();
    let mut f = Fixture::over(MachineOwnershipRegistry::from_cbor(&stored).unwrap());
    let proof = f.proof("bob");
    f.refuse(&proof, certificate("bob", &proof).sign(&[&key(BOB)]).unwrap(), "owned by 'alice'");

    // The owner on record can certify the machine afterwards, once.
    let proof = f.proof("alice");
    f.enrol(&proof, certificate("alice", &proof).sign(&[&key(ALICE_PHONE)]).unwrap()).unwrap();
    let proof = f.proof("alice");
    let again = certificate("alice", &proof).sign(&[&key(ALICE_PHONE)]).unwrap();
    f.refuse(&proof, again, "already has a certificate");
}

#[test]
fn a_registration_never_replaces_the_keys_of_a_principal() {
    let mut f = Fixture::new();
    let recorded = f.registry.clone();
    f.quorum
        .register_principal(&mut f.registry, user("alice", &[ALICE_LAPTOP, ALICE_PHONE]))
        .unwrap();
    for (keyset, case) in [
        (user("alice", &[30]), "other keys for a known principal"),
        (user("carol", &[BOB]), "a key of another principal"),
        (PrincipalKeyset { keyset_epoch: 2, ..user("carol", &[30]) }, "a first keyset of epoch 2"),
        (user("carol", &[]), "no key"),
        (user("carol", &[30, 30]), "one key twice"),
        (user("Carol", &[30]), "an invalid principal"),
    ] {
        assert!(f.quorum.register_principal(&mut f.registry, keyset).is_err(), "{case} is accepted");
    }
    assert_eq!(f.registry, recorded);
}

#[test]
fn nothing_is_recorded_without_a_majority_of_the_voters() {
    let mut f = Fixture::new();
    let proof = f.proof("alice");
    let signed = certificate("alice", &proof).sign(&[&key(ALICE_LAPTOP)]).unwrap();
    f.quorum.set_voter_offline(voters()[1], true);
    f.quorum.set_voter_offline(voters()[2], true);
    f.refuse(&proof, signed.clone(), "control quorum lost");
    assert!(f.quorum.issue_enrolment_challenge(id(MACHINE)).is_err());
    assert!(f.quorum.register_principal(&mut f.registry, user("carol", &[30])).is_err());

    f.quorum.set_voter_offline(voters()[1], false);
    f.enrol(&proof, signed).unwrap();
}
