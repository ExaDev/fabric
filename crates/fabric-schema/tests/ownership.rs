//! Signatures of the machine ownership statements (Architecture Section 6.6).

use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use fabric_schema::cose::{CoseSign1Envelope, CoseSignEnvelope};
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::ownership::{
    MachineEnrolmentProof, MachineOwnershipCertificate, PrincipalAuthority, PrincipalKeyset,
    MACHINE_ENROLMENT_PROOF_AAD, MACHINE_OWNERSHIP_CERTIFICATE_AAD,
};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(seed: u8) -> HostId {
    HostId(key(seed).verifying_key().to_bytes())
}

/// The encoding of the neutral element of the curve, a key of low order.
fn weak_id() -> HostId {
    let mut bytes = [0; 32];
    bytes[0] = 1;
    HostId(bytes)
}

fn proof(host_id: HostId) -> MachineEnrolmentProof {
    MachineEnrolmentProof { host_id, owner_principal: PrincipalId("alice".into()), challenge: [9; 32] }
}

fn certificate() -> MachineOwnershipCertificate {
    MachineOwnershipCertificate {
        host_id: id(1),
        owner_principal: PrincipalId("alice".into()),
        ownership_epoch: 1,
        follows: Digest32([4; 32]),
        signer_keyset_epoch: 1,
    }
}

/// A signature that verifies under the neutral element for every message: `R` is that element and `s` is zero.
fn signature_without_a_key() -> Vec<u8> {
    let mut signature = vec![0; 64];
    signature[0] = 1;
    signature
}

#[test]
fn an_enrolment_proof_verifies_only_under_the_key_that_it_names() {
    let signed = proof(id(1)).sign(&key(1)).unwrap();
    assert_eq!(MachineEnrolmentProof::verify(&signed).unwrap(), proof(id(1)));
    assert!(proof(id(1)).sign(&key(2)).is_err());

    let payload = || minicbor::to_vec(proof(id(1))).unwrap();
    let sign = |signer: u8, kid, aad: &[u8]| {
        CoseSign1Envelope::sign_ed25519(&key(signer), kid, None, payload(), aad).unwrap()
    };
    MachineEnrolmentProof::verify(&sign(1, id(1), MACHINE_ENROLMENT_PROOF_AAD)).unwrap();
    for (envelope, case) in [
        (sign(2, id(1), MACHINE_ENROLMENT_PROOF_AAD), "a signature by another key"),
        (sign(1, id(2), MACHINE_ENROLMENT_PROOF_AAD), "a kid other than the host"),
        (sign(1, id(1), b"fabric-boot-quote"), "a signature for another purpose"),
    ] {
        assert!(MachineEnrolmentProof::verify(&envelope).is_err(), "{case} is accepted");
    }

    let mut altered = signed;
    altered.payload = minicbor::to_vec(MachineEnrolmentProof {
        owner_principal: PrincipalId("bob".into()),
        ..proof(id(1))
    })
    .unwrap();
    assert!(MachineEnrolmentProof::verify(&altered).is_err());
}

#[test]
fn nobody_signs_for_a_weak_key() {
    let forged = CoseSign1Envelope {
        payload: minicbor::to_vec(proof(weak_id())).unwrap(),
        signature: signature_without_a_key(),
        ..CoseSign1Envelope::sign_ed25519(&key(1), weak_id(), None, Vec::new(), &[]).unwrap()
    };
    let refusal = MachineEnrolmentProof::verify(&forged).unwrap_err().to_string();
    assert!(refusal.contains("weak"), "{refusal}");

    let mut forged = CoseSignEnvelope::sign_ed25519_multi(
        &[(weak_id(), &key(1))],
        None,
        minicbor::to_vec(certificate()).unwrap(),
        MACHINE_OWNERSHIP_CERTIFICATE_AAD,
    )
    .unwrap();
    forged.signatures[0].signature = signature_without_a_key();
    let refusal = MachineOwnershipCertificate::verify(&forged).unwrap_err().to_string();
    assert!(refusal.contains("weak"), "{refusal}");

    let keyset = PrincipalKeyset {
        principal: PrincipalId("alice".into()),
        keyset_epoch: 1,
        authority: PrincipalAuthority::User { device_keys: vec![weak_id()] },
    };
    assert!(keyset.validate().is_err());
}

#[test]
fn a_certificate_names_each_signer_once_and_needs_every_signature() {
    let signed = certificate().sign(&[&key(1), &key(2), &key(1)]).unwrap();
    let (read, signers) = MachineOwnershipCertificate::verify(&signed).unwrap();
    assert_eq!(read, certificate());
    assert_eq!(signers, BTreeSet::from([id(1), id(2)]));

    let mut altered = signed.clone();
    altered.signatures[1].signature[0] ^= 1;
    assert!(MachineOwnershipCertificate::verify(&altered).is_err());

    let mut altered = signed;
    altered.payload =
        minicbor::to_vec(MachineOwnershipCertificate { ownership_epoch: 2, ..certificate() }).unwrap();
    assert!(MachineOwnershipCertificate::verify(&altered).is_err());

    let before_day0 = MachineOwnershipCertificate { ownership_epoch: 0, ..certificate() };
    assert!(MachineOwnershipCertificate::verify(&before_day0.sign(&[&key(1)]).unwrap()).is_err());
}
