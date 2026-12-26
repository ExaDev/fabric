//! Signed statements that bind a machine to its owner (Architecture Section 6.6).
//!
//! A machine that joins proves that it holds its key with a [`MachineEnrolmentProof`], and its owner answers with a [`MachineOwnershipCertificate`]. Each transfer adds a certificate signed by the owner that gives the machine up. The functions here establish who signed a statement. Whether those signers speak for a principal is for the holder of the [`PrincipalKeyset`]s to decide.
//!
//! The payloads are CBOR maps with integer keys; new fields take the next unused key, so a reader that predates one skips it.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{SigningKey, VerifyingKey};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use crate::cose::{CoseProtectedHeader, CoseSign1Envelope, CoseSignEnvelope};
use crate::identity::{HostId, MachineOwnership, PrincipalId};
use crate::lease::Digest32;
use crate::SchemaError;

/// External AAD that the signature of a [`MachineEnrolmentProof`] covers.
pub const MACHINE_ENROLMENT_PROOF_AAD: &[u8] = b"fabric/machine/enrolment-proof/v1";

/// External AAD that every signature of a [`MachineOwnershipCertificate`] covers.
pub const MACHINE_OWNERSHIP_CERTIFICATE_AAD: &[u8] = b"fabric/machine/ownership-certificate/v1";

/// Content type of an envelope whose payload is a [`MachineEnrolmentProof`].
pub const MACHINE_ENROLMENT_PROOF_CONTENT_TYPE: &str = "application/fabric-machine-enrolment-proof+cbor";

/// Content type of an envelope whose payload is a [`MachineOwnershipCertificate`].
pub const MACHINE_OWNERSHIP_CERTIFICATE_CONTENT_TYPE: &str =
    "application/fabric-machine-ownership-certificate+cbor";

/// The Ed25519 key that `id` is, for an identity that is a public key.
///
/// Fails for bytes that are no key, and for a key of low order, because a signature made without any private key verifies under one.
fn signing_identity(id: HostId) -> Result<VerifyingKey, SchemaError> {
    let refused = |reason: &str| SchemaError::ObligationFailed { obligation: 3, reason: reason.into() };
    let key = VerifyingKey::from_bytes(&id.0)
        .map_err(|_| refused("the signer identity is not an Ed25519 public key"))?;
    if key.is_weak() {
        return Err(refused("the signer identity is a weak Ed25519 public key"));
    }
    Ok(key)
}

fn encode<T: Encode<()>>(value: &T) -> Result<Vec<u8>, SchemaError> {
    minicbor::to_vec(value).map_err(|e| SchemaError::CborEncode(e.to_string()))
}

fn decode<'b, T: Decode<'b, ()>>(bytes: &'b [u8]) -> Result<T, SchemaError> {
    minicbor::decode(bytes).map_err(|e| SchemaError::CborDecode(e.to_string()))
}

/// Digest of a signed statement that a later [`MachineOwnershipCertificate`] follows, over the payload bytes that its signature covers.
pub fn statement_digest(payload: &[u8]) -> Digest32 {
    Digest32(*blake3::hash(payload).as_bytes())
}

/// What a joining machine signs with its host key, exchanged as a `COSE_Sign1` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MachineEnrolmentProof {
    /// The host key, which is also the key that verifies the proof.
    #[n(1)]
    pub host_id: HostId,
    /// The owner that the machine joins under. It is signed so that a proof taken in transit cannot enrol the machine for somebody else.
    #[n(2)]
    pub owner_principal: PrincipalId,
    /// The value that the control quorum issued for this enrolment.
    #[cbor(n(3), with = "minicbor::bytes")]
    pub challenge: [u8; 32],
}

impl MachineEnrolmentProof {
    /// Sign this proof with the host key. Fails when `host_key` is not the key of `host_id`.
    pub fn sign(&self, host_key: &SigningKey) -> Result<CoseSign1Envelope, SchemaError> {
        if host_key.verifying_key().to_bytes() != self.host_id.0 {
            return Err(SchemaError::InvalidOwnership("the signing key is not the key of the host".into()));
        }
        CoseSign1Envelope::sign_ed25519(
            host_key,
            self.host_id,
            Some(MACHINE_ENROLMENT_PROOF_CONTENT_TYPE),
            encode(self)?,
            MACHINE_ENROLMENT_PROOF_AAD,
        )
    }

    /// The proof in `envelope`, once the key that it names has been shown to have signed it.
    ///
    /// The caller checks that `challenge` is the one it issued.
    pub fn verify(envelope: &CoseSign1Envelope) -> Result<Self, SchemaError> {
        let proof: Self = decode(&envelope.payload)?;
        let key = signing_identity(proof.host_id)?;
        let header = envelope.verify_ed25519(&key, MACHINE_ENROLMENT_PROOF_AAD)?;
        if header.kid != Some(proof.host_id) {
            return Err(SchemaError::ObligationFailed {
                obligation: 3,
                reason: "the kid of an enrolment proof is not its host".into(),
            });
        }
        proof.owner_principal.validate()?;
        Ok(proof)
    }
}

/// The owner of a machine from one `ownership_epoch` on, exchanged as a `COSE_Sign` envelope.
///
/// The named owner signs the certificate of [`MachineOwnership::DAY0_EPOCH`]. The owner that gives the machine up signs each later one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MachineOwnershipCertificate {
    #[n(1)]
    pub host_id: HostId,
    #[n(2)]
    pub owner_principal: PrincipalId,
    #[n(3)]
    pub ownership_epoch: u64,
    /// [`statement_digest`] of the enrolment proof at Day 0, and of the certificate one epoch earlier after that. It ties the certificate to one enrolment, so that it says nothing about another.
    #[n(4)]
    pub follows: Digest32,
    /// [`PrincipalKeyset::keyset_epoch`] of the principal that signs, when it signed.
    #[n(5)]
    pub signer_keyset_epoch: u64,
}

impl MachineOwnershipCertificate {
    /// The ownership that this certificate states.
    pub fn ownership(&self) -> MachineOwnership {
        MachineOwnership {
            host_id: self.host_id,
            owner_principal: self.owner_principal.clone(),
            ownership_epoch: self.ownership_epoch,
        }
    }

    /// Sign this certificate with one or more device keys of the principal that issues it.
    pub fn sign(&self, device_keys: &[&SigningKey]) -> Result<CoseSignEnvelope, SchemaError> {
        let signers: Vec<_> = device_keys
            .iter()
            .map(|key| (HostId(key.verifying_key().to_bytes()), *key))
            .collect();
        CoseSignEnvelope::sign_ed25519_multi(
            &signers,
            Some(MACHINE_OWNERSHIP_CERTIFICATE_CONTENT_TYPE),
            encode(self)?,
            MACHINE_OWNERSHIP_CERTIFICATE_AAD,
        )
    }

    /// The certificate in `envelope` and the device keys that signed it, each once.
    ///
    /// Every signature has to verify. The signers are not checked against any principal, so the certificate means nothing until the caller has done that.
    pub fn verify(envelope: &CoseSignEnvelope) -> Result<(Self, BTreeSet<HostId>), SchemaError> {
        let mut keys = BTreeMap::new();
        for entry in &envelope.signatures {
            let header: CoseProtectedHeader = decode(&entry.protected_bytes)?;
            let kid = header.kid.ok_or_else(|| SchemaError::ObligationFailed {
                obligation: 3,
                reason: "COSE_Sign entry missing kid".into(),
            })?;
            keys.insert(kid, signing_identity(kid)?);
        }
        let signers = envelope.verify_ed25519_all(&keys, &[], MACHINE_OWNERSHIP_CERTIFICATE_AAD)?;
        let certificate: Self = decode(&envelope.payload)?;
        certificate.owner_principal.validate()?;
        if certificate.ownership_epoch < MachineOwnership::DAY0_EPOCH {
            return Err(SchemaError::InvalidOwnership(format!(
                "ownership epoch {} is before Day 0",
                certificate.ownership_epoch
            )));
        }
        Ok((certificate, signers.into_iter().collect()))
    }
}

/// How the signatures of its members add up to a signature of a principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub enum PrincipalAuthority {
    /// One person with one or more devices, any one of which signs alone.
    #[n(0)]
    User {
        #[n(1)]
        device_keys: Vec<HostId>,
    },
}

/// The keys that sign for a principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PrincipalKeyset {
    #[n(1)]
    pub principal: PrincipalId,
    /// [`Self::FIRST_EPOCH`] for the first keyset of a principal; each change raises it by one.
    #[n(2)]
    pub keyset_epoch: u64,
    #[n(3)]
    pub authority: PrincipalAuthority,
}

impl PrincipalKeyset {
    pub const FIRST_EPOCH: u64 = 1;

    /// Check the properties a keyset has on its own: a valid principal, an epoch, and at least one device, each with a usable key that is listed once.
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.principal.validate()?;
        let refused = |reason: &str| {
            Err(SchemaError::InvalidOwnership(format!("keyset of '{}': {reason}", self.principal.0)))
        };
        if self.keyset_epoch < Self::FIRST_EPOCH {
            return refused("its epoch is before the first one");
        }
        match &self.authority {
            PrincipalAuthority::User { device_keys } => {
                if device_keys.is_empty() {
                    return refused("it has no device key");
                }
                if device_keys.iter().collect::<BTreeSet<_>>().len() != device_keys.len() {
                    return refused("it lists a device key twice");
                }
                device_keys.iter().try_for_each(|key| signing_identity(*key).map(|_| ()))
            }
        }
    }
}
