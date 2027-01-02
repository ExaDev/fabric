//! Signed statements that bind a machine to its owner (Architecture Section 6.6).
//!
//! A machine that joins proves that it holds its key with a [`MachineEnrolmentProof`], and its owner answers with a [`MachineOwnershipCertificate`]. Each transfer adds a certificate signed by the owner that gives the machine up, and a [`MachineRevocation`] ends the ownership for good. A [`MachineAdminDelegation`] lets another principal sign these in the place of the owner. The functions here establish who signed a statement. Whether those signers speak for a principal is for the holder of the [`PrincipalKeyset`]s to decide.
//!
//! The payloads are CBOR maps with integer keys; new fields take the next unused key, so a reader that predates one skips it.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{SigningKey, VerifyingKey};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use crate::cose::{CoseProtectedHeader, CoseSign1Envelope, CoseSignEnvelope};
use crate::identity::{HostId, MachineOwnership, PoolPath, PrincipalId};
use crate::lease::Digest32;
use crate::SchemaError;

/// External AAD that the signature of a [`MachineEnrolmentProof`] covers.
pub const MACHINE_ENROLMENT_PROOF_AAD: &[u8] = b"fabric/machine/enrolment-proof/v1";

/// External AAD that every signature of a [`MachineOwnershipCertificate`] covers.
pub const MACHINE_OWNERSHIP_CERTIFICATE_AAD: &[u8] = b"fabric/machine/ownership-certificate/v1";

/// External AAD that every signature of a [`MachineAdminDelegation`] covers.
pub const MACHINE_ADMIN_DELEGATION_AAD: &[u8] = b"fabric/machine/admin-delegation/v1";

/// Content type of an envelope whose payload is a [`MachineAdminDelegation`].
pub const MACHINE_ADMIN_DELEGATION_CONTENT_TYPE: &str =
    "application/fabric-machine-admin-delegation+cbor";

/// External AAD that every signature of a [`MachineRevocation`] covers.
pub const MACHINE_REVOCATION_AAD: &[u8] = b"fabric/machine/revocation/v1";

/// Content type of an envelope whose payload is a [`MachineRevocation`].
pub const MACHINE_REVOCATION_CONTENT_TYPE: &str = "application/fabric-machine-revocation+cbor";

/// External AAD that every signature of a [`MachinePools`] covers.
pub const MACHINE_POOLS_AAD: &[u8] = b"fabric/machine/pools/v1";

/// Content type of an envelope whose payload is a [`MachinePools`].
pub const MACHINE_POOLS_CONTENT_TYPE: &str = "application/fabric-machine-pools+cbor";

/// `revision` of the first [`MachinePools`] and of the first [`MachineBudget`] under a certificate.
pub const FIRST_REVISION: u64 = 1;

/// External AAD that every signature of a [`MachineBudget`] covers.
pub const MACHINE_BUDGET_AAD: &[u8] = b"fabric/machine/budget/v1";

/// Content type of an envelope whose payload is a [`MachineBudget`].
pub const MACHINE_BUDGET_CONTENT_TYPE: &str = "application/fabric-machine-budget+cbor";

/// External AAD that every signature of a [`PrincipalKeyset`] covers.
pub const PRINCIPAL_KEYSET_AAD: &[u8] = b"fabric/principal/keyset/v1";

/// Content type of an envelope whose payload is a [`PrincipalKeyset`].
pub const PRINCIPAL_KEYSET_CONTENT_TYPE: &str = "application/fabric-principal-keyset+cbor";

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

/// Sign `statement` with every one of `device_keys`.
fn sign_statement<T: Encode<()>>(
    statement: &T,
    device_keys: &[&SigningKey],
    content_type: &str,
    aad: &[u8],
) -> Result<CoseSignEnvelope, SchemaError> {
    let signers: Vec<_> = device_keys
        .iter()
        .map(|key| (HostId(key.verifying_key().to_bytes()), *key))
        .collect();
    CoseSignEnvelope::sign_ed25519_multi(&signers, Some(content_type), encode(statement)?, aad)
}

/// The statement in `envelope` and the device keys that signed it, each once. Fails unless every signature verifies.
fn verify_statement<T: for<'b> Decode<'b, ()>>(
    envelope: &CoseSignEnvelope,
    aad: &[u8],
) -> Result<(T, BTreeSet<HostId>), SchemaError> {
    let mut keys = BTreeMap::new();
    for entry in &envelope.signatures {
        let header: CoseProtectedHeader = decode(&entry.protected_bytes)?;
        let kid = header.kid.ok_or_else(|| SchemaError::ObligationFailed {
            obligation: 3,
            reason: "COSE_Sign entry missing kid".into(),
        })?;
        keys.insert(kid, signing_identity(kid)?);
    }
    let signers = envelope.verify_ed25519_all(&keys, &[], aad)?;
    Ok((decode(&envelope.payload)?, signers.into_iter().collect()))
}

/// Digest of a signed statement that a later one follows, over the payload bytes that its signature covers.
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
        sign_statement(
            self,
            device_keys,
            MACHINE_OWNERSHIP_CERTIFICATE_CONTENT_TYPE,
            MACHINE_OWNERSHIP_CERTIFICATE_AAD,
        )
    }

    /// The certificate in `envelope` and the device keys that signed it, each once.
    ///
    /// Every signature has to verify. The signers are not checked against any principal, so the certificate means nothing until the caller has done that.
    pub fn verify(envelope: &CoseSignEnvelope) -> Result<(Self, BTreeSet<HostId>), SchemaError> {
        let (certificate, signers): (Self, _) =
            verify_statement(envelope, MACHINE_OWNERSHIP_CERTIFICATE_AAD)?;
        certificate.owner_principal.validate()?;
        if certificate.ownership_epoch < MachineOwnership::DAY0_EPOCH {
            return Err(SchemaError::InvalidOwnership(format!(
                "ownership epoch {} is before Day 0",
                certificate.ownership_epoch
            )));
        }
        Ok((certificate, signers))
    }
}

/// Permission for `delegate` to administer one machine in the place of its owner (`machine.admin`), exchanged as a `COSE_Sign` envelope.
///
/// The owner signs the first delegation of a chain, and the delegate of each one signs the next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MachineAdminDelegation {
    #[n(1)]
    pub host_id: HostId,
    /// [`statement_digest`] of the present certificate of the machine for the first delegation of a chain, and of the delegation before it for each later one. A transfer thus ends every delegation.
    #[n(2)]
    pub follows: Digest32,
    #[n(3)]
    pub delegate: PrincipalId,
    /// [`PrincipalKeyset::keyset_epoch`] of the principal that signs, when it signed.
    #[n(4)]
    pub signer_keyset_epoch: u64,
    /// Unix time in milliseconds from which the delegation is no longer valid. It is not later than that of the delegation before it.
    #[n(5)]
    pub expires_at_ms: u64,
    /// How many delegations may come after this one. It is less than that of the delegation before it.
    #[n(6)]
    pub further_hops: u32,
}

impl MachineAdminDelegation {
    /// Sign this delegation with one or more device keys of the principal that delegates.
    pub fn sign(&self, device_keys: &[&SigningKey]) -> Result<CoseSignEnvelope, SchemaError> {
        sign_statement(
            self,
            device_keys,
            MACHINE_ADMIN_DELEGATION_CONTENT_TYPE,
            MACHINE_ADMIN_DELEGATION_AAD,
        )
    }

    /// The delegation in `envelope` and the device keys that signed it, each once.
    ///
    /// Every signature has to verify. The caller checks the signers, the time and the place in the chain.
    pub fn verify(envelope: &CoseSignEnvelope) -> Result<(Self, BTreeSet<HostId>), SchemaError> {
        let (delegation, signers): (Self, _) =
            verify_statement(envelope, MACHINE_ADMIN_DELEGATION_AAD)?;
        delegation.delegate.validate()?;
        Ok((delegation, signers))
    }
}

/// The end of the ownership of a machine whose key nobody may trust again, such as a stolen one, exchanged as a `COSE_Sign` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MachineRevocation {
    #[n(1)]
    pub host_id: HostId,
    /// [`statement_digest`] of the present certificate of the machine.
    #[n(2)]
    pub follows: Digest32,
    /// [`PrincipalKeyset::keyset_epoch`] of the principal that signs, when it signed.
    #[n(3)]
    pub signer_keyset_epoch: u64,
}

impl MachineRevocation {
    /// Sign this revocation with one or more device keys of the principal that issues it.
    pub fn sign(&self, device_keys: &[&SigningKey]) -> Result<CoseSignEnvelope, SchemaError> {
        sign_statement(
            self,
            device_keys,
            MACHINE_REVOCATION_CONTENT_TYPE,
            MACHINE_REVOCATION_AAD,
        )
    }

    /// The revocation in `envelope` and the device keys that signed it, each once.
    ///
    /// Every signature has to verify. The caller checks that the signers speak for the owner.
    pub fn verify(envelope: &CoseSignEnvelope) -> Result<(Self, BTreeSet<HostId>), SchemaError> {
        verify_statement(envelope, MACHINE_REVOCATION_AAD)
    }
}

/// Every machine group that a machine is enrolled in, exchanged as a `COSE_Sign` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MachinePools {
    #[n(1)]
    pub host_id: HostId,
    /// [`statement_digest`] of the present certificate of the machine. A transfer thus takes the machine out of every group.
    #[n(2)]
    pub follows: Digest32,
    /// [`FIRST_REVISION`] for the first statement under a certificate, and one more for each later one, so that an earlier one cannot be recorded again.
    #[n(3)]
    pub revision: u64,
    /// The groups, each once. The machine is also in every group above one of these.
    #[n(4)]
    pub pools: Vec<PoolPath>,
    /// [`PrincipalKeyset::keyset_epoch`] of the principal that signs, when it signed.
    #[n(5)]
    pub signer_keyset_epoch: u64,
}

impl MachinePools {
    /// Sign this statement with one or more device keys of the principal that enrols the machine.
    pub fn sign(&self, device_keys: &[&SigningKey]) -> Result<CoseSignEnvelope, SchemaError> {
        sign_statement(self, device_keys, MACHINE_POOLS_CONTENT_TYPE, MACHINE_POOLS_AAD)
    }

    /// The statement in `envelope` and the device keys that signed it, each once.
    ///
    /// Every signature has to verify. The caller checks that the signers speak for the owner.
    pub fn verify(envelope: &CoseSignEnvelope) -> Result<(Self, BTreeSet<HostId>), SchemaError> {
        let (statement, signers): (Self, _) = verify_statement(envelope, MACHINE_POOLS_AAD)?;
        statement.pools.iter().try_for_each(PoolPath::validate)?;
        if statement.pools.iter().collect::<BTreeSet<_>>().len() != statement.pools.len() {
            return Err(SchemaError::InvalidOwnership("a machine group is listed twice".into()));
        }
        if statement.revision < FIRST_REVISION {
            return Err(SchemaError::InvalidOwnership("the revision is before the first one".into()));
        }
        Ok((statement, signers))
    }
}

/// What the owner of a machine lets guests take from it, exchanged as a `COSE_Sign` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MachineBudget {
    #[n(1)]
    pub host_id: HostId,
    /// [`statement_digest`] of the present certificate of the machine. A transfer thus ends the budget.
    #[n(2)]
    pub follows: Digest32,
    /// [`FIRST_REVISION`] for the first budget under a certificate, and one more for each later one, so that an earlier one cannot be recorded again.
    #[n(3)]
    pub revision: u64,
    /// CPU that all guests together may take, in thousandths of a core. Without a value it is not limited.
    #[n(4)]
    pub cpu_millis: Option<u64>,
    /// Memory that all guests together may take. Without a value it is not limited.
    #[n(5)]
    pub mem_bytes: Option<u64>,
    /// Whether the owner takes the whole machine back for now (`owner_preempt = immediate`). It then takes no guest, and those that it has make way. A later budget opens the machine again.
    #[n(6)]
    pub owner_preempt: bool,
    /// [`PrincipalKeyset::keyset_epoch`] of the principal that signs, when it signed.
    #[n(7)]
    pub signer_keyset_epoch: u64,
}

impl MachineBudget {
    /// Sign this budget with one or more device keys of the principal that sets it.
    pub fn sign(&self, device_keys: &[&SigningKey]) -> Result<CoseSignEnvelope, SchemaError> {
        sign_statement(self, device_keys, MACHINE_BUDGET_CONTENT_TYPE, MACHINE_BUDGET_AAD)
    }

    /// The budget in `envelope` and the device keys that signed it, each once.
    ///
    /// Every signature has to verify. The caller checks that the signers speak for the owner.
    pub fn verify(envelope: &CoseSignEnvelope) -> Result<(Self, BTreeSet<HostId>), SchemaError> {
        let (budget, signers): (Self, _) = verify_statement(envelope, MACHINE_BUDGET_AAD)?;
        if budget.revision < FIRST_REVISION {
            return Err(SchemaError::InvalidOwnership("the revision is before the first one".into()));
        }
        Ok((budget, signers))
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
    /// Users and other groups, of whom `threshold` sign together. A member that is a group signs as that group does.
    #[n(1)]
    Group {
        #[n(1)]
        threshold: u32,
        #[n(2)]
        members: Vec<PrincipalId>,
    },
}

/// The keys that sign for a principal.
///
/// The control quorum records the first keyset. Each later one is exchanged as a `COSE_Sign` envelope that the keyset before it signs.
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

    /// Sign this keyset, which replaces another, with device keys that speak for the principal under the present one.
    pub fn sign(&self, device_keys: &[&SigningKey]) -> Result<CoseSignEnvelope, SchemaError> {
        sign_statement(self, device_keys, PRINCIPAL_KEYSET_CONTENT_TYPE, PRINCIPAL_KEYSET_AAD)
    }

    /// The keyset in `envelope` and the device keys that signed it, each once.
    ///
    /// Every signature has to verify. The caller checks that the signers speak for the principal.
    pub fn verify(envelope: &CoseSignEnvelope) -> Result<(Self, BTreeSet<HostId>), SchemaError> {
        let (keyset, signers): (Self, _) = verify_statement(envelope, PRINCIPAL_KEYSET_AAD)?;
        keyset.validate()?;
        Ok((keyset, signers))
    }

    /// Check the properties a keyset has on its own: a valid principal and an epoch, and for a user at least one device, each with a usable key that is listed once. A group needs a threshold that its members can reach, and lists each of them once.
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
            PrincipalAuthority::Group { threshold, members } => {
                if members.iter().collect::<BTreeSet<_>>().len() != members.len() {
                    return refused("it lists a member twice");
                }
                if *threshold == 0 || !usize::try_from(*threshold).is_ok_and(|t| t <= members.len()) {
                    return refused("its members cannot reach its threshold, or it has none");
                }
                members.iter().try_for_each(PrincipalId::validate)
            }
        }
    }
}
