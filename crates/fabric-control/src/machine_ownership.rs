//! Which principal owns each enrolled machine (Architecture Section 6.6).

use std::collections::BTreeMap;

use fabric_schema::cose::{CoseSign1Envelope, CoseSignEnvelope};
use fabric_schema::identity::{HostId, MachineOwnership, PrincipalId};
use fabric_schema::ownership::{
    statement_digest, MachineEnrolmentProof, MachineOwnershipCertificate, PrincipalKeyset,
};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::principals::PrincipalDirectory;

/// The owner of each enrolled machine, the certificate that states it, and the principals whose keys sign certificates.
///
/// A host has at most one owner, and one that was enrolled without an owner is absent. A host that [`Self::bind_at_enrolment`] bound has no certificate until [`crate::ControlQuorum::enrol_machine`] records one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachineOwnershipRegistry {
    owners: BTreeMap<HostId, MachineOwnership>,
    certificates: BTreeMap<HostId, CoseSignEnvelope>,
    principals: PrincipalDirectory,
}

/// Stored form of a [`MachineOwnershipRegistry`]: a CBOR map with integer keys, additive as for [`MachineOwnership`].
#[derive(Encode, Decode)]
#[cbor(map)]
struct StoredRegistry {
    #[n(1)]
    owners: Vec<MachineOwnership>,
    #[cbor(n(2), default)]
    certificates: Vec<CoseSignEnvelope>,
    #[cbor(n(3), default)]
    keysets: Vec<PrincipalKeyset>,
}

impl MachineOwnershipRegistry {
    /// Bind `owner` to `host_id` as its Day-0 owner.
    ///
    /// Binding the recorded owner again changes nothing. Fails with `Denied` when the host has another owner, because only that owner can transfer it, and with `Schema` when `owner` is not a valid principal. The registry is unchanged after a failure.
    pub fn bind_at_enrolment(&mut self, host_id: HostId, owner: PrincipalId) -> FabricResult<()> {
        owner.validate()?;
        match self.owners.get(&host_id) {
            Some(recorded) if recorded.owner_principal == owner => Ok(()),
            Some(recorded) => Err(FabricError::Denied(format!(
                "the host is already owned by '{}', and an enrolment cannot change the owner to '{}'",
                recorded.owner_principal.0, owner.0
            ))),
            None => {
                self.owners.insert(
                    host_id,
                    MachineOwnership {
                        host_id,
                        owner_principal: owner,
                        ownership_epoch: MachineOwnership::DAY0_EPOCH,
                    },
                );
                Ok(())
            }
        }
    }

    /// Record the owner of the machine that signed `proof`, as `certificate` states it.
    ///
    /// `challenges` holds the one that is open for each host. The proof has to answer that of its host and name the owner, and the certificate has to follow that proof and carry a signature of the owner. A host that is bound to the same owner without a certificate gets one.
    ///
    /// Fails with `Denied` when the host has another owner or a certificate already, because only its owner can transfer it. The registry is unchanged after a failure.
    pub(crate) fn enrol(
        &mut self,
        challenges: &BTreeMap<HostId, [u8; 32]>,
        proof_envelope: &CoseSign1Envelope,
        certificate_envelope: CoseSignEnvelope,
    ) -> FabricResult<MachineOwnership> {
        let denied = |reason: &str| Err(FabricError::Denied(format!("machine enrolment: {reason}")));
        let proof = MachineEnrolmentProof::verify(proof_envelope)?;
        if challenges.get(&proof.host_id) != Some(&proof.challenge) {
            return denied("the proof answers no open challenge of its host");
        }
        let (certificate, signers) = MachineOwnershipCertificate::verify(&certificate_envelope)?;
        let ownership = certificate.ownership();
        if ownership.ownership_epoch != MachineOwnership::DAY0_EPOCH {
            return denied("the certificate is not one of Day 0");
        }
        if ownership.host_id != proof.host_id
            || ownership.owner_principal != proof.owner_principal
            || certificate.follows != statement_digest(&proof_envelope.payload)
        {
            return denied("the certificate does not follow the proof");
        }
        let Some(keyset) = self.principals.keyset(&ownership.owner_principal) else {
            return denied("the owner has no keyset");
        };
        if certificate.signer_keyset_epoch != keyset.keyset_epoch {
            return denied("the certificate was signed under another keyset of the owner");
        }
        if !self.principals.authorises(&ownership.owner_principal, &signers) {
            return denied("the owner did not sign the certificate");
        }
        if self.certificates.contains_key(&ownership.host_id) {
            return denied("the host already has a certificate");
        }
        match self.owners.get(&ownership.host_id) {
            Some(recorded) if *recorded != ownership => {
                return denied(&format!("the host is owned by '{}'", recorded.owner_principal.0));
            }
            Some(_) | None => {}
        }
        self.certificates.insert(ownership.host_id, certificate_envelope);
        self.owners.insert(ownership.host_id, ownership.clone());
        Ok(ownership)
    }

    /// The certificate that states the present owner of `host_id`, absent for a host bound without one.
    pub fn certificate(&self, host_id: &HostId) -> Option<&CoseSignEnvelope> {
        self.certificates.get(host_id)
    }

    pub fn principals(&self) -> &PrincipalDirectory {
        &self.principals
    }

    pub(crate) fn principals_mut(&mut self) -> &mut PrincipalDirectory {
        &mut self.principals
    }

    /// Every bound owner, in host order.
    pub fn owners(&self) -> impl Iterator<Item = &MachineOwnership> {
        self.owners.values()
    }

    pub fn to_cbor(&self) -> FabricResult<Vec<u8>> {
        let stored = StoredRegistry {
            owners: self.owners.values().cloned().collect(),
            certificates: self.certificates.values().cloned().collect(),
            keysets: self.principals.keysets().cloned().collect(),
        };
        minicbor::to_vec(&stored)
            .map_err(|e| FabricError::InvalidState(format!("encode machine owners: {e}")))
    }

    /// Read what [`Self::to_cbor`] wrote.
    ///
    /// Fails when a record names an invalid principal or an epoch before Day 0, or when a host is in more than one. Fails too for a certificate with a bad signature, one that states anything but the record of its host, and keysets that [`PrincipalDirectory`] does not hold together. The signers of a certificate are not compared with the keyset of the owner, which may have changed since.
    pub fn from_cbor(bytes: &[u8]) -> FabricResult<Self> {
        let invalid = |e: String| FabricError::InvalidState(format!("machine owners: {e}"));
        let stored: StoredRegistry =
            minicbor::decode(bytes).map_err(|e| invalid(format!("decode: {e}")))?;
        let mut owners = BTreeMap::new();
        for record in stored.owners {
            record.owner_principal.validate()?;
            if record.ownership_epoch < MachineOwnership::DAY0_EPOCH {
                return Err(invalid(format!("ownership epoch {} is before Day 0", record.ownership_epoch)));
            }
            if owners.insert(record.host_id, record).is_some() {
                return Err(invalid("a host has more than one record".into()));
            }
        }
        let mut certificates = BTreeMap::new();
        for envelope in stored.certificates {
            let (certificate, _) = MachineOwnershipCertificate::verify(&envelope)?;
            if owners.get(&certificate.host_id) != Some(&certificate.ownership()) {
                return Err(invalid("a certificate states another owner than the record of its host".into()));
            }
            if certificates.insert(certificate.host_id, envelope).is_some() {
                return Err(invalid("a host has more than one certificate".into()));
            }
        }
        let mut principals = PrincipalDirectory::default();
        stored.keysets.into_iter().try_for_each(|keyset| principals.insert(keyset))?;
        Ok(Self { owners, certificates, principals })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use fabric_schema::lease::Digest32;
    use fabric_schema::ownership::PrincipalAuthority;

    const HOST: HostId = HostId([1; 32]);
    const OTHER: HostId = HostId([2; 32]);

    fn principal(name: &str) -> PrincipalId {
        PrincipalId(name.into())
    }

    fn ownership(host_id: HostId, owner: &str, ownership_epoch: u64) -> MachineOwnership {
        MachineOwnership { host_id, owner_principal: principal(owner), ownership_epoch }
    }

    fn stored(owners: Vec<MachineOwnership>) -> Vec<u8> {
        minicbor::to_vec(StoredRegistry { owners, certificates: Vec::new(), keysets: Vec::new() }).unwrap()
    }

    #[test]
    fn an_enrolment_binds_the_owner_of_epoch_one_and_never_changes_it() {
        let mut registry = MachineOwnershipRegistry::default();
        registry.bind_at_enrolment(HOST, principal("alice")).unwrap();
        registry.bind_at_enrolment(OTHER, principal("bob")).unwrap();
        let bound = registry.clone();
        let records: Vec<_> = bound.owners().cloned().collect();
        assert_eq!(records, [ownership(HOST, "alice", 1), ownership(OTHER, "bob", 1)]);

        registry.bind_at_enrolment(HOST, principal("alice")).unwrap();
        assert!(matches!(
            registry.bind_at_enrolment(HOST, principal("bob")),
            Err(FabricError::Denied(message)) if message.contains("already owned by 'alice'")
        ));
        assert!(matches!(
            registry.bind_at_enrolment(HostId([3; 32]), principal("Alice")),
            Err(FabricError::Schema(_))
        ));
        assert_eq!(registry, bound);
    }

    #[test]
    fn the_stored_owners_read_back_as_written() {
        let mut registry = MachineOwnershipRegistry::default();
        registry.bind_at_enrolment(HOST, principal("alice")).unwrap();
        registry.bind_at_enrolment(OTHER, principal("alice")).unwrap();
        let read = MachineOwnershipRegistry::from_cbor(&registry.to_cbor().unwrap()).unwrap();
        assert_eq!(read, registry);
    }

    /// The bytes that a registry without certificates or keysets stores, built without the types under test.
    #[test]
    fn a_file_with_owners_alone_reads_back() {
        let mut bytes = Vec::new();
        let mut e = minicbor::Encoder::new(&mut bytes);
        e.map(1).unwrap().u8(1).unwrap().array(1).unwrap();
        e.map(3).unwrap();
        e.u8(1).unwrap().bytes(&HOST.0).unwrap();
        e.u8(2).unwrap().str("alice").unwrap();
        e.u8(3).unwrap().u64(1).unwrap();
        let mut expected = MachineOwnershipRegistry::default();
        expected.bind_at_enrolment(HOST, principal("alice")).unwrap();
        assert_eq!(MachineOwnershipRegistry::from_cbor(&bytes).unwrap(), expected);
    }

    #[test]
    fn stored_certificates_and_keysets_that_disagree_are_refused() {
        let device = |seed| SigningKey::from_bytes(&[seed; 32]);
        let certificate = |owner: &str, ownership_epoch| {
            MachineOwnershipCertificate {
                host_id: HOST,
                owner_principal: principal(owner),
                ownership_epoch,
                follows: Digest32([7; 32]),
                signer_keyset_epoch: 1,
            }
            .sign(&[&device(1)])
            .unwrap()
        };
        let keyset = |owner: &str, seed| PrincipalKeyset {
            principal: principal(owner),
            keyset_epoch: 3,
            authority: PrincipalAuthority::User {
                device_keys: vec![HostId(device(seed).verifying_key().to_bytes())],
            },
        };
        let read = |certificates, keysets| {
            let owners = vec![ownership(HOST, "alice", 1)];
            let bytes = minicbor::to_vec(StoredRegistry { owners, certificates, keysets }).unwrap();
            MachineOwnershipRegistry::from_cbor(&bytes)
        };
        let alice = certificate("alice", 1);
        read(vec![alice.clone()], vec![keyset("alice", 1), keyset("bob", 2)]).unwrap();

        let mut altered = alice.clone();
        altered.signatures[0].signature[0] ^= 1;
        for (certificates, keysets, case) in [
            (vec![certificate("bob", 1)], vec![], "a certificate for another owner"),
            (vec![certificate("alice", 2)], vec![], "a certificate of another epoch"),
            (vec![alice.clone(), alice], vec![], "two certificates of one host"),
            (vec![altered], vec![], "a certificate with a bad signature"),
            (vec![], vec![keyset("alice", 1), keyset("alice", 2)], "two keysets of one principal"),
            (vec![], vec![keyset("alice", 1), keyset("bob", 1)], "one key of two principals"),
        ] {
            assert!(read(certificates, keysets).is_err(), "{case} is accepted");
        }
    }

    #[test]
    fn stored_owners_that_no_enrolment_wrote_are_refused() {
        let valid = stored(vec![ownership(HOST, "alice", 2)]);
        MachineOwnershipRegistry::from_cbor(&valid).unwrap();

        for (bytes, case) in [
            (Vec::new(), "an empty file"),
            (valid[..valid.len() - 1].to_vec(), "a truncated file"),
            (stored(vec![ownership(HOST, "", 1)]), "an empty owner"),
            (stored(vec![ownership(HOST, "alice", 0)]), "epoch zero"),
            (stored(vec![ownership(HOST, "alice", 1), ownership(HOST, "bob", 1)]), "two owners of one host"),
        ] {
            assert!(MachineOwnershipRegistry::from_cbor(&bytes).is_err(), "{case} is accepted");
        }
    }
}
