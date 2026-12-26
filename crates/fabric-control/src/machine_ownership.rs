//! Which principal owns each enrolled machine (Architecture Section 6.6).

use std::collections::BTreeMap;

use fabric_schema::cose::{CoseSign1Envelope, CoseSignEnvelope};
use fabric_schema::identity::{HostId, MachineOwnership, PoolPath, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::ownership::{
    statement_digest, MachineAdminDelegation, MachineBudget, MachineEnrolmentProof,
    MachineOwnershipCertificate, MachinePools, MachineRevocation, PrincipalKeyset,
    FIRST_REVISION,
};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::principals::PrincipalDirectory;

/// The owner of each enrolled machine, the certificate that states it, and the principals whose keys sign certificates.
///
/// A host has at most one owner, and one that was enrolled without an owner is absent. A revoked host has none and never gets one again. A host that [`Self::bind_at_enrolment`] bound has no certificate until [`crate::ControlQuorum::enrol_machine`] records one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachineOwnershipRegistry {
    owners: BTreeMap<HostId, MachineOwnership>,
    certificates: BTreeMap<HostId, CoseSignEnvelope>,
    revocations: BTreeMap<HostId, CoseSignEnvelope>,
    /// The last statement of the machine groups of each host, with the envelope it came in.
    pools: BTreeMap<HostId, (MachinePools, CoseSignEnvelope)>,
    /// The last budget of each host, with the envelope it came in.
    budgets: BTreeMap<HostId, (MachineBudget, CoseSignEnvelope)>,
    principals: PrincipalDirectory,
}

/// The present certificate of a machine, and who may sign the next statement about it.
struct Administration {
    ownership: MachineOwnership,
    certificate: Digest32,
    signer: PrincipalId,
}

impl Administration {
    /// Check that a statement about the machine follows its present certificate and is one revision after `last`, the last one of its kind under that certificate.
    fn check_next(&self, follows: &Digest32, revision: u64, last: Option<u64>) -> FabricResult<()> {
        let denied = |reason: &str| Err(FabricError::Denied(format!("machine statement: {reason}")));
        if *follows != self.certificate {
            return denied("it does not follow the present certificate");
        }
        if Some(revision) != last.map_or(Some(FIRST_REVISION), |last| last.checked_add(1)) {
            return denied("it is not the next revision");
        }
        Ok(())
    }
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
    #[cbor(n(4), default)]
    revocations: Vec<CoseSignEnvelope>,
    #[cbor(n(5), default)]
    pools: Vec<CoseSignEnvelope>,
    #[cbor(n(6), default)]
    budgets: Vec<CoseSignEnvelope>,
}

impl MachineOwnershipRegistry {
    /// Bind `owner` to `host_id` as its Day-0 owner.
    ///
    /// Binding the recorded owner again changes nothing. Fails with `Denied` when the host has another owner, because only that owner can transfer it, or is revoked, and with `Schema` when `owner` is not a valid principal. The registry is unchanged after a failure.
    pub fn bind_at_enrolment(&mut self, host_id: HostId, owner: PrincipalId) -> FabricResult<()> {
        owner.validate()?;
        self.check_not_revoked(&host_id)?;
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
    /// Fails with `Denied` when the host has another owner or a certificate already, because only its owner can transfer it, and when the host is revoked. The registry is unchanged after a failure.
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
        self.check_not_revoked(&proof.host_id)?;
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
        self.principals.check_signed(
            &ownership.owner_principal,
            certificate.signer_keyset_epoch,
            &signers,
        )?;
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

    fn check_not_revoked(&self, host_id: &HostId) -> FabricResult<()> {
        if self.revocations.contains_key(host_id) {
            return Err(FabricError::Denied("the key of the host is revoked".into()));
        }
        Ok(())
    }

    /// Who may sign for `host_id` at `now_ms`: the owner, or the last delegate of `delegations`, a chain that starts with the owner. Fails with `Denied` when the host has no certificate or the chain does not hold.
    fn administration(
        &self,
        host_id: &HostId,
        delegations: &[CoseSignEnvelope],
        now_ms: u64,
    ) -> FabricResult<Administration> {
        let denied = |reason: &str| Err(FabricError::Denied(format!("machine.admin: {reason}")));
        let (Some(ownership), Some(certificate)) =
            (self.owners.get(host_id), self.certificates.get(host_id))
        else {
            return denied("the host has no ownership certificate");
        };
        let certificate = statement_digest(&certificate.payload);
        let mut signer = ownership.owner_principal.clone();
        let mut follows = certificate;
        let mut before: Option<MachineAdminDelegation> = None;
        for envelope in delegations {
            let (delegation, signers) = MachineAdminDelegation::verify(envelope)?;
            if delegation.host_id != *host_id || delegation.follows != follows {
                return denied("a delegation does not follow the statement before it");
            }
            self.principals.check_signed(&signer, delegation.signer_keyset_epoch, &signers)?;
            if delegation.expires_at_ms <= now_ms {
                return denied("a delegation has expired");
            }
            if let Some(before) = &before {
                if delegation.expires_at_ms > before.expires_at_ms
                    || delegation.further_hops >= before.further_hops
                {
                    return denied("a delegation gives more than the one before it");
                }
            }
            signer = delegation.delegate.clone();
            follows = statement_digest(&envelope.payload);
            before = Some(delegation);
        }
        Ok(Administration { ownership: ownership.clone(), certificate, signer })
    }

    /// Record the owner that `certificate_envelope` states, one epoch after the present one.
    ///
    /// The certificate has to follow the present one and carry a signature of the present owner, or of the last delegate of `delegations` at `now_ms`. The new owner has to have a keyset, because a machine whose owner cannot sign could never be transferred or revoked. The machine leaves every group and has no budget until the new owner sets one. Stating the present owner again ends every delegation. Fails with `Denied` otherwise, and the registry is unchanged after a failure.
    pub(crate) fn transfer(
        &mut self,
        certificate_envelope: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
        now_ms: u64,
    ) -> FabricResult<MachineOwnership> {
        let denied = |reason: &str| Err(FabricError::Denied(format!("machine transfer: {reason}")));
        let (certificate, signers) = MachineOwnershipCertificate::verify(&certificate_envelope)?;
        let ownership = certificate.ownership();
        let present = self.administration(&ownership.host_id, delegations, now_ms)?;
        if ownership.ownership_epoch.checked_sub(1) != Some(present.ownership.ownership_epoch)
            || certificate.follows != present.certificate
        {
            return denied("the certificate does not follow the present one");
        }
        self.principals.check_signed(&present.signer, certificate.signer_keyset_epoch, &signers)?;
        if self.principals.keyset(&ownership.owner_principal).is_none() {
            return denied(&format!("the new owner '{}' has no keyset", ownership.owner_principal.0));
        }
        self.pools.remove(&ownership.host_id);
        self.budgets.remove(&ownership.host_id);
        self.certificates.insert(ownership.host_id, certificate_envelope);
        self.owners.insert(ownership.host_id, ownership.clone());
        Ok(ownership)
    }

    /// Record the machine groups of the host in `pools_envelope` in the place of its present ones.
    ///
    /// The statement has to follow the present certificate, be one revision after the last statement under it, and be signed as for [`Self::transfer`]. Fails with `Denied` otherwise, and the registry is unchanged after a failure.
    pub(crate) fn set_pools(
        &mut self,
        pools_envelope: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
        now_ms: u64,
    ) -> FabricResult<()> {
        let (statement, signers) = MachinePools::verify(&pools_envelope)?;
        let present = self.administration(&statement.host_id, delegations, now_ms)?;
        let last = self.pools.get(&statement.host_id).map(|(last, _)| last.revision);
        present.check_next(&statement.follows, statement.revision, last)?;
        self.principals.check_signed(&present.signer, statement.signer_keyset_epoch, &signers)?;
        self.pools.insert(statement.host_id, (statement, pools_envelope));
        Ok(())
    }

    /// Record the budget of the host in `budget_envelope` in the place of its present one, under the conditions of [`Self::set_pools`].
    pub(crate) fn set_budget(
        &mut self,
        budget_envelope: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
        now_ms: u64,
    ) -> FabricResult<()> {
        let (budget, signers) = MachineBudget::verify(&budget_envelope)?;
        let present = self.administration(&budget.host_id, delegations, now_ms)?;
        let last = self.budgets.get(&budget.host_id).map(|(last, _)| last.revision);
        present.check_next(&budget.follows, budget.revision, last)?;
        self.principals.check_signed(&present.signer, budget.signer_keyset_epoch, &signers)?;
        self.budgets.insert(budget.host_id, (budget, budget_envelope));
        Ok(())
    }

    /// The budget of every host that has one, in host order.
    pub fn budgets(&self) -> impl Iterator<Item = &MachineBudget> {
        self.budgets.values().map(|(budget, _)| budget)
    }

    /// The machine groups of every host that a statement names any for, in host order and without the groups above them.
    pub fn pools(&self) -> impl Iterator<Item = &MachinePools> {
        self.pools.values().map(|(statement, _)| statement)
    }

    /// The machine groups that `host_id` is enrolled in, without those above them.
    pub fn pools_of(&self, host_id: &HostId) -> &[PoolPath] {
        self.pools.get(host_id).map_or(&[], |(statement, _)| &statement.pools)
    }

    /// Every host in `pool` or a group below it, in host order.
    pub fn machines_in<'a>(&'a self, pool: &'a PoolPath) -> impl Iterator<Item = &'a HostId> {
        self.pools
            .iter()
            .filter(|(_, (statement, _))| statement.pools.iter().any(|other| pool.contains(other)))
            .map(|(host_id, _)| host_id)
    }

    /// End the ownership of the host in `revocation_envelope` for good, and return the host.
    ///
    /// The revocation has to follow the present certificate and be signed as for [`Self::transfer`]. Fails with `Denied` otherwise, and the registry is unchanged after a failure.
    pub(crate) fn revoke(
        &mut self,
        revocation_envelope: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
        now_ms: u64,
    ) -> FabricResult<HostId> {
        let (revocation, signers) = MachineRevocation::verify(&revocation_envelope)?;
        let host_id = revocation.host_id;
        let present = self.administration(&host_id, delegations, now_ms)?;
        if revocation.follows != present.certificate {
            return Err(FabricError::Denied(
                "machine revocation: it does not follow the present certificate".into(),
            ));
        }
        self.principals.check_signed(&present.signer, revocation.signer_keyset_epoch, &signers)?;
        self.pools.remove(&host_id);
        self.budgets.remove(&host_id);
        self.owners.remove(&host_id);
        self.certificates.remove(&host_id);
        self.revocations.insert(host_id, revocation_envelope);
        Ok(host_id)
    }

    /// Every host whose key is revoked, in host order.
    pub fn revoked_hosts(&self) -> impl Iterator<Item = &HostId> {
        self.revocations.keys()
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
            revocations: self.revocations.values().cloned().collect(),
            pools: self.pools.values().map(|(_, envelope)| envelope.clone()).collect(),
            budgets: self.budgets.values().map(|(_, envelope)| envelope.clone()).collect(),
        };
        minicbor::to_vec(&stored)
            .map_err(|e| FabricError::InvalidState(format!("encode machine owners: {e}")))
    }

    /// Read what [`Self::to_cbor`] wrote.
    ///
    /// Fails when a record names an invalid principal or an epoch before Day 0, or when a host is in more than one. Fails too for a certificate with a bad signature, one that states anything but the record of its host, a revocation with a bad signature or of a host that has an owner, machine groups or a budget with a bad signature or that do not follow the certificate of their host, and keysets that [`PrincipalDirectory`] does not hold together. The signers are not compared with the keyset of the owner, which may have changed since.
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
        let principals = PrincipalDirectory::from_keysets(stored.keysets)?;
        let mut revocations = BTreeMap::new();
        for envelope in stored.revocations {
            let (revocation, _) = MachineRevocation::verify(&envelope)?;
            if owners.contains_key(&revocation.host_id) {
                return Err(invalid("a revoked host has an owner".into()));
            }
            if revocations.insert(revocation.host_id, envelope).is_some() {
                return Err(invalid("a host has more than one revocation".into()));
            }
        }
        let mut pools = BTreeMap::new();
        for envelope in stored.pools {
            let (statement, _) = MachinePools::verify(&envelope)?;
            let certificate = certificates.get(&statement.host_id);
            if certificate.map(|c: &CoseSignEnvelope| statement_digest(&c.payload)) != Some(statement.follows) {
                return Err(invalid("machine groups do not follow the certificate of their host".into()));
            }
            if pools.insert(statement.host_id, (statement, envelope)).is_some() {
                return Err(invalid("a host has more than one statement of its groups".into()));
            }
        }
        let mut budgets = BTreeMap::new();
        for envelope in stored.budgets {
            let (budget, _) = MachineBudget::verify(&envelope)?;
            let certificate = certificates.get(&budget.host_id);
            if certificate.map(|c: &CoseSignEnvelope| statement_digest(&c.payload)) != Some(budget.follows) {
                return Err(invalid("a budget does not follow the certificate of its host".into()));
            }
            if budgets.insert(budget.host_id, (budget, envelope)).is_some() {
                return Err(invalid("a host has more than one budget".into()));
            }
        }
        Ok(Self { owners, certificates, revocations, pools, budgets, principals })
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
        minicbor::to_vec(StoredRegistry {
            owners,
            certificates: Vec::new(),
            keysets: Vec::new(),
            revocations: Vec::new(),
            pools: Vec::new(),
            budgets: Vec::new(),
        })
        .unwrap()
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
            let (revocations, pools, budgets) = (Vec::new(), Vec::new(), Vec::new());
            let stored =
                StoredRegistry { owners, certificates, keysets, revocations, pools, budgets };
            MachineOwnershipRegistry::from_cbor(&minicbor::to_vec(stored).unwrap())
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
    fn a_stored_revocation_excludes_an_owner_of_its_host() {
        let revocation = MachineRevocation {
            host_id: HOST,
            follows: Digest32([7; 32]),
            signer_keyset_epoch: 1,
        }
        .sign(&[&SigningKey::from_bytes(&[1; 32])])
        .unwrap();
        let read = |owners, revocations| {
            let (certificates, keysets) = (Vec::new(), Vec::new());
            let (pools, budgets) = (Vec::new(), Vec::new());
            let stored =
                StoredRegistry { owners, certificates, keysets, revocations, pools, budgets };
            MachineOwnershipRegistry::from_cbor(&minicbor::to_vec(stored).unwrap())
        };
        let registry =
            read(vec![ownership(OTHER, "alice", 1)], vec![revocation.clone()]).unwrap();
        assert_eq!(registry.revoked_hosts().collect::<Vec<_>>(), [&HOST]);

        let mut altered = revocation.clone();
        altered.signatures[0].signature[0] ^= 1;
        assert!(read(vec![ownership(HOST, "alice", 1)], vec![revocation.clone()]).is_err());
        assert!(read(Vec::new(), vec![revocation.clone(), revocation]).is_err());
        assert!(read(Vec::new(), vec![altered]).is_err());
    }

    #[test]
    fn stored_groups_and_budgets_follow_the_certificate_of_their_host() {
        let device = SigningKey::from_bytes(&[1; 32]);
        let certificate = MachineOwnershipCertificate {
            host_id: HOST,
            owner_principal: principal("alice"),
            ownership_epoch: 1,
            follows: Digest32([7; 32]),
            signer_keyset_epoch: 1,
        }
        .sign(&[&device])
        .unwrap();
        let groups = |follows| {
            let pools = vec![PoolPath("pool/org".into())];
            MachinePools { host_id: HOST, follows, revision: 4, pools, signer_keyset_epoch: 1 }
                .sign(&[&device])
                .unwrap()
        };
        let budget = |follows| {
            MachineBudget {
                host_id: HOST,
                follows,
                revision: 4,
                cpu_millis: Some(5),
                mem_bytes: None,
                owner_preempt: false,
                signer_keyset_epoch: 1,
            }
            .sign(&[&device])
            .unwrap()
        };
        let read = |pools, budgets| {
            let stored = StoredRegistry {
                owners: vec![ownership(HOST, "alice", 1)],
                certificates: vec![certificate.clone()],
                keysets: Vec::new(),
                revocations: Vec::new(),
                pools,
                budgets,
            };
            MachineOwnershipRegistry::from_cbor(&minicbor::to_vec(stored).unwrap())
        };
        let present = statement_digest(&certificate.payload);
        let (valid, limit) = (groups(present), budget(present));
        let registry = read(vec![valid.clone()], vec![limit.clone()]).unwrap();
        assert_eq!(registry.pools_of(&HOST), [PoolPath("pool/org".into())]);
        assert_eq!(registry.budgets().map(|budget| budget.cpu_millis).collect::<Vec<_>>(), [Some(5)]);

        let other = Digest32([8; 32]);
        for (pools, budgets, case) in [
            (vec![groups(other)], vec![], "groups under another certificate"),
            (vec![valid.clone(), valid], vec![], "two statements of the groups of one host"),
            (vec![], vec![budget(other)], "a budget under another certificate"),
            (vec![], vec![limit.clone(), limit], "two budgets of one host"),
        ] {
            assert!(read(pools, budgets).is_err(), "{case} is accepted");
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
