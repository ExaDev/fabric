//! Enrolment of a machine under an owner that signed for it (Architecture Section 6.6).
//!
//! The daemon that enrols a machine issues a challenge, the machine answers it with a proof that names its owner, and the owner answers the proof with a certificate. Neither the proof nor the certificate is secret, and each is checked against what it follows, so an operator can carry them between the hosts by any means.

use std::time::{SystemTime, UNIX_EPOCH};

use fabric_control::ControlQuorum;
use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_schema::cose::{CoseSign1Envelope, CoseSignEnvelope};
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::ownership::{MachineEnrolmentProof, PrincipalAuthority, PrincipalKeyset};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::daemon::{FabricDaemon, MACHINE_OWNERS_FILE, record_owners, write_state_file};
use crate::hw_identity::HostIdentityAnchor;

/// What shows that a machine and its owner agree on the ownership.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct SignedOwnership {
    /// A [`MachineEnrolmentProof`] that the machine signed.
    #[n(0)]
    pub proof: CoseSign1Envelope,
    /// A [`fabric_schema::ownership::MachineOwnershipCertificate`] that follows the proof and that the owner signed.
    #[n(1)]
    pub certificate: CoseSignEnvelope,
}

/// What the owner of a machine, or a delegate, set for it last.
#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
pub struct MachinePolicy {
    /// A [`fabric_schema::ownership::MachineBudget`]. Without one, guests may take the whole machine.
    #[n(0)]
    pub budget: Option<CoseSignEnvelope>,
    /// A [`fabric_schema::ownership::MachinePools`].
    #[n(1)]
    pub pools: Option<CoseSignEnvelope>,
}

/// The control quorum of a daemon that keeps its own record of owners: the daemon is its only voter. It trusts no host that `owners`, the stored record, holds as revoked.
pub(crate) fn quorum_of(
    identity: &HostIdentityAnchor,
    owners: &MachineOwnershipRegistry,
) -> FabricResult<ControlQuorum> {
    let quorum = ControlQuorum::new(
        identity.host_id,
        vec![identity.host_id],
        [(identity.host_id, identity.verifying_key())].into(),
    );
    quorum.load_revocations(owners)?;
    Ok(quorum)
}

/// Unix time in milliseconds, against which delegations expire.
pub(crate) fn unix_ms() -> FabricResult<u64> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| FabricError::InvalidState(format!("clock before 1970: {e}")))?;
    u64::try_from(since.as_millis()).map_err(|e| FabricError::InvalidState(format!("clock: {e}")))
}

impl FabricDaemon {
    /// Record `device_keys` as the keys that sign for the user `principal`, any one of which signs alone.
    ///
    /// The caller vouches for the keys. Recording the same keys again changes nothing. Fails with `Denied` when the principal has other keys, or another principal has one of these.
    pub async fn register_principal(&self, principal: PrincipalId, device_keys: Vec<HostId>) -> FabricResult<()> {
        let keyset = PrincipalKeyset {
            principal,
            keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
            authority: PrincipalAuthority::User { device_keys },
        };
        self.change_owners(|registry| self.control.register_principal(registry, keyset)).await
    }

    /// The challenge that `host_id` has to answer to be enrolled here with an owner. It replaces an earlier one, and ends with this daemon.
    pub fn issue_enrolment_challenge(&self, host_id: HostId) -> FabricResult<[u8; 32]> {
        self.control.issue_enrolment_challenge(host_id)
    }

    /// Answer the `challenge` of the daemon that enrols this host, and accept `owner` as its owner.
    pub fn prove_enrolment(&self, owner: PrincipalId, challenge: [u8; 32]) -> FabricResult<CoseSign1Envelope> {
        owner.validate()?;
        let identity = self.identity();
        let proof = MachineEnrolmentProof { host_id: identity.host_id, owner_principal: owner, challenge };
        Ok(proof.sign(&identity.signing_key())?)
    }

    /// Record `owner` as the owner of `host_id`, persist it, and enrol the host as a peer unless it is this one.
    ///
    /// Fails, and enrols nothing, unless `signed` states this owner for this host and answers the open challenge of the host. Fails with `Denied` too when the host has another owner or a certificate. That holds for a revoked host as well, because revocation ends the membership of a host and not its ownership.
    pub async fn enroll_owned_host(&self, host_id: HostId, owner: PrincipalId, signed: SignedOwnership) -> FabricResult<()> {
        let proof = MachineEnrolmentProof::verify(&signed.proof)?;
        if proof.host_id != host_id || proof.owner_principal != owner {
            return Err(FabricError::Denied(format!(
                "the enrolment proof is not one of this host for the owner '{}'",
                owner.0
            )));
        }
        self.change_owners(|registry| {
            self.control.enrol_machine(registry, &signed.proof, signed.certificate).map(|_| ())
        })
        .await?;
        if host_id == self.identity().host_id {
            return Ok(());
        }
        self.enroll_peer(host_id).await
    }

    /// Record the owner that `certificate` states for its machine, and persist it.
    ///
    /// Fails, and changes nothing, as [`ControlQuorum::transfer_machine`] does.
    pub async fn transfer_machine(
        &self,
        certificate: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
    ) -> FabricResult<()> {
        let now_ms = unix_ms()?;
        self.change_owners(|registry| {
            self.control.transfer_machine(registry, certificate, delegations, now_ms).map(|_| ())
        })
        .await
    }

    /// Stop trusting the key of the machine that `revocation` names, persist it, and end its membership here. The machine can never be enrolled again.
    ///
    /// Fails, and changes nothing, as [`ControlQuorum::revoke_machine`] does. An error after that leaves the machine revoked, and it is no member after a restart either.
    pub async fn revoke_machine(
        &self,
        revocation: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
    ) -> FabricResult<()> {
        let now_ms = unix_ms()?;
        let host = self
            .change_owners(|registry| self.control.revoke_machine(registry, revocation, delegations, now_ms))
            .await?;
        self.revoke_peer(host).await
    }

    /// Set what guests may take from a machine, and whether its owner takes it back, to what `budget` states, and persist it.
    ///
    /// Fails, and changes nothing, as [`ControlQuorum::set_machine_budget`] does.
    pub async fn set_machine_budget(
        &self,
        budget: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
    ) -> FabricResult<()> {
        let now_ms = unix_ms()?;
        self.change_owners(|registry| self.control.set_machine_budget(registry, budget, delegations, now_ms)).await
    }

    /// Enrol a machine in exactly the groups that `pools` lists, and persist it.
    ///
    /// Fails, and changes nothing, as [`ControlQuorum::set_machine_pools`] does.
    pub async fn set_machine_pools(
        &self,
        pools: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
    ) -> FabricResult<()> {
        let now_ms = unix_ms()?;
        self.change_owners(|registry| self.control.set_machine_pools(registry, pools, delegations, now_ms)).await
    }

    /// Replace the keys that sign for a principal with those in `keyset`, and persist them.
    ///
    /// Fails, and changes nothing, as [`ControlQuorum::replace_principal_keyset`] does.
    pub async fn replace_principal_keyset(&self, keyset: &CoseSignEnvelope) -> FabricResult<()> {
        self.change_owners(|registry| self.control.replace_principal_keyset(registry, keyset)).await
    }

    /// What the owner of `host_id` set for it last.
    pub async fn machine_policy(&self, host_id: HostId) -> MachinePolicy {
        let owners = self.machine_owners.lock().await;
        MachinePolicy {
            budget: owners.signed_budget(&host_id).cloned(),
            pools: owners.signed_pools(&host_id).cloned(),
        }
    }

    /// The keys that sign for `principal`. Fails with `NotFound` for one that is not registered.
    pub async fn principal_keyset(&self, principal: &PrincipalId) -> FabricResult<PrincipalKeyset> {
        self.machine_owners
            .lock()
            .await
            .principals()
            .keyset(principal)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("'{}' has no registered keys", principal.0)))
    }

    /// The certificate that states the present owner of `host_id`. Fails with `NotFound` for a host without one.
    pub async fn machine_certificate(&self, host_id: HostId) -> FabricResult<CoseSignEnvelope> {
        self.machine_owners
            .lock()
            .await
            .certificate(&host_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound("the host has no ownership certificate".into()))
    }

    /// Apply `change` to the recorded owners, on disk first, and return its result. The record stays as it was when any step fails.
    async fn change_owners<T>(
        &self,
        change: impl FnOnce(&mut MachineOwnershipRegistry) -> FabricResult<T>,
    ) -> FabricResult<T> {
        let mut owners = self.machine_owners.lock().await;
        let mut changed = owners.clone();
        let result = change(&mut changed)?;
        write_state_file(&self.config.state_dir, MACHINE_OWNERS_FILE, &changed.to_cbor()?)?;
        record_owners(&self.ledger, &changed)?;
        self.scheduler.follow_owners(&changed);
        *owners = changed;
        self.owners_changed.notify_one();
        self.routes.recheck_vaults();
        Ok(result)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use ed25519_dalek::SigningKey;
    use fabric_schema::identity::MachineOwnership;
    use fabric_schema::ownership::{MachineBudget, MachineOwnershipCertificate, MachineRevocation, statement_digest};
    use fabric_traits::AttestationVerifier;

    use super::*;
    #[cfg(unix)]
    use crate::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request, tests::{enrolled_pair, pair_of_two_fabrics}};

    fn principal(name: &str) -> PrincipalId {
        PrincipalId(name.into())
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn id_of(key: &SigningKey) -> HostId {
        HostId(key.verifying_key().to_bytes())
    }

    /// What an owner answers `proof` with, signed by `device`.
    fn certify(proof: CoseSign1Envelope, device: &SigningKey) -> SignedOwnership {
        let stated = MachineEnrolmentProof::verify(&proof).unwrap();
        let certificate = MachineOwnershipCertificate {
            host_id: stated.host_id,
            owner_principal: stated.owner_principal,
            ownership_epoch: MachineOwnership::DAY0_EPOCH,
            follows: statement_digest(&proof.payload),
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        };
        SignedOwnership { certificate: certificate.sign(&[device]).unwrap(), proof }
    }

    /// An ownership that a host and an owner signed, for a challenge that nobody issued.
    pub(crate) fn signed_ownership() -> SignedOwnership {
        let host = key(1);
        let proof = MachineEnrolmentProof {
            host_id: id_of(&host),
            owner_principal: principal("alice"),
            challenge: [2; 32],
        };
        certify(proof.sign(&host).unwrap(), &key(3))
    }

    /// The device of `owner` that [`enrol_for`] registers.
    #[cfg(unix)]
    fn device_of(owner: &str) -> SigningKey {
        SigningKey::from_bytes(blake3::hash(owner.as_bytes()).as_bytes())
    }

    /// Have `owner` state to `control` what guests may take of `host`, which [`enrol_for`] enrolled there.
    #[cfg(unix)]
    pub(crate) async fn set_budget(
        control: &FabricDaemon,
        host: &FabricDaemon,
        owner: &str,
        revision: u64,
        cpu_millis: Option<u64>,
        owner_preempt: bool,
    ) {
        let host_id = host.identity().host_id;
        let budget = MachineBudget {
            host_id,
            follows: statement_digest(&control.machine_certificate(host_id).await.unwrap().payload),
            revision,
            cpu_millis,
            mem_bytes: None,
            owner_preempt,
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        };
        let signed = budget.sign(&[&device_of(owner)]).unwrap();
        control.set_machine_budget(signed, &[]).await.unwrap();
    }

    /// Enrol `joining` with `control` as a machine of `owner`, who has one device.
    #[cfg(unix)]
    pub(crate) async fn enrol_for(control: &FabricDaemon, joining: &FabricDaemon, owner: &str) {
        let (host, device) = (joining.identity().host_id, device_of(owner));
        control.register_principal(principal(owner), vec![id_of(&device)]).await.unwrap();
        let challenge = control.issue_enrolment_challenge(host).unwrap();
        let signed = certify(joining.prove_enrolment(principal(owner), challenge).unwrap(), &device);
        control.enroll_owned_host(host, principal(owner), signed).await.unwrap();
    }

    /// Revoke `host`, which [`enrol_for`] enrolled with `control` as a machine of `owner`.
    #[cfg(unix)]
    pub(crate) async fn revoke_for(control: &FabricDaemon, host_id: HostId, owner: &str) {
        let revocation = MachineRevocation {
            host_id,
            follows: statement_digest(&control.machine_certificate(host_id).await.unwrap().payload),
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        };
        control.revoke_machine(revocation.sign(&[&device_of(owner)]).unwrap(), &[]).await.unwrap();
    }

    /// Whether `host` is a peer of `daemon`, and its recorded owner.
    #[cfg(unix)]
    async fn enrolled(daemon: &FabricDaemon, host: HostId) -> (bool, Option<String>) {
        let owners = daemon.machine_owners.lock().await;
        let owner = owners.owners().find(|o| o.host_id == host).map(|o| o.owner_principal.0.clone());
        (daemon.is_peer_enrolled(&host).await, owner)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_a_host_and_an_owner_that_both_signed_are_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let [control, joining] = &enrolled_pair(tmp.path()).await;
        let host = joining.identity().host_id;
        control.revoke_peer(host).await.unwrap();
        let (alice, bob) = (key(3), key(4));
        control.register_principal(principal("alice"), vec![id_of(&alice)]).await.unwrap();
        control.register_principal(principal("bob"), vec![id_of(&bob)]).await.unwrap();

        let unasked = certify(joining.prove_enrolment(principal("alice"), [0; 32]).unwrap(), &alice);
        let challenge = control.issue_enrolment_challenge(host).unwrap();
        let prove = |owner: &str| joining.prove_enrolment(principal(owner), challenge).unwrap();
        let another_host = {
            let machine = key(5);
            let proof = MachineEnrolmentProof {
                host_id: id_of(&machine),
                owner_principal: principal("alice"),
                challenge: control.issue_enrolment_challenge(id_of(&machine)).unwrap(),
            };
            certify(proof.sign(&machine).unwrap(), &alice)
        };
        let refused = [
            ("a proof of no open challenge", "alice", unasked),
            ("a proof of another host", "alice", another_host),
            ("a proof for another owner than the one named", "alice", certify(prove("bob"), &bob)),
            ("a certificate that another principal signed", "alice", certify(prove("alice"), &bob)),
            ("an owner without keys", "carol", certify(prove("carol"), &alice)),
        ];
        for (case, owner, signed) in refused {
            let outcome = control.enroll_owned_host(host, principal(owner), signed).await;
            assert!(matches!(&outcome, Err(FabricError::Denied(_))), "{case}: {outcome:?}");
            assert_eq!(enrolled(control, host).await, (false, None), "{case}");
        }

        let signed = certify(prove("alice"), &alice);
        control.enroll_owned_host(host, principal("alice"), signed.clone()).await.unwrap();
        assert_eq!(enrolled(control, host).await, (true, Some("alice".into())));

        let bytes = std::fs::read(control.config.state_dir.join(MACHINE_OWNERS_FILE)).unwrap();
        let stored = MachineOwnershipRegistry::from_cbor(&bytes).unwrap();
        assert_eq!(stored.certificate(&host), Some(&signed.certificate), "a restart finds the certificate");
        assert_eq!(stored.principals().keysets().count(), 2, "and the keys that check a later one");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_revoked_host_is_not_trusted_after_a_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let [control, joining] = &enrolled_pair(tmp.path()).await;
        let host = joining.identity().host_id;
        let alice = key(3);
        control.register_principal(principal("alice"), vec![id_of(&alice)]).await.unwrap();
        let challenge = control.issue_enrolment_challenge(host).unwrap();
        let signed = certify(joining.prove_enrolment(principal("alice"), challenge).unwrap(), &alice);
        let revocation = MachineRevocation {
            host_id: host,
            follows: statement_digest(&signed.certificate.payload),
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        };
        control.enroll_owned_host(host, principal("alice"), signed).await.unwrap();
        control.control.issue_attestation_nonce(host).await.unwrap();
        let forged = revocation.sign(&[&key(4)]).unwrap();
        assert!(matches!(control.revoke_machine(forged, &[]).await, Err(FabricError::Denied(_))));
        assert_eq!(enrolled(control, host).await, (true, Some("alice".into())));
        // Nobody lends here, so the ledger refuses either way and says whether it has an owner.
        let refused_loan = || control.ledger.plan_borrow_drain(host, &[], 1).unwrap_err().to_string();
        assert!(!refused_loan().contains("no owner"), "{}", refused_loan());
        control.revoke_machine(revocation.sign(&[&alice]).unwrap(), &[]).await.unwrap();
        assert_eq!(enrolled(control, host).await, (false, None));
        assert!(refused_loan().contains("no owner"), "{}", refused_loan());
        assert!(matches!(control.enroll_peer(host).await, Err(FabricError::Denied(_))));
        // As after a daemon that stopped between the two files that a revocation changes.
        write_state_file(
            &control.config.state_dir,
            "authorized_peers",
            crate::daemon::hex_encode(&host.0).as_bytes(),
        )
        .unwrap();
        control.shutdown();

        let restarted = FabricDaemon::start(control.config.clone()).await.unwrap();
        let nonce = restarted.control.issue_attestation_nonce(host).await;
        assert!(matches!(&nonce, Err(FabricError::Denied(_))), "{nonce:?}");
        assert_eq!(enrolled(&restarted, host).await, (false, None));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_microvm_is_placed_only_where_the_owner_allows_it() {
        let tmp = tempfile::tempdir().unwrap();
        let [control, joining] = &enrolled_pair(tmp.path()).await;
        let owner = "alice";
        enrol_for(control, control, owner).await;
        enrol_for(control, joining, owner).await;
        // `None` is the host that places.
        let place = async |vcpus| {
            let peer = control.select_placement_peer(None, None, false, vcpus, 0).await;
            peer.map(|peer| peer.map(|peer| peer.meta.host_id))
        };
        let limit = async |daemon: &FabricDaemon, revision, cpu_millis, owner_preempt| {
            set_budget(control, daemon, owner, revision, cpu_millis, owner_preempt).await;
        };

        limit(control, 1, None, true).await;
        assert_eq!(place(1).await.unwrap(), Some(joining.identity().host_id), "the placing host is taken back");
        limit(joining, 1, Some(1_000), false).await;
        assert_eq!(place(1).await.unwrap(), Some(joining.identity().host_id), "it fits the budget");
        assert!(matches!(place(2).await, Err(FabricError::Denied(_))), "it is larger than the budget");
        limit(control, 2, None, false).await;
        assert_eq!(place(2).await.unwrap(), None, "the placing host is open again");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_control_socket_takes_an_owner_and_its_signatures_only_together() {
        let tmp = tempfile::tempdir().unwrap();
        let [control, joining] = &pair_of_two_fabrics(tmp.path()).await;
        let host = joining.identity().host_id;
        control.revoke_peer(host).await.unwrap();
        let ask = async |node: &str, request: DaemonControlReq| {
            send_daemon_request(&tmp.path().join(format!("{node}.sock")), &request).await.unwrap()
        };
        let enroll = |owner: Option<&str>, signed| DaemonControlReq::EnrollPeer {
            host_id_hex: crate::daemon::hex_encode(&host.0),
            owner: owner.map(principal),
            signed,
            fabric: None,
        };

        let device = key(3);
        let register =
            DaemonControlReq::RegisterPrincipal { principal: principal("alice"), device_keys: vec![id_of(&device)] };
        assert_eq!(ask("a", register).await, DaemonControlResp::Ack);
        let issued = ask("a", DaemonControlReq::IssueEnrolmentChallenge { host_id: host }).await;
        let DaemonControlResp::EnrolmentChallenge { challenge, fabric } = issued else { panic!("{issued:?}") };
        assert_eq!(fabric, Some(control.identity().fabric_id));
        let proven = ask("b", DaemonControlReq::ProveEnrolment { owner: principal("alice"), challenge, fabric }).await;
        let DaemonControlResp::EnrolmentProof(proof) = proven else { panic!("{proven:?}") };
        let signed = certify(proof, &device);

        for (owner, signed) in [(Some("alice"), None), (None, Some(signed.clone()))] {
            let answer = ask("a", enroll(owner, signed)).await;
            assert!(matches!(answer, DaemonControlResp::Error { .. }), "{owner:?}: {answer:?}");
            assert_eq!(enrolled(control, host).await, (false, None), "{owner:?}");
        }
        let answer = ask("a", enroll(Some("alice"), Some(signed))).await;
        assert_eq!(answer, DaemonControlResp::EnrolledPeers(vec![crate::daemon::hex_encode(&host.0)]));
        assert_eq!(enrolled(control, host).await, (true, Some("alice".into())));
        let fabric_of_joining = async || joining.status().await.unwrap().next_fabric_id_hex;
        assert_eq!(fabric_of_joining().await, Some(control.identity().fabric_id.to_hex()));

        // A host of another fabric can enrol this one too, which stays where it is.
        let fabric = Some(fabric_schema::identity::FabricId([9; 5]));
        let proven = ask("b", DaemonControlReq::ProveEnrolment { owner: principal("alice"), challenge, fabric }).await;
        assert!(matches!(proven, DaemonControlResp::EnrolmentProof(_)), "{proven:?}");
        assert_eq!(fabric_of_joining().await, Some(control.identity().fabric_id.to_hex()));
    }
}
