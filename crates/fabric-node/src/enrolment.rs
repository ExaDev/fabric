//! Enrolment of a machine under an owner that signed for it (Architecture Section 6.6).
//!
//! The daemon that enrols a machine issues a challenge, the machine answers it with a proof that names its owner, and the owner answers the proof with a certificate. Neither the proof nor the certificate is secret, and each is checked against what it follows, so an operator can carry them between the hosts by any means.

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

    /// Apply `change` to the recorded owners, on disk first. Nothing changes when any step fails.
    async fn change_owners(
        &self,
        change: impl FnOnce(&mut MachineOwnershipRegistry) -> FabricResult<()>,
    ) -> FabricResult<()> {
        let mut owners = self.machine_owners.lock().await;
        let mut changed = owners.clone();
        change(&mut changed)?;
        write_state_file(&self.config.state_dir, MACHINE_OWNERS_FILE, &changed.to_cbor()?)?;
        record_owners(&self.ledger, &changed)?;
        *owners = changed;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use ed25519_dalek::SigningKey;
    use fabric_schema::identity::MachineOwnership;
    use fabric_schema::ownership::{MachineOwnershipCertificate, MachineRevocation, statement_digest};
    use fabric_traits::AttestationVerifier;

    use super::*;
    #[cfg(unix)]
    use crate::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request, tests::enrolled_pair};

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

    /// Enrol `joining` with `control` as a machine of `owner`, who has one device.
    #[cfg(unix)]
    pub(crate) async fn enrol_for(control: &FabricDaemon, joining: &FabricDaemon, owner: &str) {
        let (host, device) = (joining.identity().host_id, SigningKey::from_bytes(blake3::hash(owner.as_bytes()).as_bytes()));
        control.register_principal(principal(owner), vec![id_of(&device)]).await.unwrap();
        let challenge = control.issue_enrolment_challenge(host).unwrap();
        let signed = certify(joining.prove_enrolment(principal(owner), challenge).unwrap(), &device);
        control.enroll_owned_host(host, principal(owner), signed).await.unwrap();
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
        let revocation = revocation.sign(&[&alice]).unwrap();
        control
            .change_owners(|registry| control.control.revoke_machine(registry, revocation, &[], 0).map(|_| ()))
            .await
            .unwrap();
        control.shutdown();

        let restarted = FabricDaemon::start(control.config.clone()).await.unwrap();
        let nonce = restarted.control.issue_attestation_nonce(host).await;
        assert!(matches!(&nonce, Err(FabricError::Denied(_))), "{nonce:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_control_socket_takes_an_owner_and_its_signatures_only_together() {
        let tmp = tempfile::tempdir().unwrap();
        let [control, joining] = &enrolled_pair(tmp.path()).await;
        let host = joining.identity().host_id;
        control.revoke_peer(host).await.unwrap();
        let ask = async |node: &str, request: DaemonControlReq| {
            send_daemon_request(&tmp.path().join(format!("{node}.sock")), &request).await.unwrap()
        };
        let enroll = |owner: Option<&str>, signed| DaemonControlReq::EnrollPeer {
            host_id_hex: crate::daemon::hex_encode(&host.0),
            owner: owner.map(principal),
            signed,
        };

        let device = key(3);
        let register =
            DaemonControlReq::RegisterPrincipal { principal: principal("alice"), device_keys: vec![id_of(&device)] };
        assert_eq!(ask("a", register).await, DaemonControlResp::Ack);
        let issued = ask("a", DaemonControlReq::IssueEnrolmentChallenge { host_id: host }).await;
        let DaemonControlResp::EnrolmentChallenge { challenge } = issued else { panic!("{issued:?}") };
        let proven = ask("b", DaemonControlReq::ProveEnrolment { owner: principal("alice"), challenge }).await;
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
    }
}
