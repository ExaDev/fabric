//! The key encryption key of a session that joined a fabric (`fabric tether`).
//!
//! It is the key of a vault of its own ([`fabric_control::vault`]) that a majority of the holders opens together: the host of the session and every peer that could be reached when the session joined. The host has its own share only in memory, like the session itself, and a peer has its share in a file, so that it still has it after a restart. A peer gives a share only to the host that it has it from.
//!
//! What carries a share is encrypted to a key that its receiver made for that one message, on top of the encryption of the connection.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::PathBuf;

use fabric_control::sealed::{Between, EncryptedMessage, MessageKey};
use fabric_control::vault::{VaultId, VaultKey, VaultShare, VaultSharing, create_vault};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use zeroize::Zeroizing;

use crate::daemon::{FabricDaemon, PeerFrameOp, hex_encode, write_state_file};

type SessionId = [u8; 16];

/// What the host of a session has of its vault.
#[derive(Debug)]
pub(crate) struct SessionVault {
    sharing: VaultSharing,
    share: VaultShare,
    /// The peers that have the other shares.
    peers: BTreeSet<HostId>,
}

/// What the host of a session asks a peer for.
#[derive(Debug, Encode, Decode)]
pub(crate) enum ShareCall {
    /// Keep the encrypted share in the place of an earlier one for the session. Answered with nothing.
    #[n(0)]
    Keep {
        #[cbor(n(0), with = "minicbor::bytes")]
        session_id: SessionId,
        #[n(1)]
        share: EncryptedMessage,
    },
    /// Give the share back, encrypted to `public_key`.
    #[n(1)]
    Give {
        #[cbor(n(0), with = "minicbor::bytes")]
        session_id: SessionId,
        #[cbor(n(1), with = "minicbor::bytes")]
        public_key: Vec<u8>,
    },
    /// Delete the share if it is still of this vault. Answered with nothing.
    #[n(2)]
    Drop {
        #[cbor(n(0), with = "minicbor::bytes")]
        session_id: SessionId,
        #[n(1)]
        vault_id: VaultId,
    },
}

fn encode(value: &impl Encode<()>) -> FabricResult<Vec<u8>> {
    minicbor::to_vec(value).map_err(|e| FabricError::InvalidState(format!("encode a session share: {e}")))
}

fn decode<T: for<'b> Decode<'b, ()>>(bytes: &[u8]) -> FabricResult<T> {
    minicbor::decode(bytes).map_err(|e| FabricError::InvalidState(format!("decode a session share: {e}")))
}

impl FabricDaemon {
    /// Make a vault for the session `session_id` and give every peer of this fabric that answers a share. Returns its key. Hosts of another fabric get none, because they could make up the majority that opens it (Architecture Section 3, Layer 6: no vault spans two fabrics).
    ///
    /// Fails when a peer that answered at first does not take its share. The vault is then of no use, and a later one for the session replaces the shares that were given out.
    pub(crate) async fn create_session_vault(&self, session_id: SessionId) -> FabricResult<(VaultKey, SessionVault)> {
        let own_id = self.identity().host_id;
        let known = self.member_entries().await;
        // A peer has one offered key for this host, so nothing else may ask for one until all shares are sent.
        let _sending = self.routes.sending.lock().await;
        let mut offers = Vec::new();
        for peer in known {
            if peer.check_understands(PeerFrameOp::SessionShare).is_err() {
                continue;
            }
            // A peer that is not reached is no holder.
            if let Ok(public_key) = self.ask_for_key(&peer).await {
                offers.push((peer, public_key));
            }
        }

        let peers: BTreeSet<HostId> = offers.iter().map(|(peer, _)| peer.meta.host_id).collect();
        let holders: BTreeSet<HostId> = peers.iter().copied().chain([own_id]).collect();
        let majority = u16::try_from(holders.len() / 2 + 1)
            .map_err(|e| FabricError::InvalidState(format!("holders of a session key: {e}")))?;
        let (key, sharing, mut shares) = create_vault(VaultId::random()?, majority, &holders)?;
        let mut take = |host: HostId| {
            let at = shares.iter().position(|share| share.holder() == host);
            at.map(|at| shares.swap_remove(at))
                .ok_or_else(|| FabricError::InvalidState("a holder has no share".into()))
        };
        for (peer, public_key) in &offers {
            let between = Between { from: own_id, to: peer.meta.host_id };
            let share = take(peer.meta.host_id)?.to_cbor()?;
            let call = ShareCall::Keep { session_id, share: EncryptedMessage::new(public_key, between, &share)? };
            self.call_peer_entry(peer, PeerFrameOp::SessionShare, encode(&call)?).await?;
        }
        Ok((key, SessionVault { sharing, share: take(own_id)?, peers }))
    }

    /// The key of `vault`, with the shares of enough peers.
    pub(crate) async fn open_session_vault(&self, session_id: SessionId, vault: &SessionVault) -> FabricResult<VaultKey> {
        let mut shares = vec![VaultShare::from_cbor(&vault.share.to_cbor()?)?];
        let mut failures = Vec::new();
        for host in &vault.peers {
            if shares.len() >= vault.sharing.threshold() {
                break;
            }
            match self.ask_for_session_share(*host, session_id, &vault.sharing).await {
                Ok(share) => shares.push(share),
                Err(e) => failures.push(e.to_string()),
            }
        }
        VaultKey::recover(&vault.sharing, &shares)
            .map_err(|e| FabricError::Denied(format!("key of a session: {e}; {failures:?}")))
    }

    async fn ask_for_session_share(
        &self,
        host: HostId,
        session_id: SessionId,
        sharing: &VaultSharing,
    ) -> FabricResult<VaultShare> {
        let peer = self
            .peers
            .lock()
            .await
            .get(&host)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("holder {} is not joined", hex_encode(&host.0))))?;
        let message_key = MessageKey::new()?;
        let call = ShareCall::Give { session_id, public_key: message_key.public_key().to_vec() };
        let answer = self.call_peer_entry(&peer, PeerFrameOp::SessionShare, encode(&call)?).await?;
        let between = Between { from: host, to: self.identity().host_id };
        let share = VaultShare::from_cbor(&message_key.open(&decode(&answer.payload)?, between)?)?;
        sharing.check(&share)?;
        Ok(share)
    }

    /// Have the peers delete their shares of `vault`, whose key encrypts nothing any more. One that is not reached keeps a share of no use.
    pub(crate) async fn drop_session_vault(&self, session_id: SessionId, vault: &SessionVault) {
        let call = ShareCall::Drop { session_id, vault_id: vault.sharing.vault_id };
        for host in &vault.peers {
            let peer = self.peers.lock().await.get(host).cloned();
            let Some(peer) = peer else { continue };
            let dropped = match encode(&call) {
                Ok(payload) => self.call_peer_entry(&peer, PeerFrameOp::SessionShare, payload).await.map(drop),
                Err(e) => Err(e),
            };
            if let Err(e) = dropped {
                eprintln!("fabricd: peer {} did not delete the share of a session key: {e}", peer.meta.node_name);
            }
        }
    }

    /// Answer the [`ShareCall`] in `payload` of the peer `from`.
    pub(crate) fn serve_session_share(&self, from: HostId, payload: &[u8]) -> FabricResult<Vec<u8>> {
        let own_id = self.identity().host_id;
        match decode(payload)? {
            ShareCall::Keep { session_id, share } => {
                let share = VaultShare::from_cbor(&self.open_offered(from, &share)?)?;
                if share.holder() != own_id {
                    return Err(FabricError::Denied("the share is for another host".into()));
                }
                let (dir, name) = self.session_share_file(from, session_id);
                write_state_file(&dir, &name, &share.to_cbor()?)?;
                Ok(Vec::new())
            }
            ShareCall::Give { session_id, public_key } => {
                let share = self
                    .load_session_share(from, session_id)?
                    .ok_or_else(|| FabricError::NotFound("no share of this session from this host".into()))?;
                let between = Between { from: own_id, to: from };
                encode(&EncryptedMessage::new(&public_key, between, &share.to_cbor()?)?)
            }
            ShareCall::Drop { session_id, vault_id } => {
                if self.load_session_share(from, session_id)?.is_some_and(|share| share.vault_id() == vault_id) {
                    let (dir, name) = self.session_share_file(from, session_id);
                    fs::remove_file(dir.join(name))
                        .map_err(|e| FabricError::Transport(format!("delete a session share: {e}")))?;
                }
                Ok(Vec::new())
            }
        }
    }

    /// The directory and the name of the file with the share that `from` gave this host for its session.
    fn session_share_file(&self, from: HostId, session_id: SessionId) -> (PathBuf, String) {
        let dir = self.config.state_dir.join("roaming").join("shares").join(hex_encode(&from.0));
        (dir, hex_encode(&session_id))
    }

    fn load_session_share(&self, from: HostId, session_id: SessionId) -> FabricResult<Option<VaultShare>> {
        let (dir, name) = self.session_share_file(from, session_id);
        match fs::read(dir.join(name)).map(Zeroizing::new) {
            Ok(bytes) => VaultShare::from_cbor(&bytes).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FabricError::Transport(format!("read a session share: {e}"))),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    use crate::daemon::tests::{enrolled_pair, pair_of_two_fabrics};
    use crate::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
    use crate::roaming::SessionDekEnvelope;

    const SESSION: SessionId = [0xab; 16];

    async fn control(daemon: &FabricDaemon, request: DaemonControlReq) -> DaemonControlResp {
        send_daemon_request(daemon.socket_path(), &request).await.unwrap()
    }

    async fn untether(daemon: &FabricDaemon) -> DaemonControlResp {
        let request = DaemonControlReq::RoamingUntether {
            session_id: hex_encode(&SESSION),
            hydration_dir: None,
            offline_retention_ttl_ms: None,
        };
        control(daemon, request).await
    }

    async fn tether(daemon: &FabricDaemon, approved: bool) -> DaemonControlResp {
        let request = DaemonControlReq::RoamingTether {
            session_id: hex_encode(&SESSION),
            target_fabric_id_hex: "0909090909".into(),
            hydration_dir: None,
            explicit_approval: approved,
        };
        control(daemon, request).await
    }

    fn envelope(daemon: &FabricDaemon) -> SessionDekEnvelope {
        daemon.roaming().get_session(SESSION).unwrap().dek_envelope
    }

    /// The shares that `daemon` has for others.
    fn shares(daemon: &FabricDaemon) -> usize {
        let Ok(hosts) = fs::read_dir(daemon.config.state_dir.join("roaming/shares")) else { return 0 };
        hosts.map(|host| fs::read_dir(host.unwrap().path()).unwrap().count()).sum()
    }

    #[tokio::test]
    async fn the_keys_of_a_session_are_new_each_time_and_open_with_the_secret_of_the_host() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut envelopes = Vec::new();
        for dir in &dirs {
            // The same host both times, so nothing that others know of it tells the two apart.
            let state = dir.path().join("a");
            let first = dirs[0].path().join("a/identity.key");
            if first.exists() {
                fs::create_dir_all(&state).unwrap();
                fs::copy(first, state.join("identity.key")).unwrap();
            }
            let [host, _peer] = &enrolled_pair(dir.path()).await;
            let answer = untether(host).await;
            assert!(matches!(answer, DaemonControlResp::Untethered { .. }), "{answer:?}");
            let alone = envelope(host);
            let answer = tether(host, true).await;
            assert!(matches!(answer, DaemonControlResp::Tethered { .. }), "{answer:?}");
            envelopes.push((alone, envelope(host)));
        }

        let seed = fs::read(dirs[0].path().join("a/identity.key")).unwrap();
        let kek = blake3::derive_key("fabric/roaming/daemon-standalone-kek", &seed);
        let deks = envelopes.iter().map(|(alone, _)| alone.open(&kek, SESSION).unwrap());
        let [first, second] = <[_; 2]>::try_from(deks.collect::<Vec<_>>()).unwrap();
        assert_ne!(first, second);
        for (alone, joined) in &envelopes {
            assert!(alone.open(&kek, [0; 16]).is_err(), "it is bound to its session");
            assert!(joined.open(&kek, SESSION).is_err(), "the key of the fabric is another one");
        }
    }

    #[tokio::test]
    async fn the_hosts_of_the_fabric_hold_the_key_of_a_session_together() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        untether(a).await;
        let dek = envelope(a).open(&a.derive_standalone_kek(), SESSION).unwrap();

        assert!(matches!(tether(a, false).await, DaemonControlResp::Error { .. }));
        assert_eq!(shares(b), 0, "a session that is refused leaves no share");
        assert_eq!(envelope(a).open(&a.derive_standalone_kek(), SESSION).unwrap(), dek);

        assert!(matches!(tether(a, true).await, DaemonControlResp::Tethered { .. }));
        assert_eq!((shares(a), shares(b)), (0, 1));
        let vault_key = {
            let vaults = a.session_vaults.lock().await;
            assert_eq!(vaults[&SESSION].sharing.threshold(), 2);
            a.open_session_vault(SESSION, &vaults[&SESSION]).await.unwrap()
        };
        assert_eq!(envelope(a).open(vault_key.as_bytes(), SESSION).unwrap(), dek);

        // Without the other holder the session stays as it is.
        let peers = std::mem::take(&mut *a.peers.lock().await);
        let answer = untether(a).await;
        assert!(
            matches!(&answer, DaemonControlResp::Error { message } if message.contains("1 of 2 shares")),
            "{answer:?}"
        );
        assert_eq!(envelope(a).open(vault_key.as_bytes(), SESSION).unwrap(), dek);
        *a.peers.lock().await = peers;

        // Into another fabric, which takes another key, and home.
        assert!(matches!(tether(a, true).await, DaemonControlResp::Tethered { .. }));
        assert!(envelope(a).open(vault_key.as_bytes(), SESSION).is_err());
        assert_eq!(shares(b), 1);
        assert!(matches!(untether(a).await, DaemonControlResp::Untethered { .. }));
        assert_eq!(envelope(a).open(&a.derive_standalone_kek(), SESSION).unwrap(), dek);
        assert_eq!(shares(b), 0);
    }

    #[tokio::test]
    async fn a_host_of_another_fabric_holds_no_share_of_the_key_of_a_session() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &pair_of_two_fabrics(tmp.path()).await;
        untether(a).await;
        let answer = tether(a, true).await;
        assert!(matches!(answer, DaemonControlResp::Tethered { .. }), "{answer:?}");
        assert_eq!(shares(b), 0);
        assert_eq!(a.session_vaults.lock().await[&SESSION].sharing.threshold(), 1);
        // It does not take the other fabric to open the session again.
        a.peers.lock().await.clear();
        let answer = untether(a).await;
        assert!(matches!(answer, DaemonControlResp::Untethered { .. }), "{answer:?}");
    }

    #[tokio::test]
    async fn a_fleet_that_does_not_take_a_session_leaves_it_with_its_vault() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        untether(a).await;
        assert!(matches!(tether(a, true).await, DaemonControlResp::Tethered { .. }));
        let joined = envelope(a);

        let policy = a.config.state_dir.join("fleet_policy.json");
        fs::write(&policy, r#"{"confidential":"required"}"#).unwrap();
        let answer = tether(a, true).await;
        assert!(
            matches!(&answer, DaemonControlResp::Error { message } if message.contains("confidential VM")),
            "{answer:?}"
        );
        assert_eq!(envelope(a), joined);
        assert_eq!(shares(b), 1);
        assert!(a.session_vaults.lock().await.contains_key(&SESSION));

        // A misspelt rule is no rule, and the fleet does not fall back to a weaker one.
        fs::write(&policy, r#"{"confidental":"required"}"#).unwrap();
        assert!(matches!(tether(a, true).await, DaemonControlResp::Error { .. }));
        assert_eq!(envelope(a), joined);
    }

    #[tokio::test]
    async fn a_share_goes_back_only_to_the_host_that_it_came_from() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        untether(a).await;
        tether(a, true).await;
        let give = || {
            let public_key = MessageKey::new().unwrap().public_key().to_vec();
            encode(&ShareCall::Give { session_id: SESSION, public_key }).unwrap()
        };
        assert!(b.serve_session_share(a.identity().host_id, &give()).is_ok());
        assert!(matches!(
            b.serve_session_share(HostId([7; 32]), &give()),
            Err(FabricError::NotFound(_))
        ));
        let other = ShareCall::Drop { session_id: SESSION, vault_id: VaultId([0; 16]) };
        b.serve_session_share(a.identity().host_id, &encode(&other).unwrap()).unwrap();
        assert_eq!(shares(b), 1, "a share of a later vault stays");
    }
}
