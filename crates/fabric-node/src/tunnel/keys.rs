//! The preshared keys of the WireGuard interfaces. The key exchange of WireGuard alone gives no protection from a quantum computer, so two hosts agree each key over X25519MLKEM768.
//!
//! Of two hosts, the one with the smaller id proposes. The other has the new key once it answers, and the proposer once it has the answer. Between the two moments no new handshake succeeds, but the session that there is goes on. The messages go over the signed connections between the hosts and not through the tunnel, so a tunnel that is stuck does not hold up the key that it needs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use fabric_control::key_agreement::{self, AgreedKey, Between};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use overwire::PSK_RETRY_INTERVAL_MS;
use rustls::crypto::ActiveKeyExchange;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp};
use crate::enrolment::unix_ms;

const TUNNEL_KEY: &str = "fabric-node tunnel key v1";
/// `REKEY_AFTER_TIME` of WireGuard, after which it makes a new session. So no two sessions have the same key.
const KEY_LIFE: Duration = Duration::from_secs(120);
/// How often to look for a key that is due, and how long a peer has to answer.
const INTERVAL: Duration = Duration::from_millis(PSK_RETRY_INTERVAL_MS);

/// Asks a peer to agree a new key.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct Proposal {
    #[cbor(n(0), with = "minicbor::bytes")]
    boot_nonce: [u8; 16],
    #[n(1)]
    psk_epoch: u64,
    #[cbor(n(2), with = "minicbor::bytes")]
    public_key: Vec<u8>,
}

/// Which proposal a key came from. The epochs of a host start over with its boot nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Origin {
    boot_nonce: [u8; 16],
    psk_epoch: u64,
}

struct Agreed {
    key: AgreedKey,
    origin: Origin,
    at: Instant,
}

#[derive(Default)]
struct State {
    last_epoch: u64,
    agreed: BTreeMap<HostId, Agreed>,
    /// Hosts that need another key than the one they have, or that asked for one.
    wanting: BTreeSet<HostId>,
}

/// The keys that this host has agreed with its peers. They are only in memory, and a host that starts again agrees new ones.
pub(crate) struct TunnelKeys {
    /// Drawn once for each start of the daemon.
    boot_nonce: [u8; 16],
    state: Mutex<State>,
    /// Tells of keys that were agreed or forgotten.
    changed: watch::Sender<()>,
    /// Tells of hosts that want one.
    wanted: watch::Sender<()>,
}

impl TunnelKeys {
    pub(crate) fn new() -> Self {
        use aes_gcm::aead::rand_core::RngCore;
        let mut boot_nonce = [0; 16];
        aes_gcm::aead::OsRng.fill_bytes(&mut boot_nonce);
        Self {
            boot_nonce,
            state: Mutex::default(),
            changed: watch::Sender::new(()),
            wanted: watch::Sender::new(()),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has a new key agreed with `host` as soon as possible.
    pub(super) fn want(&self, host: HostId) {
        self.state().wanting.insert(host);
        self.wanted.send_replace(());
    }

    /// Starts a proposal, which is refused after a later one of this host.
    fn propose(&self) -> FabricResult<(Box<dyn ActiveKeyExchange>, Proposal)> {
        let exchange = key_agreement::start()?;
        let mut state = self.state();
        state.last_epoch += 1;
        let proposal = Proposal {
            boot_nonce: self.boot_nonce,
            psk_epoch: state.last_epoch,
            public_key: exchange.pub_key().to_vec(),
        };
        Ok((exchange, proposal))
    }

    /// Takes the key that `proposal` leads to. Returns the share that its sender needs for the same key.
    ///
    /// # Errors
    ///
    /// When the sender is not the one of the two hosts that proposes, or has the answer to a later proposal already.
    fn answer(&self, proposal: &Proposal, between: Between) -> FabricResult<Vec<u8>> {
        if between.to >= between.from {
            return Err(FabricError::Denied("the host with the smaller id proposes the key".into()));
        }
        let Proposal { boot_nonce, psk_epoch, ref public_key } = *proposal;
        let origin = Origin { boot_nonce, psk_epoch };
        let (key, key_share) = key_agreement::answer(TUNNEL_KEY, public_key, between)?;
        self.keep(between.to, origin, key)?;
        Ok(key_share)
    }

    fn keep(&self, host: HostId, origin: Origin, key: AgreedKey) -> FabricResult<()> {
        let mut state = self.state();
        let known = state.agreed.get(&host).map(|agreed| agreed.origin);
        if known.is_some_and(|known| {
            known.boot_nonce == origin.boot_nonce && known.psk_epoch >= origin.psk_epoch
        }) {
            return Err(FabricError::Denied("a later key was agreed already".into()));
        }
        state.agreed.insert(host, Agreed { key, origin, at: Instant::now() });
        state.wanting.remove(&host);
        drop(state);
        self.changed.send_replace(());
        Ok(())
    }

    /// The key that is agreed with `host`.
    #[cfg_attr(not(any(target_os = "linux", test)), expect(dead_code, reason = "only a tunnel uses it"))]
    pub(super) fn get(&self, host: HostId) -> Option<AgreedKey> {
        self.state().agreed.get(&host).map(|agreed| agreed.key.clone())
    }

    /// Tells of each key that is agreed or forgotten from now on.
    #[cfg_attr(not(any(target_os = "linux", test)), expect(dead_code, reason = "only a tunnel uses it"))]
    pub(super) fn changes(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// Forgets the keys of all hosts but `peers`.
    pub(super) fn retain(&self, peers: &BTreeSet<HostId>) {
        let mut state = self.state();
        state.wanting.retain(|host| peers.contains(host));
        let before = state.agreed.len();
        state.agreed.retain(|host, _| peers.contains(host));
        let forgot = state.agreed.len() < before;
        drop(state);
        if forgot {
            self.changed.send_replace(());
        }
    }

    /// Whether `local` has something to do for a new key with `peer`. The host that proposes also replaces a key that is `life` old.
    fn is_due(&self, local: HostId, peer: HostId, life: Duration) -> bool {
        let state = self.state();
        state.wanting.contains(&peer)
            || state
                .agreed
                .get(&peer)
                .is_none_or(|agreed| local < peer && agreed.at.elapsed() >= life)
    }
}

impl FabricDaemon {
    /// Answers the proposal of the peer `from`, and has its key from then on.
    pub(crate) async fn take_tunnel_key(&self, from: HostId, payload: &[u8]) -> FabricResult<Vec<u8>> {
        self.tunnel_peer(from).await?;
        let proposal = minicbor::decode(payload)
            .map_err(|e| FabricError::InvalidState(format!("decode a tunnel key: {e}")))?;
        self.tunnel_keys.answer(&proposal, Between { from: self.identity.host_id, to: from })
    }

    /// Proposes a new key to the peer `from`, which has none that works.
    pub(crate) async fn renew_tunnel_key(&self, from: HostId) -> FabricResult<()> {
        self.tunnel_peer(from).await?;
        if from < self.identity.host_id {
            return Err(FabricError::Denied("the host with the smaller id proposes the key".into()));
        }
        self.tunnel_keys.want(from);
        Ok(())
    }

    /// The peers that have a tunnel, when this host has one too: those of the same fabric, and those of another with which it has a `PeeringGrant`.
    pub(super) async fn tunnel_peers(&self) -> Vec<PeerEntry> {
        if !self.has_tunnel() {
            return Vec::new();
        }
        let now = match unix_ms() {
            Ok(now) => now,
            Err(e) => {
                eprintln!("fabricd: no peering grant holds: {e}");
                u64::MAX
            }
        };
        let peers = self.peers.lock().await;
        let may_connect = |peer: &PeerEntry| {
            peer.meta.fabric_id.is_some_and(|fabric| {
                fabric == self.identity.fabric_id
                    || self.peering_grants.is_between(peer.meta.host_id, fabric, now)
            })
        };
        let has_tunnel = |peer: &&PeerEntry| peer.meta.tunnel.is_some() && may_connect(peer);
        peers.values().filter(has_tunnel).cloned().collect()
    }

    async fn tunnel_peer(&self, host: HostId) -> FabricResult<()> {
        let known = self.tunnel_peers().await.iter().any(|peer| peer.meta.host_id == host);
        known.then_some(()).ok_or_else(|| FabricError::Denied("no tunnel between these hosts".into()))
    }

    /// Agrees a new key with `peer`, or has it do so when it is the one that proposes.
    async fn agree_tunnel_key(&self, peer: &PeerEntry) -> FabricResult<()> {
        let [local, host] = [self.identity.host_id, peer.meta.host_id];
        if host < local {
            self.call_peer_entry(peer, PeerFrameOp::TunnelKeyWanted, Vec::new()).await?;
            return Ok(());
        }
        let (exchange, proposal) = self.tunnel_keys.propose()?;
        let origin = Origin { boot_nonce: proposal.boot_nonce, psk_epoch: proposal.psk_epoch };
        let payload = minicbor::to_vec(&proposal)
            .map_err(|e| FabricError::InvalidState(format!("encode a tunnel key: {e}")))?;
        let key_share = self.call_peer_entry(peer, PeerFrameOp::TunnelKey, payload).await?.payload;
        let between = Between { from: host, to: local };
        let key = key_agreement::finish(TUNNEL_KEY, exchange, &key_share, between)?;
        self.tunnel_keys.keep(host, origin, key)
    }
}

/// Keeps a key with every peer that has a tunnel. It has to run in the network namespace of the host, where the peers are.
pub(super) async fn agree_keys(daemon: FabricDaemon) {
    let keys = daemon.tunnel_keys.clone();
    let local = daemon.identity.host_id;
    let mut wanted = keys.wanted.subscribe();
    let mut period = tokio::time::interval(INTERVAL);
    period.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut failing = BTreeSet::new();
    loop {
        tokio::select! {
            _ = period.tick() => {}
            // `keys` keeps the other end.
            _ = wanted.changed() => {}
        }
        let peers = daemon.tunnel_peers().await;
        keys.retain(&peers.iter().map(|peer| peer.meta.host_id).collect());
        let mut calls = JoinSet::new();
        for peer in peers {
            if !keys.is_due(local, peer.meta.host_id, KEY_LIFE) {
                continue;
            }
            let daemon = daemon.clone();
            calls.spawn(async move {
                let agreed = tokio::time::timeout(INTERVAL, daemon.agree_tunnel_key(&peer))
                    .await
                    .unwrap_or_else(|_| Err(FabricError::Transport("no answer in time".into())));
                (peer, agreed)
            });
        }
        for (peer, agreed) in calls.join_all().await {
            let host = peer.meta.host_id;
            match agreed {
                Ok(()) => {
                    failing.remove(&host);
                }
                // It is tried again, and said once.
                Err(error) => if failing.insert(host) {
                    eprintln!("fabricd: no key for the tunnel to {}: {error}", peer.meta.node_name);
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALLER: HostId = HostId([1; 32]);
    const LARGER: HostId = HostId([2; 32]);
    /// The larger host answers the smaller one.
    const BETWEEN: Between = Between { from: LARGER, to: SMALLER };

    fn agree(smaller: &TunnelKeys, larger: &TunnelKeys) -> FabricResult<()> {
        let (exchange, proposal) = smaller.propose()?;
        let origin = Origin { boot_nonce: proposal.boot_nonce, psk_epoch: proposal.psk_epoch };
        let key_share = larger.answer(&proposal, BETWEEN)?;
        smaller.keep(LARGER, origin, key_agreement::finish(TUNNEL_KEY, exchange, &key_share, BETWEEN)?)
    }

    #[test]
    fn both_hosts_have_the_key_they_agreed_and_a_new_one_after_the_next_proposal() {
        let [smaller, larger] = [TunnelKeys::new(), TunnelKeys::new()];
        assert!(smaller.get(LARGER).is_none());
        let mut changes = larger.changes();
        agree(&smaller, &larger).unwrap();
        let first = smaller.get(LARGER).unwrap();
        assert_eq!(larger.get(SMALLER).unwrap(), first);
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();

        agree(&smaller, &larger).unwrap();
        assert_ne!(smaller.get(LARGER).unwrap(), first);
        assert_eq!(larger.get(SMALLER), smaller.get(LARGER));
        assert!(changes.has_changed().unwrap());
    }

    #[test]
    fn a_proposal_that_arrives_late_does_not_replace_the_key() {
        let [smaller, larger] = [TunnelKeys::new(), TunnelKeys::new()];
        let (_, late) = smaller.propose().unwrap();
        agree(&smaller, &larger).unwrap();
        assert!(matches!(larger.answer(&late, BETWEEN), Err(FabricError::Denied(_))));
        assert_eq!(larger.get(SMALLER), smaller.get(LARGER));
    }

    #[test]
    fn a_host_that_started_again_agrees_a_new_key() {
        let [smaller, larger] = [TunnelKeys::new(), TunnelKeys::new()];
        agree(&smaller, &larger).unwrap();
        agree(&smaller, &larger).unwrap();
        let started_again = TunnelKeys::new();
        agree(&started_again, &larger).unwrap();
        assert_eq!(larger.get(SMALLER), started_again.get(LARGER));
        let started_again = TunnelKeys::new();
        agree(&smaller, &started_again).unwrap();
        assert_eq!(smaller.get(LARGER), started_again.get(SMALLER));
    }

    #[test]
    fn only_the_host_with_the_smaller_id_proposes() {
        let [smaller, larger] = [TunnelKeys::new(), TunnelKeys::new()];
        let (_, proposal) = larger.propose().unwrap();
        let between = Between { from: SMALLER, to: LARGER };
        assert!(matches!(smaller.answer(&proposal, between), Err(FabricError::Denied(_))));
        assert!(smaller.get(LARGER).is_none());
    }

    #[test]
    fn a_key_is_due_when_there_is_none_when_it_is_old_and_when_a_host_wants_one() {
        let [smaller, larger] = [TunnelKeys::new(), TunnelKeys::new()];
        let old = Duration::ZERO;
        assert!(smaller.is_due(SMALLER, LARGER, KEY_LIFE));
        assert!(larger.is_due(LARGER, SMALLER, KEY_LIFE));
        agree(&smaller, &larger).unwrap();
        assert!(!smaller.is_due(SMALLER, LARGER, KEY_LIFE));
        assert!(smaller.is_due(SMALLER, LARGER, old));
        assert!(!larger.is_due(LARGER, SMALLER, old), "the other host replaces it");

        for (keys, local, peer) in [(&smaller, SMALLER, LARGER), (&larger, LARGER, SMALLER)] {
            keys.want(peer);
            assert!(keys.is_due(local, peer, KEY_LIFE));
        }
        agree(&smaller, &larger).unwrap();
        assert!(!smaller.is_due(SMALLER, LARGER, KEY_LIFE));
        assert!(!larger.is_due(LARGER, SMALLER, KEY_LIFE));
        smaller.retain(&BTreeSet::new());
        assert!(smaller.get(LARGER).is_none());
    }
}
