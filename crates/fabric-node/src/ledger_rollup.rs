//! The roll-up of the usage ledger: two hosts of different owners sign a `BalanceCheckpoint` over the receipts between them, and each then reclaims those receipts from its log.
//!
//! The host with the lower id proposes, so that the two never sign two checkpoints of one epoch. The other checks the proposal against its own log, commits it and answers with both signatures. If that answer is lost, it gives the same one to the next proposal. A host reclaims only after the other has said that it committed the checkpoint too, see [`fabric_ledger::root`].

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fabric_ledger::checkpoint::checkpoint_in;
use fabric_ledger::root;
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::cose::CoseSignEnvelope;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{Digest32, RootRefRecord};
use fabric_traits::{FabricError, FabricResult, UsageLedger};
use minicbor::{Decode, Encode};

use crate::daemon::{FabricDaemon, PeerFrameOp, write_state_file};
use crate::usage_receipts::verifying_key;

/// The directory of the log of the ledger, in the state directory.
pub(crate) const LEDGER_DIR: &str = "ledger";

const ROOTS_FILE: &str = "ledger_roots.cbor";

/// How long the pause is between two rounds. Each round folds one epoch at most. The tests do the rounds themselves, at times of their own.
pub(crate) const ROUND: Duration = Duration::from_secs(if cfg!(test) { 1 << 32 } else { 5 });

/// What the other host may take to answer. The next round asks again.
const ANSWER_LIMIT: Duration = Duration::from_secs(5);

/// By how much more the clock that counts sleep has to go on than the one that does not, for the host to have slept.
const SLEEP: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub(crate) enum CheckpointCall {
    /// Sign and commit this checkpoint, which the sender signed. Answered with [`CheckpointAnswer::Signed`].
    #[n(0)]
    Propose(#[n(0)] CoseSignEnvelope),
    /// Say whether the newest checkpoint with the sender is this one. Answered with [`CheckpointAnswer::IsCommitted`].
    #[n(1)]
    IsCommitted(#[n(0)] Digest32),
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub(crate) enum CheckpointAnswer {
    /// The checkpoint as both hosts signed it.
    #[n(0)]
    Signed(#[n(0)] CoseSignEnvelope),
    #[n(1)]
    IsCommitted(#[n(0)] bool),
}

#[derive(Encode, Decode)]
#[cbor(map)]
struct StoredRoot {
    #[n(0)]
    with: HostId,
    #[n(1)]
    root: RootRefRecord,
}

/// For each other host, the `RootRef` that pins the newest checkpoint with it.
#[derive(Debug)]
pub(crate) struct LedgerRoots {
    state_dir: PathBuf,
    roots: BTreeMap<HostId, RootRefRecord>,
    /// When the next checkpoint is due, for the hosts with receipts that none covers.
    due: BTreeMap<HostId, BootTime>,
    /// Why the last round with a host failed.
    failures: BTreeMap<HostId, String>,
}

impl LedgerRoots {
    pub(crate) fn open(state_dir: &Path) -> FabricResult<Self> {
        let path = state_dir.join(ROOTS_FILE);
        let stored: Vec<StoredRoot> = match fs::read(&path) {
            Ok(raw) => minicbor::decode(&raw)
                .map_err(|e| FabricError::InvalidState(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(FabricError::Transport(format!("read {}: {e}", path.display()))),
        };
        Ok(Self {
            state_dir: state_dir.to_owned(),
            roots: stored.into_iter().map(|StoredRoot { with, root }| (with, root::hold(&root))).collect(),
            due: BTreeMap::new(),
            failures: BTreeMap::new(),
        })
    }

    /// The root with `peer`, which pins nothing before the first checkpoint.
    fn with(&self, own: HostId, peer: HostId) -> RootRefRecord {
        self.roots.get(&peer).cloned().unwrap_or_else(|| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"fabric/ledger/root/v1").update(&own.0).update(&peer.0);
            let mut root_id = [0; 16];
            hasher.finalize_xof().fill(&mut root_id);
            root::unpinned(root_id)
        })
    }

    /// Store the next root with `peer` durably.
    fn put(&mut self, peer: HostId, next: RootRefRecord) -> FabricResult<()> {
        let earlier = self.roots.insert(peer, next);
        let stored: Vec<StoredRoot> =
            self.roots.iter().map(|(with, root)| StoredRoot { with: *with, root: root.clone() }).collect();
        let written = minicbor::to_vec(&stored)
            .map_err(|e| FabricError::InvalidState(format!("encode the roots of the ledger: {e}")))
            .and_then(|raw| write_state_file(&self.state_dir, ROOTS_FILE, &raw));
        if written.is_err() {
            match earlier {
                Some(earlier) => self.roots.insert(peer, earlier),
                None => self.roots.remove(&peer),
            };
        }
        written
    }

    /// Have each reclaim wait for a new answer of the other host.
    fn hold(&mut self) {
        for root in self.roots.values_mut() {
            *root = root::hold(root);
        }
    }

    /// Whether a checkpoint with `peer` is due at `now`. The time counts from the first receipt that none covers.
    fn is_due(&mut self, peer: HostId, has_uncovered: bool, now: BootTime, after_ms: u64) -> bool {
        if !has_uncovered {
            self.due.remove(&peer);
            return false;
        }
        now >= *self.due.entry(peer).or_insert_with(|| now.saturating_add_ms(after_ms))
    }
}

impl FabricDaemon {
    async fn call_checkpoint(&self, host: HostId, call: &CheckpointCall) -> FabricResult<CheckpointAnswer> {
        let peer = self.peers.lock().await.get(&host).cloned();
        let peer = peer.ok_or_else(|| FabricError::NotFound("the host is not a peer now".into()))?;
        let payload = minicbor::to_vec(call)
            .map_err(|e| FabricError::InvalidState(format!("encode a checkpoint call: {e}")))?;
        let called = self.call_peer_entry(&peer, PeerFrameOp::LedgerCheckpoint, payload);
        let reply = tokio::time::timeout(ANSWER_LIMIT, called)
            .await
            .map_err(|_| FabricError::Transport("the host did not answer in time".into()))??;
        minicbor::decode(&reply.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode a checkpoint answer: {e}")))
    }

    /// Answer the other host of a checkpoint.
    pub(crate) async fn answer_checkpoint(&self, from: HostId, call: CheckpointCall) -> FabricResult<CheckpointAnswer> {
        let (own, ledger) = (self.identity.host_id, self.ledger());
        let newest = ledger.newest_checkpoint(own, from)?;
        match call {
            CheckpointCall::IsCommitted(root) => {
                Ok(CheckpointAnswer::IsCommitted(newest.is_some_and(|(newest, _)| newest == root)))
            }
            CheckpointCall::Propose(_) if own < from => {
                Err(FabricError::Denied("the host with the lower id proposes the checkpoints".into()))
            }
            CheckpointCall::Propose(proposal) => {
                if let Some((_, newest)) = newest {
                    if checkpoint_in(&newest)?.checkpoint_epoch >= checkpoint_in(&proposal)?.checkpoint_epoch {
                        // The proposer did not get it.
                        return Ok(CheckpointAnswer::Signed(newest));
                    }
                }
                ledger.register_host_verifier(from, verifying_key(from)?, None)?;
                let signed = ledger.counter_sign_checkpoint(from, proposal, own)?;
                ledger.commit_balance_checkpoint(signed.clone()).await?;
                Ok(CheckpointAnswer::Signed(signed))
            }
        }
    }

    /// Agree with `peer` on a checkpoint over what is recorded between the two.
    async fn propose_checkpoint(&self, peer: HostId) -> FabricResult<()> {
        let (own, ledger) = (self.identity.host_id, self.ledger());
        ledger.register_host_verifier(peer, verifying_key(peer)?, None)?;
        let proposal = ledger.next_balance_checkpoint(own, peer)?;
        let envelope = ledger.sign_balance_checkpoint(&proposal, &[own])?;
        match self.call_checkpoint(peer, &CheckpointCall::Propose(envelope)).await? {
            CheckpointAnswer::Signed(signed) => ledger.commit_balance_checkpoint(signed).await,
            CheckpointAnswer::IsCommitted(_) => {
                Err(FabricError::InvalidState("the host answered another question than the one asked".into()))
            }
        }
    }

    async fn roll_up_with(&self, roots: &mut LedgerRoots, peer: HostId, now: BootTime) -> FabricResult<()> {
        let (own, ledger) = (self.identity.host_id, self.ledger());
        let is_due = roots.is_due(peer, ledger.has_uncovered(own, peer)?, now, ledger.policy().t_checkpoint_ms);
        if is_due && own < peer {
            self.propose_checkpoint(peer).await?;
            roots.due.remove(&peer);
        }
        let Some((checkpoint, _)) = ledger.newest_checkpoint(own, peer)? else {
            return Ok(());
        };
        if let Some(pinned) = root::pin(&roots.with(own, peer), checkpoint) {
            roots.put(peer, pinned)?;
        }
        if !ledger.has_reclaimable(own, peer)? {
            return Ok(());
        }
        let last = roots.with(own, peer);
        if last.barrier_cleared {
            if let Some(folded) = root::fold(&last) {
                roots.put(peer, folded)?;
            }
        } else if self.call_checkpoint(peer, &CheckpointCall::IsCommitted(checkpoint)).await?
            == CheckpointAnswer::IsCommitted(true)
        {
            roots.put(peer, root::clear(&last, now, &LeaseTimingPolicy::default())?)?;
        }
        ledger.reclaim_checkpointed(&roots.with(own, peer), now)?;
        Ok(())
    }

    /// One round with each host that this one has receipts with: sign what is due, and take one step towards the reclaim of what is signed.
    pub(crate) async fn roll_up_once(&self, now: BootTime) -> FabricResult<()> {
        let mut roots = self.ledger_roots.lock().await;
        for peer in self.ledger().checkpoint_peers(self.identity.host_id)? {
            let failure = self.roll_up_with(&mut roots, peer, now).await.err().map(|e| e.to_string());
            if let Some(why) = failure.as_ref().filter(|why| roots.failures.get(&peer) != Some(why)) {
                eprintln!("fabricd: balance checkpoint: {why}");
            }
            match failure {
                Some(why) => roots.failures.insert(peer, why),
                None => roots.failures.remove(&peer),
            };
        }
        Ok(())
    }

    /// Roll the ledger up, with `pause` between two rounds, until the daemon shuts down.
    pub(crate) fn spawn_ledger_rollup(&self, pause: Duration) {
        let daemon = self.clone();
        let mut stopped = Box::pin(Arc::clone(&self.shutdown_notify).notified_owned());
        tokio::spawn(async move {
            let mut last = (BootTime::now(), Instant::now());
            loop {
                tokio::select! {
                    () = &mut stopped => break,
                    () = tokio::time::sleep(pause) => {}
                }
                let round = (BootTime::now(), Instant::now());
                let passed = Duration::from_millis(round.0.saturating_sub_ms(last.0));
                if passed > round.1.duration_since(last.1) + SLEEP {
                    daemon.ledger_roots.lock().await.hold();
                }
                last = round;
                if let Err(e) = daemon.roll_up_once(round.0).await {
                    eprintln!("fabricd: balance checkpoints: {e}");
                }
            }
        });
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    use fabric_ledger::LedgerPolicy;
    use fabric_schema::cose::{USAGE_RECEIPT_AAD, USAGE_RECEIPT_CONTENT_TYPE, UsageReceipt};

    use crate::ingress::tests::until;
    use crate::usage_receipts::tests::{hosts, receipt};

    const T_CHECKPOINT: u64 = 3_600_000;

    /// A lender and a borrower, whose ledgers have the receipts of one microVM.
    struct Pair {
        hosts: [FabricDaemon; 2],
        last: Option<UsageReceipt>,
        now: BootTime,
    }

    impl Pair {
        async fn new(dir: &Path) -> Self {
            assert_eq!(LedgerPolicy::default().t_checkpoint_ms, T_CHECKPOINT);
            Self { hosts: hosts(dir, ["lender", "borrower"]).await, last: None, now: BootTime::now() }
        }

        fn ids(&self) -> [HostId; 2] {
            self.hosts.each_ref().map(|daemon| daemon.identity.host_id)
        }

        /// The one that proposes, and the other.
        fn by_id(&self) -> [&FabricDaemon; 2] {
            let [a, b] = &self.hosts;
            if a.identity.host_id < b.identity.host_id { [a, b] } else { [b, a] }
        }

        /// The next receipt, which earns the lender two units, in the ledgers of `whose`.
        async fn admit(&mut self, whose: &[usize]) {
            let next = receipt(&self.hosts[0], [7; 16], self.last.as_ref(), 1_000);
            let keys = self.hosts.each_ref().map(|daemon| daemon.identity.signing_key());
            let ids = self.ids();
            let envelope = CoseSignEnvelope::sign_ed25519_multi(
                &[(ids[0], &keys[0]), (ids[1], &keys[1])],
                Some(USAGE_RECEIPT_CONTENT_TYPE),
                minicbor::to_vec(&next).unwrap(),
                USAGE_RECEIPT_AAD,
            )
            .unwrap();
            for &at in whose {
                let ledger = self.hosts[at].ledger();
                for id in ids {
                    ledger.register_host_verifier(id, verifying_key(id).unwrap(), None).unwrap();
                }
                ledger.record_receipt(envelope.clone()).unwrap();
            }
            self.last = Some(next);
        }

        /// A round of both hosts, `ms` after the last one.
        async fn round(&mut self, ms: u64) {
            self.now = self.now.checked_add_ms(ms).unwrap();
            for daemon in self.by_id() {
                daemon.roll_up_once(self.now).await.unwrap();
            }
        }

        fn records(&self) -> [usize; 2] {
            self.hosts.each_ref().map(|daemon| daemon.ledger().verify_wal_chain().unwrap())
        }

        fn epochs(&self) -> [u64; 2] {
            let [a, b] = self.ids();
            self.hosts.each_ref().map(|daemon| {
                let newest = daemon.ledger().newest_checkpoint(a, b).unwrap();
                newest.map_or(0, |(_, envelope)| checkpoint_in(&envelope).unwrap().checkpoint_epoch)
            })
        }

        async fn earned(&self) -> [i64; 2] {
            let [a, b] = self.ids();
            let [first, second] = self.hosts.each_ref().map(|daemon| daemon.ledger().query_balance(a, b));
            [first.await.unwrap(), second.await.unwrap()]
        }
    }

    fn grace() -> u64 {
        LeaseTimingPolicy::default().t_gc_grace_ms
    }

    #[tokio::test]
    async fn two_hosts_sign_a_checkpoint_and_then_reclaim_its_receipts() {
        let tmp = tempfile::tempdir().unwrap();
        let mut pair = Pair::new(tmp.path()).await;
        for period in 1..=2 {
            for _ in 0..3 {
                pair.admit(&[0, 1]).await;
            }
            pair.round(0).await;
            pair.round(T_CHECKPOINT - 1).await;
            assert_eq!(pair.epochs(), [period - 1; 2], "it is not due yet");
            pair.round(1).await;
            assert_eq!(pair.epochs(), [period; 2]);
            let full = pair.records();
            // The answer of the other host, two epochs, and the grace.
            for _ in 0..4 {
                pair.round(1).await;
            }
            assert_eq!(pair.records(), full);
            pair.round(grace()).await;
            assert_eq!(pair.records(), [1, 1]);
            assert_eq!(pair.earned().await, [6 * i64::try_from(period).unwrap(); 2]);
        }
        // Nothing new, so nothing is signed.
        pair.round(T_CHECKPOINT).await;
        pair.round(T_CHECKPOINT).await;
        assert_eq!(pair.epochs(), [2, 2]);
    }

    #[tokio::test]
    async fn a_checkpoint_whose_answer_was_lost_is_given_again() {
        let tmp = tempfile::tempdir().unwrap();
        let mut pair = Pair::new(tmp.path()).await;
        pair.admit(&[0, 1]).await;
        let [proposer, other] = pair.by_id();
        let (own, peer) = (proposer.identity.host_id, other.identity.host_id);
        let propose = || {
            let ledger = proposer.ledger();
            let proposal = ledger.next_balance_checkpoint(own, peer).unwrap();
            CheckpointCall::Propose(ledger.sign_balance_checkpoint(&proposal, &[own]).unwrap())
        };
        let first = other.answer_checkpoint(own, propose()).await.unwrap();
        // The proposer goes on without the answer, and proposes the same epoch over more.
        pair.admit(&[0, 1]).await;
        let [proposer, other] = pair.by_id();
        let ledger = proposer.ledger();
        let proposal = ledger.next_balance_checkpoint(own, peer).unwrap();
        let again = CheckpointCall::Propose(ledger.sign_balance_checkpoint(&proposal, &[own]).unwrap());
        assert_eq!(other.answer_checkpoint(own, again).await.unwrap(), first);
        // The host with the higher id does not propose, or the two could sign two checkpoints of one epoch.
        let CheckpointAnswer::Signed(signed) = first else { panic!("{first:?}") };
        let refused = proposer.answer_checkpoint(peer, CheckpointCall::Propose(signed)).await.unwrap_err();
        assert!(matches!(refused, FabricError::Denied(_)), "{refused}");

        pair.round(0).await;
        pair.round(T_CHECKPOINT).await;
        assert_eq!(pair.epochs(), [1, 1]);
        pair.round(0).await;
        pair.round(T_CHECKPOINT).await;
        assert_eq!((pair.epochs(), pair.earned().await), ([2, 2], [4, 4]));
    }

    #[tokio::test]
    async fn a_receipt_that_one_host_lacks_holds_the_checkpoint_up_until_it_comes() {
        let tmp = tempfile::tempdir().unwrap();
        let mut pair = Pair::new(tmp.path()).await;
        pair.admit(&[0, 1]).await;
        let proposer = usize::from(pair.ids()[1] < pair.ids()[0]);
        pair.admit(&[proposer]).await;
        pair.round(0).await;
        pair.round(T_CHECKPOINT).await;
        assert_eq!(pair.epochs(), [0, 0]);
        let missing = pair.hosts[proposer].ledger().wal_records().unwrap().pop().unwrap();
        let envelope = minicbor::decode(&missing.signed_envelope_cbor).unwrap();
        pair.hosts[1 - proposer].ledger().record_receipt(envelope).unwrap();
        pair.round(0).await;
        assert_eq!((pair.epochs(), pair.earned().await), ([1, 1], [4, 4]));
    }

    #[tokio::test]
    async fn a_host_keeps_its_receipts_until_the_other_has_the_checkpoint_too() {
        let tmp = tempfile::tempdir().unwrap();
        let mut pair = Pair::new(tmp.path()).await;
        pair.admit(&[0, 1]).await;
        let [proposer, other] = pair.by_id();
        let (own, peer) = (proposer.identity.host_id, other.identity.host_id);
        let proposal = proposer.ledger().next_balance_checkpoint(own, peer).unwrap();
        let envelope = proposer.ledger().sign_balance_checkpoint(&proposal, &[own]).unwrap();
        let answer = other.answer_checkpoint(own, CheckpointCall::Propose(envelope)).await.unwrap();
        // The other host has it alone.
        let mut now = pair.now;
        for _ in 0..5 {
            now = now.checked_add_ms(grace()).unwrap();
            other.roll_up_once(now).await.unwrap();
        }
        assert_eq!(other.ledger().verify_wal_chain().unwrap(), 2);

        let CheckpointAnswer::Signed(signed) = answer else { panic!("{answer:?}") };
        proposer.ledger().commit_balance_checkpoint(signed).await.unwrap();
        other.roll_up_once(now).await.unwrap();
        // It may have slept since, so it asks again, and the grace begins with the new answer.
        other.ledger_roots.lock().await.hold();
        for _ in 0..2 {
            now = now.checked_add_ms(grace() / 2).unwrap();
            other.roll_up_once(now).await.unwrap();
            assert_eq!(other.ledger().verify_wal_chain().unwrap(), 2);
        }
        now = now.checked_add_ms(grace() / 2).unwrap();
        other.roll_up_once(now).await.unwrap();
        assert_eq!(other.ledger().verify_wal_chain().unwrap(), 1);
    }

    #[tokio::test]
    async fn a_daemon_does_the_rounds_by_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let mut pair = Pair::new(tmp.path()).await;
        pair.admit(&[0, 1]).await;
        pair.round(0).await;
        pair.round(T_CHECKPOINT).await;
        let [daemon, _] = &pair.hosts;
        let peer = pair.ids()[1];
        daemon.ledger_roots.lock().await.hold();
        daemon.spawn_ledger_rollup(Duration::from_millis(10));
        until("two epochs after the answer of the other host", async || {
            let roots = daemon.ledger_roots.lock().await;
            roots.roots.get(&peer).is_some_and(|root| root.barrier_cleared && root::fold(root).is_none())
        })
        .await;
    }

    #[tokio::test]
    async fn a_root_outlasts_a_restart_without_its_barrier() {
        let tmp = tempfile::tempdir().unwrap();
        let mut pair = Pair::new(tmp.path()).await;
        pair.admit(&[0, 1]).await;
        pair.round(0).await;
        pair.round(T_CHECKPOINT).await;
        pair.round(1).await;
        let [daemon, _] = &pair.hosts;
        let peer = pair.ids()[1];
        let known = daemon.ledger_roots.lock().await.roots[&peer].clone();
        assert!(known.barrier_cleared);
        let state_dir = &daemon.config.state_dir;
        assert_eq!(LedgerRoots::open(state_dir).unwrap().roots[&peer], root::hold(&known));
        let reopened = fabric_ledger::FabricLedger::open(daemon.ledger().policy(), &state_dir.join(LEDGER_DIR)).unwrap();
        assert_eq!(reopened.wal_records().unwrap(), daemon.ledger().wal_records().unwrap());
    }
}
