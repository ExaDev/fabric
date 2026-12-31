//! The stream on which the primaries of `shadow_live` sessions renew their leases, in [`QosClass::P0UrgentControl`].
//!
//! A voter that hears nothing lets the shadow take over, so nothing else that a daemon does may hold a renewal up. The renewals of both sides therefore run on a thread of their own, and wait for no lock that is held across I/O. Each peer has one connection for all sessions, with one request in flight, so a peer that falls silent costs one connection and one attempt at a time.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, QosClass};
use minicbor::{Decode, Encode};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Builder, Handle};
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::{Instant, timeout, timeout_at};

use crate::daemon::{
    PeerEntry, PeerFrameEnvelope, PeerFrameOp, hex_encode, read_framed_bytes, sign_peer_frame, verify_peer_frame,
    write_framed_bytes,
};
use crate::enrolled::EnrolledPeers;
use crate::hw_identity::HostIdentityAnchor;
use crate::peer_link::{PeerLinks, PeerStream, check_sender};
use crate::peer_paths::PeerPaths;
use crate::qos;
use crate::shadow_lease::{PrimaryLease, Stamp, TIMING, renewal_interval};
use crate::shadow_votes::WitnessLedger;
use crate::stop_signal::StopSignal;

/// What a connection for renewals begins with, ahead of the TLS handshake, so that this thread takes those alone. Every other connection begins with the handshake, whose first byte is smaller than any letter. Whoever changes this on its way only has the connection refused.
const GREETING: [u8; 8] = *b"FABRICP0";

/// How long a connection may stay without its first byte or its next request.
const IDLE_LIMIT: Duration = Duration::from_secs(15);

/// Attempts at a renewal that fit before the primary is fenced, so that one lost connection costs no lease.
const ATTEMPTS_PER_FENCE: u64 = 3;

/// The time for one attempt, from connecting to the answer.
fn attempt_limit() -> Duration {
    Duration::from_millis(TIMING.t_fence_primary_ms / ATTEMPTS_PER_FENCE)
}

/// One lease that the sender renews. The sender is the primary.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct Renewal {
    #[n(0)]
    pub vm_name: String,
    /// The session, by the id of the transfer that began it.
    #[n(1)]
    pub mig_id: String,
    /// The only host that may be promoted when the primary falls silent.
    #[n(2)]
    pub shadow_host_id: HostId,
    /// The last epoch that the shadow has, or 0 while it has nothing to start from.
    #[n(3)]
    pub committed_epoch: u64,
    #[n(4)]
    pub fencing_token: u64,
    /// When the primary sent this, on its own boot clock.
    #[n(5)]
    pub sent_boot_ms: u64,
    /// Whether the VM writes to storage that the shadow would write to as well.
    #[n(6)]
    pub writable_layer2: bool,
}

#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct RenewalReq {
    /// Different in every request, so that an old answer extends nothing.
    #[n(0)]
    nonce: u64,
    #[n(1)]
    renewals: Vec<Renewal>,
}

/// The answer to one [`Renewal`].
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct RenewalVote {
    #[n(0)]
    pub granted: bool,
    /// The voter is the shadow, and runs the VM.
    #[n(1)]
    pub superseded: bool,
    #[n(2)]
    pub reason: String,
}

#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct RenewalResp {
    #[n(0)]
    nonce: u64,
    /// In the order of the renewals.
    #[n(1)]
    votes: Vec<RenewalVote>,
}

/// The leases that this host renews with one peer.
struct Renewed {
    peer: PeerEntry,
    leases: Vec<Arc<PrimaryLease>>,
}

/// What the renewals need of a daemon.
pub(crate) struct LivenessCore {
    identity: HostIdentityAnchor,
    links: Arc<PeerLinks>,
    enrolled: Arc<EnrolledPeers>,
    ledger: Arc<Mutex<WitnessLedger>>,
    paths: PeerPaths,
    peers: Arc<AsyncMutex<BTreeMap<HostId, PeerEntry>>>,
    state_dir: PathBuf,
    /// Held while the decisions of this voter are written.
    saving: AsyncMutex<()>,
    renewed: Mutex<BTreeMap<HostId, Renewed>>,
}

/// The thread for the renewals, which ends with the last clone of the daemon.
pub(crate) struct Liveness {
    core: Arc<LivenessCore>,
    runtime: Handle,
    dropped: Arc<StopSignal>,
}

impl Drop for Liveness {
    fn drop(&mut self) {
        self.dropped.stop();
    }
}

impl LivenessCore {
    pub(crate) fn new(
        identity: HostIdentityAnchor,
        links: Arc<PeerLinks>,
        enrolled: Arc<EnrolledPeers>,
        ledger: Arc<Mutex<WitnessLedger>>,
        paths: PeerPaths,
        peers: Arc<AsyncMutex<BTreeMap<HostId, PeerEntry>>>,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            identity,
            links,
            enrolled,
            ledger,
            paths,
            peers,
            state_dir,
            saving: AsyncMutex::default(),
            renewed: Mutex::default(),
        }
    }

    fn ledger(&self) -> MutexGuard<'_, WitnessLedger> {
        // Every change to the ledger is one insertion or field, so a panic leaves none half done.
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn renewed(&self) -> MutexGuard<'_, BTreeMap<HostId, Renewed>> {
        // As with the ledger.
        self.renewed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Write the decisions of this voter, unless the file already has them. No answer that rests on a decision leaves this host before.
    pub(crate) async fn save_decisions(&self) -> FabricResult<()> {
        if !self.ledger().has_unsaved() {
            return Ok(());
        }
        let _saving = self.saving.lock().await;
        let (revision, bytes) = self.ledger().snapshot()?;
        let state_dir = self.state_dir.clone();
        tokio::task::spawn_blocking(move || WitnessLedger::write(&state_dir, &bytes))
            .await
            .map_err(|e| FabricError::Transport(format!("join writing the leases: {e}")))??;
        self.ledger().saved(revision);
        Ok(())
    }

    /// Answer the connections to `listener`: those for renewals here, and the others by whoever receives from `others`.
    async fn listen(self: Arc<Self>, listener: TcpListener, others: UnboundedSender<std::net::TcpStream>, shutdown: Arc<StopSignal>) {
        loop {
            tokio::select! {
                () = shutdown.notified() => return,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { return };
                    let (core, others, shutdown) = (Arc::clone(&self), others.clone(), Arc::clone(&shutdown));
                    tokio::spawn(async move {
                        tokio::select! {
                            () = shutdown.notified() => {}
                            served = core.serve(stream, others) => {
                                if let Err(e) = served {
                                    eprintln!("fabricd: a connection for lease renewals ended: {e}");
                                }
                            }
                        }
                    });
                }
            }
        }
    }

    async fn serve(&self, mut stream: TcpStream, others: UnboundedSender<std::net::TcpStream>) -> FabricResult<()> {
        let mut first = [0_u8];
        // Whoever connects and says nothing, or goes away, gets no answer on any stream.
        let Ok(Ok(1)) = timeout(IDLE_LIMIT, stream.peek(&mut first)).await else { return Ok(()) };
        if first != GREETING[..1] {
            let stream = stream.into_std().map_err(|e| FabricError::Transport(format!("hand a connection over: {e}")))?;
            // Without a receiver the daemon has ended.
            drop(others.send(stream));
            return Ok(());
        }
        let transport = |e: std::io::Error| FabricError::Transport(format!("connection for lease renewals: {e}"));
        stream.set_nodelay(true).map_err(transport)?;
        qos::mark(&stream, QosClass::P0UrgentControl).map_err(transport)?;
        let mut greeting = [0; GREETING.len()];
        match timeout(IDLE_LIMIT, stream.read_exact(&mut greeting)).await {
            Ok(Ok(_)) if greeting == GREETING => {}
            _ => return Err(FabricError::InvalidState("not a greeting".into())),
        }
        let mut stream = self.links.accept(stream).await?;
        // The primary closes the connection when it has no session left.
        while let Ok(Ok(request)) = timeout(IDLE_LIMIT, read_framed_bytes(&mut stream)).await {
            let request: PeerFrameEnvelope = decode(&request)?;
            verify_peer_frame(&request)?;
            let sender = request.sender_host_id;
            // Looked up for every request, so that a revoked peer loses its lease here at once.
            if !self.enrolled.contains(&sender) || request.op != PeerFrameOp::LeaseRenewal {
                return Err(FabricError::Denied(format!("no renewals from {}", hex_encode(&sender.0[..8]))));
            }
            check_sender(&stream, sender)?;
            let RenewalReq { nonce, renewals } = decode(&request.payload)?;
            let (votes, granted) = self.vote(sender, &renewals);
            self.save_decisions().await?;
            let answer = RenewalResp { nonce, votes };
            let answer = sign_peer_frame(&self.identity, request.request_id, PeerFrameOp::LeaseRenewal, encode(&answer)?);
            let answer = encode(&answer)?;
            // This voter counts the silence from here, which is later than when the primary sent the request.
            let now = BootTime::now();
            granted.iter().for_each(|contact| contact.advance(now));
            write_framed_bytes(&mut stream, &answer).await?;
        }
        Ok(())
    }

    /// Vote on `renewals`, which `sender` signed, and return the contact stamps of those granted.
    fn vote(&self, sender: HostId, renewals: &[Renewal]) -> (Vec<RenewalVote>, Vec<Arc<Stamp>>) {
        let mut ledger = self.ledger();
        let now = BootTime::now();
        let mut granted = Vec::new();
        let votes = renewals
            .iter()
            .map(|renewal| match ledger.renew(sender, renewal, now) {
                Ok(contact) => {
                    granted.push(contact);
                    RenewalVote { granted: true, superseded: false, reason: String::new() }
                }
                Err(reason) => RenewalVote {
                    granted: false,
                    superseded: ledger.runs_instead(self.identity.host_id, sender, renewal),
                    reason,
                },
            })
            .collect();
        (votes, granted)
    }

    /// The peer `id` as it is known now, and the leases to renew with it. Without a lease the peer is forgotten.
    fn due(&self, id: HostId) -> Option<(PeerEntry, Vec<Arc<PrimaryLease>>)> {
        let mut renewed = self.renewed();
        let entry = renewed.get_mut(&id)?;
        entry.leases.retain(|lease| !lease.is_over());
        if entry.leases.is_empty() {
            renewed.remove(&id);
            return None;
        }
        // A task that holds the peers may be waiting for a processor. The entry from the last time then has to do.
        if let Ok(peers) = self.peers.try_lock() {
            if let Some(peer) = peers.get(&id) {
                entry.peer = peer.clone();
            }
        }
        Some((entry.peer.clone(), entry.leases.clone()))
    }

    /// Renew every lease that this host has with `id`, until it has none.
    async fn renew_with(self: Arc<Self>, id: HostId) {
        let mut nonce = [0; 8];
        if let Err(e) = getrandom::fill(&mut nonce) {
            // The leases run out, which stops the VMs.
            return eprintln!("fabricd: no lease is renewed: getrandom: {e}");
        }
        let mut nonce = u64::from_le_bytes(nonce);
        let mut link = None;
        let mut trouble = None;
        while let Some((peer, leases)) = self.due(id) {
            let next = Instant::now() + renewal_interval();
            nonce = nonce.wrapping_add(1);
            let now_wrong = match self.renew_once(&mut link, &peer, nonce, &leases).await {
                Ok(refused) => refused,
                Err(e) => {
                    link = None;
                    Some(e.to_string())
                }
            };
            if now_wrong != trouble {
                let name = &peer.meta.node_name;
                match &now_wrong {
                    Some(why) => eprintln!("fabricd: {name} does not renew every lease: {why}"),
                    None => eprintln!("fabricd: {name} renews every lease again"),
                }
                trouble = now_wrong;
            }
            tokio::time::sleep_until(next).await;
        }
    }

    /// Ask `peer` once to renew `leases`, and return why it refused one of them.
    async fn renew_once(
        &self,
        link: &mut Option<PeerStream>,
        peer: &PeerEntry,
        nonce: u64,
        leases: &[Arc<PrimaryLease>],
    ) -> FabricResult<Option<String>> {
        let deadline = Instant::now() + attempt_limit();
        let sent = BootTime::now();
        let renewals = leases.iter().map(|lease| Renewal {
            vm_name: lease.vm_name.clone(),
            mig_id: lease.mig_id.clone(),
            shadow_host_id: lease.shadow_host,
            committed_epoch: lease.committed_epoch(),
            fencing_token: lease.fencing_token(),
            sent_boot_ms: sent.as_millis(),
            writable_layer2: lease.writable_layer2,
        });
        let request = RenewalReq { nonce, renewals: renewals.collect() };
        let request = encode(&sign_peer_frame(&self.identity, nonce, PeerFrameOp::LeaseRenewal, encode(&request)?))?;
        let stream = match link {
            Some(stream) => stream,
            None => link.insert(self.connect(peer, deadline).await?),
        };
        let answer = timeout_at(deadline, async {
            write_framed_bytes(stream, &request).await?;
            read_framed_bytes(stream).await
        });
        let answer = answer.await.map_err(|_| FabricError::Transport("no answer in time".into()))??;
        let answer: PeerFrameEnvelope = decode(&answer)?;
        verify_peer_frame(&answer)?;
        let id = peer.meta.host_id;
        if answer.sender_host_id != id || !self.enrolled.contains(&id) || answer.op != PeerFrameOp::LeaseRenewal {
            return Err(FabricError::Denied("another host answered, or its key is revoked".into()));
        }
        let answer: RenewalResp = decode(&answer.payload)?;
        if answer.nonce != nonce || answer.votes.len() != leases.len() {
            return Err(FabricError::Denied("the answer is to another request".into()));
        }
        let mut refused = None;
        for (lease, vote) in leases.iter().zip(answer.votes) {
            if vote.granted {
                lease.acknowledge(id, sent);
                continue;
            }
            // Only the shadow itself knows that it runs. A witness that voted for it does not.
            if vote.superseded && id == lease.shadow_host {
                lease.supersede();
            }
            refused = Some(format!("'{}': {}", lease.vm_name, vote.reason));
        }
        Ok(refused)
    }

    /// Connect to the address of `peer` that is tried first.
    async fn connect(&self, peer: &PeerEntry, deadline: Instant) -> FabricResult<PeerStream> {
        let id = peer.meta.host_id;
        let addr = self
            .paths
            .candidates(peer)
            .into_iter()
            .next()
            .ok_or_else(|| FabricError::Transport("no address".into()))?;
        let started = Instant::now();
        let connecting = self.links.dial(&addr, id, Some(QosClass::P0UrgentControl), &GREETING);
        let failed = match timeout_at(deadline, connecting).await {
            Ok(Ok(stream)) => {
                self.paths.record_success(id, &addr, started.elapsed());
                return Ok(stream);
            }
            Ok(Err(e)) => e,
            Err(_) => FabricError::Transport(format!("connect peer {addr}: no connection in time")),
        };
        // The next attempt then goes to another address, if there is one.
        self.paths.record_failure(id, &addr);
        Err(failed)
    }
}

impl Liveness {
    /// Start the thread, which accepts the connections to `listener`. Those that are not for renewals come out of the receiver.
    ///
    /// # Errors
    ///
    /// `Transport` when the thread, its runtime or the listener cannot be set up.
    pub(crate) fn start(
        core: LivenessCore,
        listener: TcpListener,
        shutdown: Arc<StopSignal>,
    ) -> FabricResult<(Self, UnboundedReceiver<std::net::TcpStream>)> {
        let failed = |what: &str, e: std::io::Error| FabricError::Transport(format!("{what} for lease renewals: {e}"));
        let listener = listener.into_std().map_err(|e| failed("listener", e))?;
        let runtime = Builder::new_current_thread().enable_all().build().map_err(|e| failed("runtime", e))?;
        let listener = {
            let _entered = runtime.enter();
            TcpListener::from_std(listener).map_err(|e| failed("listener", e))?
        };
        let core = Arc::new(core);
        let dropped = Arc::new(StopSignal::default());
        let (others, handed_over) = unbounded_channel();
        let liveness = Self { core: Arc::clone(&core), runtime: runtime.handle().clone(), dropped: Arc::clone(&dropped) };
        std::thread::Builder::new()
            .name("fabric-p0".into())
            .spawn(move || {
                runtime.block_on(async {
                    tokio::spawn(core.listen(listener, others, shutdown));
                    dropped.notified().await;
                });
                // A call to a VMM that hangs must not keep the thread.
                runtime.shutdown_background();
            })
            .map_err(|e| failed("thread", e))?;
        Ok((liveness, handed_over))
    }

    /// Renew `lease` with `voters`, and stop its VM whenever it runs out.
    pub(crate) fn keep(&self, lease: &Arc<PrimaryLease>, voters: &[PeerEntry]) {
        let mut renewed = self.core.renewed();
        for peer in voters {
            let id = peer.meta.host_id;
            renewed
                .entry(id)
                .or_insert_with(|| {
                    self.runtime.spawn(Arc::clone(&self.core).renew_with(id));
                    Renewed { peer: peer.clone(), leases: Vec::new() }
                })
                .leases
                .push(Arc::clone(lease));
        }
        let lease = Arc::clone(lease);
        self.runtime.spawn(async move { lease.keep_fenced().await });
    }

    pub(crate) async fn save_decisions(&self) -> FabricResult<()> {
        self.core.save_decisions().await
    }
}

fn encode<T: Encode<()>>(value: &T) -> FabricResult<Vec<u8>> {
    minicbor::to_vec(value).map_err(|e| FabricError::InvalidState(format!("encode lease renewal: {e}")))
}

fn decode<'b, T: Decode<'b, ()>>(bytes: &'b [u8]) -> FabricResult<T> {
    minicbor::decode(bytes).map_err(|e| FabricError::InvalidState(format!("decode lease renewal: {e}")))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::daemon::FabricDaemon;
    use crate::daemon::tests::{enrolled_pair, enrolled_witness};
    use crate::hw_identity::load_or_create_host_identity;
    use crate::daemon_m20::{RAM_PAGE_BYTES, RamPageEntry, ShadowEpochPushReq, ShadowSessionState};
    use crate::node_bound::tests::short_dir;
    use crate::shadow_lease::FIRST_HELD_EPOCH;
    use crate::shadow_lease::tests::RecordedPower;
    use crate::shadow_votes::ShadowVoters;
    use crate::shadow_votes::tests::promotion;

    /// `primary` holds the lease of session `m` of a VM `app`, whose shadow on `shadow` has an epoch.
    async fn hold(primary: &FabricDaemon, shadow: &FabricDaemon) -> (Arc<RecordedPower>, Arc<PrimaryLease>) {
        hold_with(primary, shadow, None).await
    }

    /// The same as [`hold`], with a third voter.
    async fn hold_with(
        primary: &FabricDaemon,
        shadow: &FabricDaemon,
        witness: Option<&FabricDaemon>,
    ) -> (Arc<RecordedPower>, Arc<PrimaryLease>) {
        let witnesses: Vec<String> = witness.iter().map(|_| "c".into()).collect();
        shadow.begin_shadow("app", "m", ("a", primary.identity().host_id)).await.unwrap();
        {
            let mut sessions = shadow.shadow_sessions.lock().await;
            let session = sessions.get_mut("app").unwrap();
            session.committed_epoch = 1;
            session.witness_nodes.clone_from(&witnesses);
        }
        let voters = ShadowVoters { vm_name: "app".into(), mig_id: "m".into(), shadow: "b".into(), witnesses };
        let peer = primary.resolve_target_peer("b").await.unwrap();
        let vm = Arc::new(RecordedPower::default());
        let (lease, peers) = primary.new_shadow_lease(&voters, &peer, false, "00", vm.clone()).await.unwrap();
        let session = ShadowSessionState {
            lease: Some(Arc::clone(&lease)),
            ..ShadowSessionState::new("app", "m", "active", ("a", primary.identity().host_id), "b")
        };
        primary.shadow_sessions.lock().await.insert("app".into(), session);
        primary.hold_shadow_lease(&lease, &peers, "00").await.unwrap();
        lease.commit(FIRST_HELD_EPOCH, 1);
        // Until a renewal names the epoch, a voter refuses every promotion for the lack of one.
        let id = shadow.identity().host_id;
        let refuses = |voter: &FabricDaemon| {
            voter.witness_ledger().vote(id, &promotion(id, "m"), BootTime::now()).reason.contains("renewed its lease")
        };
        until(|| refuses(shadow) && witness.is_none_or(refuses))
        .await;
        (vm, lease)
    }

    /// Encode and sign epochs as a primary sends them, without giving up the processor, until `limit_ms` have passed on the boot clock. Returns the number of frames.
    fn encode_epochs(daemon: &FabricDaemon, limit_ms: u64) -> usize {
        let start = BootTime::now();
        let mut frames = 0;
        while BootTime::now().saturating_sub_ms(start) < limit_ms {
            let epoch = ShadowEpochPushReq {
                vm_name: "app".into(),
                mig_id: "m".into(),
                epoch: 2,
                ram_pages: (0..256).map(|page_index| RamPageEntry { page_index, data: vec![1; RAM_PAGE_BYTES] }).collect(),
                disk_blocks: Vec::new(),
                config_json: None,
                state_json: None,
                is_final: false,
                writable_layer2: false,
                lan_storage_domains: 3,
                t_max_shadow_ms: TIMING.t_max_shadow_ms,
                rtt_us: 100,
                primary_node: "a".into(),
                fencing_token: 2,
                witness_nodes: Vec::new(),
                swap_extents: Vec::new(),
                workspace_steps: Vec::new(),
            };
            let frame = sign_peer_frame(daemon.identity(), 1, PeerFrameOp::ShadowEpochPush, encode(&epoch).unwrap());
            frames += usize::from(!encode(&frame).unwrap().is_empty());
        }
        frames
    }

    /// Wait until `is_so`, which another thread brings about.
    async fn until(is_so: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while !is_so() {
                tokio::time::sleep(renewal_interval() / 4).await;
            }
        })
        .await
        .expect("it comes about");
    }

    #[tokio::test]
    async fn bulk_epochs_that_starve_every_other_task_of_the_primary_cost_it_no_lease() {
        let tmp = short_dir();
        let pair = enrolled_pair(tmp.path()).await;
        let c = &enrolled_witness(tmp.path(), &pair).await;
        let [a, b] = &pair;
        let (vm, lease) = hold_with(a, b, Some(c)).await;
        // All daemons have only the thread of this test for their tasks, and the epochs keep it for twice the silence that promotes a shadow.
        assert!(encode_epochs(a, 2 * TIMING.t_shadow_promote_ms) > 0);
        assert!(!lease.is_fenced(BootTime::now()));
        assert!(vm.seen().is_empty(), "the VM never stopped");
        let promoted = b.promote_shadow_by_vote("app", None).await;
        let id = b.identity().host_id;
        let elected = c.witness_ledger().vote(id, &promotion(id, "m"), BootTime::now());
        assert!(!elected.granted, "a majority promoted the shadow of a primary that runs: {promoted:?}");
        assert!(matches!(&promoted, Err(FabricError::Denied(why)) if why.contains("renewed its lease")), "{promoted:?}");
        assert_eq!(b.shadow_sessions.lock().await["app"].role, "shadow");
    }

    #[tokio::test]
    async fn a_revoked_primary_stops_its_vm_until_it_is_enrolled_again() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (vm, lease) = hold(a, b).await;
        // The silence that follows must not start the shadow.
        b.shadow_sessions.lock().await.clear();
        let id = a.identity().host_id;
        b.authorized_peers.change(|known| known.remove(&id)).await.unwrap();
        until(|| vm.seen() == [false]).await;
        assert!(lease.is_fenced(BootTime::now()));
        b.authorized_peers.change(|known| known.insert(id)).await.unwrap();
        until(|| vm.seen() == [false, true]).await;
    }

    #[tokio::test]
    async fn a_primary_without_its_lease_stores_no_disk_root() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (_, lease) = hold(a, b).await;
        a.check_has_lease("app").await.unwrap();
        a.check_has_lease("a VM without a shadow").await.unwrap();
        lease.supersede();
        a.check_has_lease("app").await.unwrap_err();
    }

    #[tokio::test]
    async fn a_silent_peer_has_one_renewal_in_flight() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stranger = load_or_create_host_identity(&tmp.path().join("stranger"), "stranger").unwrap();
        let links = PeerLinks::new(&stranger).unwrap();
        let mut silent = a.resolve_target_peer("b").await.unwrap();
        silent.meta.host_id = stranger.host_id;
        silent.meta.underlays = None;
        silent.connect_addr = listener.local_addr().unwrap().to_string();
        let leases = ["m", "n"].map(|mig_id| {
            let vm = Arc::new(RecordedPower::default());
            Arc::new(PrimaryLease::new(("app", mig_id), b.identity().host_id, [silent.meta.host_id], false, vm, Arc::default()))
        });
        for lease in &leases {
            a.liveness.keep(lease, std::slice::from_ref(&silent));
        }
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; GREETING.len()];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, GREETING);
            let mut stream = links.accept(stream).await.unwrap();
            let request: PeerFrameEnvelope = decode(&read_framed_bytes(&mut stream).await.unwrap()).unwrap();
            let request: RenewalReq = decode(&request.payload).unwrap();
            assert!((1..=leases.len()).contains(&request.renewals.len()), "all sessions share the request");
            // The connection ends without a second request, and the next attempt comes on a new one.
            read_framed_bytes(&mut stream).await.unwrap_err();
        }
        leases.iter().for_each(|lease| lease.end());
        until(|| a.liveness.core.renewed().is_empty()).await;
    }

    #[tokio::test]
    async fn an_answer_to_another_request_or_from_another_host_extends_nothing() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let peer = a.resolve_target_peer("b").await.unwrap();
        let shadow = b.identity().host_id;
        for (signer, nonce_off_by, is_taken) in [(b, 0, true), (b, 1, false), (a, 0, false)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let lease = Arc::new(PrimaryLease::new(("app", "m"), shadow, [shadow], false, Arc::new(RecordedPower::default()), Arc::default()));
            let address = listener.local_addr().unwrap().to_string();
            let accepted = async { b.links.accept(listener.accept().await.unwrap().0).await.unwrap() };
            let (dialled, mut stream) = tokio::join!(a.links.dial(&address, shadow, None, &[]), accepted);
            let mut link = Some(dialled.unwrap());
            let answer = async {
                let request: PeerFrameEnvelope = decode(&read_framed_bytes(&mut stream).await.unwrap()).unwrap();
                let request: RenewalReq = decode(&request.payload).unwrap();
                let vote = RenewalVote { granted: true, superseded: false, reason: String::new() };
                let answer = RenewalResp { nonce: request.nonce - nonce_off_by, votes: vec![vote] };
                let answer = sign_peer_frame(signer.identity(), 1, PeerFrameOp::LeaseRenewal, encode(&answer).unwrap());
                write_framed_bytes(&mut stream, &encode(&answer).unwrap()).await.unwrap();
            };
            let leases = [Arc::clone(&lease)];
            let (renewed, ()) = tokio::join!(a.liveness.core.renew_once(&mut link, &peer, 7, &leases), answer);
            assert_eq!(renewed.is_ok(), is_taken);
            lease.commit(FIRST_HELD_EPOCH, 1);
            assert_eq!(lease.is_fenced(BootTime::now()), !is_taken);
        }
    }

    #[tokio::test]
    async fn the_session_of_a_superseded_primary_ends_and_its_vm_stays_stopped() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (vm, _) = hold(a, b).await;
        {
            // As after a silence of the primary that was long enough.
            let me = b.identity().host_id;
            let later = BootTime::now().saturating_add_ms(2 * TIMING.t_shadow_promote_ms);
            let mut ledger = b.witness_ledger();
            assert!(ledger.vote(me, &promotion(me, "m"), later).granted);
            ledger.runs_now("app", "m");
        }
        until(|| a.shadow_sessions.try_lock().is_ok_and(|sessions| sessions.is_empty())).await;
        until(|| vm.seen() == [false]).await;
    }

    #[test]
    fn the_thread_ends_with_its_daemon() {
        let tmp = short_dir();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let core = runtime.block_on(async {
            let [a, _b] = enrolled_pair(tmp.path()).await;
            Arc::downgrade(&a.liveness.core)
        });
        drop(runtime);
        tokio::runtime::Runtime::new().unwrap().block_on(until(|| core.upgrade().is_none()));
    }
}
