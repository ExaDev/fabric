//! Who may write in a `shadow_live` session, as its voters decide it.
//!
//! The voters are the primary, the shadow and the witnesses that the primary named when the session began. The primary renews its lease with them on the stream of [`crate::liveness`]. Promoting the shadow and ending the session each take a majority of them, so any two majorities share a voter, and that voter keeps to the first of the two decisions that it made, also after a restart. The primary never votes for its shadow.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::shadow_timing::ShadowStorageFence;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, hex_encode, write_state_file};
use crate::liveness::Renewal;
use crate::shadow_lease::{PrimaryLease, Stamp, TIMING, VmPower, renewal_interval};
use crate::shadow_live::{FenceEvidence, ShadowLiveStatus};

/// How long a voter has to answer a promotion or the end of a session, and a majority the first renewal.
const VOTE_TIMEOUT: Duration = Duration::from_secs(2);

/// The file in the state directory that has the decisions of this host as a voter.
const DECISIONS_FILE: &str = "witness-leases";

/// The least number of `voters` that no other such number of them can do without.
pub(crate) const fn majority(voters: usize) -> usize {
    voters / 2 + 1
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) enum WitnessVoteReq {
    #[n(1)]
    RequestPromote {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        candidate_host_id: HostId,
        #[n(2)]
        proposed_fence: u64,
        #[n(4)]
        mig_id: String,
    },
    /// The primary ends a session. A voter that grants this never promotes the shadow of that session.
    #[n(2)]
    RequestDegrade {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        owner_host_id: HostId,
        #[n(2)]
        reason: String,
        #[n(3)]
        mig_id: String,
    },
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct WitnessVoteResp {
    #[n(0)]
    pub granted: bool,
    #[n(1)]
    pub fencing_token: u64,
    #[n(2)]
    pub reason: String,
}

/// What a voter last decided about a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
enum Decision {
    /// The primary has the lease, and the shadow may be promoted once it falls silent.
    #[n(0)]
    Held,
    /// The primary ended the session.
    #[n(1)]
    Ended,
    /// The shadow was promoted, and is the owner now.
    #[n(2)]
    Promoted,
    /// This voter is the shadow, and has started the VM.
    #[n(3)]
    Runs,
}

/// A session that another one has followed at this voter.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct Previous {
    #[n(0)]
    mig_id: String,
    /// Whether this voter was its shadow and started the VM.
    #[n(1)]
    ran_here: bool,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
struct WitnessLease {
    #[n(0)]
    owner: HostId,
    #[n(1)]
    mig_id: String,
    /// The only host that may be promoted.
    #[n(2)]
    shadow: HostId,
    #[n(3)]
    fencing_token: u64,
    /// Whether the shadow has an epoch to start from.
    #[n(4)]
    is_armed: bool,
    #[n(5)]
    writable_layer2: bool,
    #[n(6)]
    decision: Decision,
    /// The session before this one, which a renewal that arrives late must not bring back.
    #[n(7)]
    previous: Option<Previous>,
    /// When this voter last granted the lease. It is the time of the start in a lease that a restarted voter read, because the primary may have renewed it until just before.
    #[cbor(skip)]
    contact: Arc<Stamp>,
    /// When the primary sent the last renewal that this voter granted, on the clock of the primary.
    #[cbor(skip)]
    last_sent_boot_ms: u64,
}

impl WitnessLease {
    /// Whether the owner has been silent for so long that another host may have the VM.
    fn is_stale(&self, now: BootTime) -> bool {
        TIMING.witness_lease_is_stale(self.contact.get(), now)
    }

    fn runs_here(&self) -> bool {
        self.decision == Decision::Runs
    }
}

/// The decisions of this host as a voter, by the name of the VM.
#[derive(Debug, Default)]
pub(crate) struct WitnessLedger {
    leases: BTreeMap<String, WitnessLease>,
    /// Disk roots that are being stored at this moment, by the name of the VM.
    root_commits: BTreeMap<String, usize>,
    /// Counts the changes that a restarted voter has to know.
    revision: u64,
    saved_revision: u64,
}

impl WitnessLedger {
    /// The decisions that this host recorded in `state_dir` before it started at `now`.
    ///
    /// # Errors
    ///
    /// `Transport` or `InvalidState` when there is a file that cannot be read. Without its decisions a voter could contradict them.
    pub(crate) fn load(state_dir: &Path, now: BootTime) -> FabricResult<Self> {
        let bytes = match std::fs::read(state_dir.join(DECISIONS_FILE)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(FabricError::Transport(format!("read {DECISIONS_FILE}: {e}"))),
        };
        let leases: BTreeMap<String, WitnessLease> = minicbor::decode(&bytes)
            .map_err(|e| FabricError::InvalidState(format!("decode {DECISIONS_FILE}: {e}")))?;
        leases.values().for_each(|lease| lease.contact.advance(now));
        Ok(Self { leases, ..Self::default() })
    }

    /// Record in `state_dir` what [`Self::snapshot`] returned.
    pub(crate) fn write(state_dir: &Path, snapshot: &[u8]) -> FabricResult<()> {
        write_state_file(state_dir, DECISIONS_FILE, snapshot)
    }

    pub(crate) fn has_unsaved(&self) -> bool {
        self.revision != self.saved_revision
    }

    /// The decisions to record, and the revision that they are of.
    pub(crate) fn snapshot(&self) -> FabricResult<(u64, Vec<u8>)> {
        let bytes = minicbor::to_vec(&self.leases)
            .map_err(|e| FabricError::InvalidState(format!("encode {DECISIONS_FILE}: {e}")))?;
        Ok((self.revision, bytes))
    }

    /// The decisions up to `revision` are recorded.
    pub(crate) fn saved(&mut self, revision: u64) {
        self.saved_revision = self.saved_revision.max(revision);
    }

    /// Renew the lease of `owner`, which signed `renewal`, and return the stamp of the last contact with it.
    ///
    /// # Errors
    ///
    /// Why the owner has no lease here any more.
    pub(crate) fn renew(&mut self, owner: HostId, renewal: &Renewal, now: BootTime) -> Result<Arc<Stamp>, String> {
        let Renewal { vm_name, mig_id, shadow_host_id, .. } = renewal;
        if let Some(lease) = self.leases.get_mut(vm_name) {
            if lease.previous.as_ref().is_some_and(|previous| previous.mig_id == *mig_id) {
                return Err("another session has followed this one".into());
            }
            if lease.mig_id == *mig_id {
                if lease.owner != owner {
                    return Err("another host has the lease of this session".into());
                }
                if lease.decision != Decision::Held || lease.shadow != *shadow_host_id {
                    return Err("this session is over, or has another shadow".into());
                }
                if renewal.sent_boot_ms <= lease.last_sent_boot_ms {
                    return Err("older than the last renewal".into());
                }
                lease.last_sent_boot_ms = renewal.sent_boot_ms;
                lease.fencing_token = lease.fencing_token.max(renewal.fencing_token);
                lease.contact.advance(now);
                let is_armed = renewal.committed_epoch > 0;
                if (lease.is_armed, lease.writable_layer2) != (is_armed, renewal.writable_layer2) {
                    (lease.is_armed, lease.writable_layer2) = (is_armed, renewal.writable_layer2);
                    self.revision += 1;
                }
                return Ok(Arc::clone(&lease.contact));
            }
            if lease.owner != owner && lease.decision != Decision::Ended && !lease.is_stale(now) {
                return Err("another host has the lease".into());
            }
        }
        let previous = self
            .leases
            .remove(vm_name)
            .map(|lease| Previous { ran_here: lease.runs_here(), mig_id: lease.mig_id });
        let contact = Arc::new(Stamp::at(now));
        let lease = WitnessLease {
            owner,
            mig_id: mig_id.clone(),
            shadow: *shadow_host_id,
            fencing_token: renewal.fencing_token,
            is_armed: renewal.committed_epoch > 0,
            writable_layer2: renewal.writable_layer2,
            decision: Decision::Held,
            previous,
            contact: Arc::clone(&contact),
            last_sent_boot_ms: renewal.sent_boot_ms,
        };
        self.leases.insert(vm_name.clone(), lease);
        self.revision += 1;
        Ok(contact)
    }

    /// Give `primary` the lease of session `mig_id`, whose shadow comes to this host, `shadow`. The shadow so knows its primary from the transfer, and refuses every other host from the start.
    ///
    /// # Errors
    ///
    /// Why `primary` gets no lease here.
    pub(crate) fn announce(
        &mut self,
        primary: HostId,
        (vm_name, mig_id): (&str, &str),
        shadow: HostId,
        now: BootTime,
    ) -> Result<Arc<Stamp>, String> {
        let first = Renewal {
            vm_name: vm_name.to_owned(),
            mig_id: mig_id.to_owned(),
            shadow_host_id: shadow,
            committed_epoch: 0,
            fencing_token: 0,
            sent_boot_ms: 0,
            writable_layer2: false,
        };
        self.renew(primary, &first, now)
    }

    /// Whether this voter, `me`, was the shadow of the session of `renewal` and has started the VM, so that `sender` has to stop its own.
    pub(crate) fn runs_instead(&self, me: HostId, sender: HostId, renewal: &Renewal) -> bool {
        self.leases.get(&renewal.vm_name).is_some_and(|lease| {
            let is_it = lease.mig_id == renewal.mig_id && lease.runs_here() && lease.owner == me;
            let was_it = lease
                .previous
                .as_ref()
                .is_some_and(|previous| previous.mig_id == renewal.mig_id && previous.ran_here);
            sender != me && (is_it || was_it)
        })
    }

    /// Decide on `req`, which `sender` signed. A request in the name of another host is refused.
    pub(crate) fn vote(&mut self, sender: HostId, req: &WitnessVoteReq, now: BootTime) -> WitnessVoteResp {
        let (vm_name, on_behalf_of) = match req {
            WitnessVoteReq::RequestDegrade { vm_name, owner_host_id, .. } => (vm_name, *owner_host_id),
            WitnessVoteReq::RequestPromote { vm_name, candidate_host_id, .. } => (vm_name, *candidate_host_id),
        };
        let decided = if on_behalf_of == sender {
            match req {
                WitnessVoteReq::RequestPromote { mig_id, proposed_fence, .. } => {
                    self.promote(vm_name, sender, mig_id, *proposed_fence, now)
                }
                WitnessVoteReq::RequestDegrade { mig_id, .. } => self.end(vm_name, sender, mig_id, now),
            }
        } else {
            Err(format!("sent by {}, not by the host that it names", hex_encode(&sender.0[..8])))
        };
        let fencing_token = self.leases.get(vm_name).map_or(0, |lease| lease.fencing_token);
        match decided {
            Ok(reason) => WitnessVoteResp { granted: true, fencing_token, reason: reason.into() },
            Err(reason) => WitnessVoteResp { granted: false, fencing_token, reason },
        }
    }

    /// Fail unless `candidate` may take the VM over at `now` as far as this voter knows.
    fn check_promotion(&self, vm_name: &str, candidate: HostId, mig_id: &str, now: BootTime) -> Result<(), String> {
        let lease = self
            .leases
            .get(vm_name)
            .filter(|lease| lease.mig_id == mig_id)
            .ok_or("no lease of this session is known here")?;
        if lease.shadow != candidate {
            return Err("another host is the shadow of this session".into());
        }
        match lease.decision {
            Decision::Promoted | Decision::Runs => return Ok(()),
            Decision::Ended => return Err("the primary ended this session".into()),
            Decision::Held => {}
        }
        if !lease.is_armed {
            return Err("the shadow has no epoch that its primary knows of".into());
        }
        let storage = if lease.writable_layer2 {
            ShadowStorageFence::WritableLease { barrier_cleared: !self.root_commits.contains_key(vm_name) }
        } else {
            ShadowStorageFence::NoWritableLease
        };
        if TIMING.may_promote_shadow(lease.contact.get(), now, storage) {
            return Ok(());
        }
        let silence_ms = now.saturating_sub_ms(lease.contact.get());
        Err(format!("the primary renewed its lease {silence_ms} ms ago, or a root of its disk is being stored"))
    }

    fn promote(
        &mut self,
        vm_name: &str,
        candidate: HostId,
        mig_id: &str,
        proposed_fence: u64,
        now: BootTime,
    ) -> Result<&'static str, String> {
        self.check_promotion(vm_name, candidate, mig_id, now)?;
        if let Some(lease) = self.leases.get_mut(vm_name).filter(|lease| lease.decision == Decision::Held) {
            lease.owner = candidate;
            lease.fencing_token = proposed_fence.max(lease.fencing_token.saturating_add(1));
            lease.contact.advance(now);
            lease.decision = Decision::Promoted;
            self.revision += 1;
        }
        Ok("promoted")
    }

    /// This host has started the VM of session `mig_id` in place of its primary.
    pub(crate) fn runs_now(&mut self, vm_name: &str, mig_id: &str) {
        let promoted = |lease: &&mut WitnessLease| lease.mig_id == mig_id && lease.decision == Decision::Promoted;
        if let Some(lease) = self.leases.get_mut(vm_name).filter(promoted) {
            lease.decision = Decision::Runs;
            self.revision += 1;
        }
    }

    fn end(&mut self, vm_name: &str, owner: HostId, mig_id: &str, now: BootTime) -> Result<&'static str, String> {
        let Some(lease) = self.leases.get_mut(vm_name) else {
            // Kept, so that a renewal which arrives late does not begin the session again.
            let lease = WitnessLease {
                owner,
                mig_id: mig_id.to_owned(),
                shadow: owner,
                fencing_token: 0,
                is_armed: false,
                writable_layer2: false,
                decision: Decision::Ended,
                previous: None,
                contact: Arc::new(Stamp::at(now)),
                last_sent_boot_ms: 0,
            };
            self.leases.insert(vm_name.to_owned(), lease);
            self.revision += 1;
            return Ok("ended");
        };
        if lease.owner != owner || lease.mig_id != mig_id {
            return Err("the lease is of another host or session".into());
        }
        if lease.decision != Decision::Ended {
            lease.decision = Decision::Ended;
            self.revision += 1;
        }
        Ok("ended")
    }

    /// Hold promotions of the shadow of `vm_name` while `sender` stores a root of its disk, until [`Self::end_root_commit`].
    ///
    /// # Errors
    ///
    /// `Denied` when another host has taken the VM over. What this host stores is from then on only of that one.
    pub(crate) fn begin_root_commit(&mut self, vm_name: &str, sender: HostId) -> FabricResult<()> {
        let taken_over = self.leases.get(vm_name).is_some_and(|lease| {
            matches!(lease.decision, Decision::Promoted | Decision::Runs) && lease.owner != sender
        });
        if taken_over {
            return Err(FabricError::Denied(format!("another host has taken '{vm_name}' over")));
        }
        *self.root_commits.entry(vm_name.to_owned()).or_default() += 1;
        Ok(())
    }

    pub(crate) fn end_root_commit(&mut self, vm_name: &str) {
        if let Some(count) = self.root_commits.get_mut(vm_name) {
            *count -= 1;
            if *count == 0 {
                self.root_commits.remove(vm_name);
            }
        }
    }
}

/// A session as its primary sees it, with the names of the other voters.
#[derive(Debug, Clone)]
pub(crate) struct ShadowVoters {
    pub vm_name: String,
    pub mig_id: String,
    pub shadow: String,
    pub witnesses: Vec<String>,
}

impl ShadowVoters {
    /// The voters besides the primary.
    fn others(&self) -> impl Iterator<Item = String> + '_ {
        std::iter::once(&self.shadow).chain(&self.witnesses).cloned()
    }
}

impl FabricDaemon {
    pub(crate) fn witness_ledger(&self) -> MutexGuard<'_, WitnessLedger> {
        // Every change to the ledger is one insertion or field, so a panic leaves none half done.
        self.witness_leases.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Vote on a request that `sender` signed. The answer goes out only once the decision is on the disk.
    ///
    /// # Errors
    ///
    /// Those of recording the decision.
    pub(crate) async fn handle_witness_lease_vote(&self, sender: HostId, req: WitnessVoteReq) -> FabricResult<WitnessVoteResp> {
        let vote = self.witness_ledger().vote(sender, &req, BootTime::now());
        self.liveness.save_decisions().await?;
        if let (true, WitnessVoteReq::RequestDegrade { vm_name, mig_id, .. }) = (vote.granted, req) {
            self.drop_shadow(&vm_name, |st| st.primary_host == sender && st.mig_id == mig_id).await;
        }
        Ok(vote)
    }

    /// Store `manifest` for `sender`, unless another host has taken its VM over.
    pub(crate) fn commit_root_of(&self, sender: HostId, manifest: &crate::durable_disk::DiskRootManifest) -> FabricResult<()> {
        self.witness_ledger().begin_root_commit(&manifest.vm_name, sender)?;
        let stored = self.disk_store.commit_root(manifest);
        self.witness_ledger().end_root_commit(&manifest.vm_name);
        stored.map(drop)
    }

    /// Fail while a lease of this host for `vm_name` has run out, because the shadow or the host that took the VM over may write by then.
    pub(crate) async fn check_has_lease(&self, vm_name: &str) -> FabricResult<()> {
        self.vm_leases.check(vm_name)?;
        let sessions = self.shadow_sessions.lock().await;
        let lease = sessions.get(vm_name).and_then(|st| st.lease.as_ref());
        if lease.is_some_and(|lease| lease.is_fenced(BootTime::now())) {
            return Err(FabricError::Denied(format!("this host has lost its lease of '{vm_name}'")));
        }
        Ok(())
    }

    /// Give up the shadow of `vm_name` on this host, and what is staged for it, if `is_it` holds for its session.
    pub(crate) async fn drop_shadow(
        &self,
        vm_name: &str,
        is_it: impl Fn(&crate::daemon_m20::ShadowSessionState) -> bool,
    ) {
        let session = {
            let mut sessions = self.shadow_sessions.lock().await;
            let gone = sessions
                .get(vm_name)
                .is_some_and(|st| st.role == "shadow" && !st.promoted && is_it(st));
            if gone { sessions.remove(vm_name) } else { None }
        };
        let Some(session) = session else { return };
        session.end();
        if let Some(staged) = self.core_vmm_mig_staging.lock().await.remove(&session.mig_id) {
            self.cleanup_core_vmm_staging_entry(staged).await;
        }
        if let Some(staged) = self.live_mig_staging.lock().await.remove(&session.mig_id) {
            self.cleanup_live_mig_staging_entry(staged).await;
        }
    }

    /// Ask the hosts named in `asked`, which are among the `voters` voters of a session, and count this host as one that grants `req`.
    ///
    /// Every one of them is asked, but the answers that a majority does not need are not waited for.
    ///
    /// # Errors
    ///
    /// `Denied`, with why each vote is missing, when no majority grants `req`.
    async fn ask_voters(&self, asked: Vec<String>, voters: usize, req: &WitnessVoteReq) -> FabricResult<()> {
        let payload = minicbor::to_vec(req)
            .map_err(|e| FabricError::InvalidState(format!("encode WitnessVoteReq: {e}")))?;
        let (answers, mut answered) = tokio::sync::mpsc::unbounded_channel();
        for name in asked {
            let (daemon, payload, answers) = (self.clone(), payload.clone(), answers.clone());
            tokio::spawn(async move {
                let answer = tokio::time::timeout(VOTE_TIMEOUT, async {
                    let peer = daemon.resolve_target_peer(&name).await?;
                    daemon.ask_voter(&peer, payload).await
                })
                .await
                .unwrap_or_else(|_| Err(FabricError::Transport("no answer in time".into())));
                // Nobody listens any more once there is a majority.
                let _ = answers.send((name, answer));
            });
        }
        drop(answers);
        let needed = majority(voters) - 1;
        let mut granted = 0;
        let mut refusals = Vec::new();
        while granted < needed {
            match answered.recv().await {
                Some((_, Ok(vote))) if vote.granted => granted += 1,
                Some((name, Ok(vote))) => refusals.push(format!("{name}: {}", vote.reason)),
                Some((name, Err(error))) => refusals.push(format!("{name}: {error}")),
                None => {
                    return Err(FabricError::Denied(format!(
                        "{granted} of the {needed} votes that are needed besides that of this host: [{}]",
                        refusals.join(", ")
                    )));
                }
            }
        }
        Ok(())
    }

    async fn ask_voter(&self, peer: &PeerEntry, payload: Vec<u8>) -> FabricResult<WitnessVoteResp> {
        let answer = self.call_peer_entry(peer, PeerFrameOp::WitnessLeaseVote, payload).await?;
        minicbor::decode(&answer.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode WitnessVoteResp: {e}")))
    }

    /// End a session of which this host is the primary, so that its shadow is never promoted.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the voters agrees. The shadow can then still be promoted, and the VM must not go on without it.
    pub(crate) async fn end_shadow_lease(&self, voters: &ShadowVoters, reason: &str) -> FabricResult<FenceEvidence> {
        let req = WitnessVoteReq::RequestDegrade {
            vm_name: voters.vm_name.clone(),
            owner_host_id: self.identity.host_id,
            reason: reason.to_owned(),
            mig_id: voters.mig_id.clone(),
        };
        let others: Vec<String> = voters.others().collect();
        let count = others.len() + 1;
        self.ask_voters(others, count, &req).await?;
        let lease = {
            let sessions = self.shadow_sessions.lock().await;
            sessions.get(&voters.vm_name).filter(|st| st.mig_id == voters.mig_id).and_then(|st| st.lease.clone())
        };
        if let Some(lease) = lease {
            lease.release().await;
        }
        Ok(FenceEvidence::WitnessMajority)
    }

    /// End the session of `lease` for `reason`, because its shadow no longer keeps up. Without a result the session has to go on.
    ///
    /// A voter may have ended the session although its answer was lost, and then renews the lease no more. So while this host has no lease, it asks again.
    pub(crate) async fn fence_for_degrading(&self, voters: &ShadowVoters, lease: &PrimaryLease, reason: &str) -> Option<FenceEvidence> {
        let mut is_told = false;
        loop {
            match self.end_shadow_lease(voters, reason).await {
                Ok(evidence) => return Some(evidence),
                Err(refused) if !is_told => {
                    eprintln!("fabricd: '{}' keeps its shadow: {refused}", voters.vm_name);
                    is_told = true;
                }
                Err(_) => {}
            }
            if !lease.is_fenced(BootTime::now()) {
                return None;
            }
            tokio::select! {
                _ = lease.finished() => return None,
                () = tokio::time::sleep(renewal_interval()) => {}
            }
        }
    }

    /// A lease for the session of `voters` for the VM `vm_id_hex`, whose shadow is on `shadow`, which nothing renews yet. The peers are the voters besides this host.
    ///
    /// # Errors
    ///
    /// `Unsupported` when one of them does not take renewals, `Denied` when one is of another fabric, and those of finding them.
    pub(crate) async fn new_shadow_lease(
        &self,
        voters: &ShadowVoters,
        shadow: &PeerEntry,
        writable_layer2: bool,
        vm_id_hex: &str,
        vm: Arc<dyn VmPower>,
    ) -> FabricResult<(Arc<PrimaryLease>, Vec<PeerEntry>)> {
        let mut peers = vec![shadow.clone()];
        for name in &voters.witnesses {
            peers.push(self.resolve_target_peer(name).await?);
        }
        for peer in &peers {
            peer.check_understands(PeerFrameOp::LeaseRenewal)?;
            self.check_one_fabric(self.identity.host_id, peer.meta.host_id)?;
        }
        let lease = PrimaryLease::new(
            (&voters.vm_name, &voters.mig_id),
            shadow.meta.host_id,
            peers.iter().map(|peer| peer.meta.host_id),
            writable_layer2,
            vm,
            self.packets_of(vm_id_hex),
        );
        Ok((Arc::new(lease), peers))
    }

    /// Renew `lease` with `peers` from now on, and return once a majority has granted it. The VM `vm_id_hex` stops here when its shadow takes over.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority grants the lease, and those of holding the packets of the VM.
    pub(crate) async fn hold_shadow_lease(&self, lease: &Arc<PrimaryLease>, peers: &[PeerEntry], vm_id_hex: &str) -> FabricResult<()> {
        let packets = self.hold_packets(vm_id_hex).await?;
        self.liveness.keep(lease, peers);
        let (daemon, held, vm_id_hex) = (self.clone(), Arc::clone(lease), vm_id_hex.to_owned());
        tokio::spawn(async move {
            let superseded = tokio::select! {
                superseded = held.finished() => superseded,
                () = daemon.shutdown_notify.notified() => return,
            };
            packets.end().await;
            if superseded {
                eprintln!("fabricd: the shadow of '{}' has taken over, so the VM ends here", held.vm_name);
                daemon.drop_active_shadow_session(&held.vm_name, &held.mig_id).await;
                if let Err(e) = daemon.stop_local_vm_internal_mode(&vm_id_hex, false, false).await {
                    eprintln!("fabricd: stop '{}': {e}", held.vm_name);
                }
            }
        });
        lease.first_majority(VOTE_TIMEOUT).await
    }

    /// Promote the shadow of `vm_name` on this host, provided that a majority of the voters agrees that its primary has lost the lease. `silent_since_ms` is when the primary was last heard of.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority agrees, and `NotFound` when this host has no shadow of the VM.
    pub(crate) async fn promote_shadow_by_vote(
        &self,
        vm_name: &str,
        silent_since_ms: Option<u64>,
    ) -> FabricResult<ShadowLiveStatus> {
        // Before the vote, which takes the VM from its primary for good.
        self.check_shadow_is_whole(vm_name).await?;
        let (witnesses, mig_id, req) = {
            let sessions = self.shadow_sessions.lock().await;
            let st = sessions
                .get(vm_name)
                .ok_or_else(|| FabricError::NotFound(format!("no shadow session for '{vm_name}'")))?;
            if st.promoted {
                return Ok(st.to_status());
            }
            if st.role != "shadow" {
                return Err(FabricError::InvalidState(format!("this host runs '{vm_name}', and has no shadow of it")));
            }
            let req = WitnessVoteReq::RequestPromote {
                vm_name: vm_name.to_owned(),
                candidate_host_id: self.identity.host_id,
                proposed_fence: st.fencing_token.saturating_add(1),
                mig_id: st.mig_id.clone(),
            };
            (st.witness_nodes.clone(), st.mig_id.clone(), req)
        };
        let me = self.identity.host_id;
        let refused = |why| FabricError::Denied(format!("this host does not promote '{vm_name}': {why}"));
        self.witness_ledger().check_promotion(vm_name, me, &mig_id, BootTime::now()).map_err(refused)?;
        // The primary is a voter that is not worth asking, because it never gives its lease away.
        let count = witnesses.len() + 2;
        self.ask_voters(witnesses, count, &req).await?;
        // This host votes last, so its own decision means that a majority has decided. Until then it goes on granting the lease, and a primary that is back keeps it.
        let own = self.witness_ledger().vote(me, &req, BootTime::now());
        self.liveness.save_decisions().await?;
        if !own.granted {
            return Err(refused(own.reason));
        }
        let started = self.promote_shadow_vm_live(vm_name, silent_since_ms).await?;
        self.witness_ledger().runs_now(vm_name, &mig_id);
        self.liveness.save_decisions().await?;
        Ok(started)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const PRIMARY: HostId = HostId([1; 32]);
    const SHADOW: HostId = HostId([2; 32]);
    const OTHER: HostId = HostId([3; 32]);

    /// What the primary of session `mig_id` of `app` sends at `sent_boot_ms` on its clock, once its shadow has an epoch.
    pub(crate) fn renewal(shadow: HostId, mig_id: &str, sent_boot_ms: u64) -> Renewal {
        Renewal {
            vm_name: "app".into(),
            mig_id: mig_id.into(),
            shadow_host_id: shadow,
            committed_epoch: 1,
            fencing_token: 1,
            sent_boot_ms,
            writable_layer2: false,
        }
    }

    pub(crate) fn promotion(candidate: HostId, mig_id: &str) -> WitnessVoteReq {
        WitnessVoteReq::RequestPromote {
            vm_name: "app".into(),
            candidate_host_id: candidate,
            proposed_fence: 2,
            mig_id: mig_id.into(),
        }
    }

    pub(crate) fn end(owner: HostId, mig_id: &str) -> WitnessVoteReq {
        WitnessVoteReq::RequestDegrade {
            vm_name: "app".into(),
            owner_host_id: owner,
            reason: "test".into(),
            mig_id: mig_id.into(),
        }
    }

    fn at(ms: u64) -> BootTime {
        BootTime::from_millis(1_000_000 + ms)
    }

    /// The silence after which a shadow takes over.
    fn silent() -> BootTime {
        at(TIMING.t_shadow_promote_ms)
    }

    /// A voter that granted the lease of session `m` to [`PRIMARY`] at 0 ms.
    fn renewed_as(renewal: &Renewal) -> WitnessLedger {
        let mut ledger = WitnessLedger::default();
        ledger.renew(PRIMARY, renewal, at(0)).unwrap();
        ledger
    }

    fn renewed() -> WitnessLedger {
        renewed_as(&renewal(SHADOW, "m", 1))
    }

    /// The same voter after a restart at `now`.
    fn restarted(ledger: &WitnessLedger, now: BootTime) -> WitnessLedger {
        let dir = tempfile::tempdir().unwrap();
        WitnessLedger::write(dir.path(), &ledger.snapshot().unwrap().1).unwrap();
        WitnessLedger::load(dir.path(), now).unwrap()
    }

    #[test]
    fn a_majority_shares_a_voter_with_every_other() {
        assert_eq!([2, 3, 4, 5].map(majority), [2, 2, 3, 3]);
    }

    #[test]
    fn requests_and_answers_survive_the_wire() {
        for req in [promotion(SHADOW, "m"), end(PRIMARY, "m")] {
            let sent = minicbor::to_vec(&req).unwrap();
            let received: WitnessVoteReq = minicbor::decode(&sent).unwrap();
            assert_eq!(format!("{received:?}"), format!("{req:?}"));
        }
        let vote = WitnessVoteResp { granted: true, fencing_token: 5, reason: "ok".into() };
        let received: WitnessVoteResp = minicbor::decode(&minicbor::to_vec(&vote).unwrap()).unwrap();
        assert_eq!(format!("{received:?}"), format!("{vote:?}"));
    }

    #[test]
    fn nobody_votes_in_the_name_of_another_host() {
        let nobody = HostId([0; 32]);
        for named in [PRIMARY, nobody] {
            let mut ledger = renewed();
            assert!(!ledger.vote(OTHER, &end(named, "m"), silent()).granted);
            // The shadow can still take over, so the session has not ended.
            assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
        }
        let mut ledger = renewed();
        ledger.renew(OTHER, &renewal(SHADOW, "m", 2), silent()).unwrap_err();
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted, "the silence of the primary was not cut short");
        for candidate in [SHADOW, nobody] {
            assert!(!renewed().vote(OTHER, &promotion(candidate, "m"), silent()).granted);
        }
    }

    #[test]
    fn only_the_shadow_that_the_primary_named_takes_over_and_only_once_it_is_silent() {
        assert!(!renewed().vote(OTHER, &promotion(OTHER, "m"), silent()).granted);
        assert!(!renewed().vote(SHADOW, &promotion(SHADOW, "older"), silent()).granted);
        let stale = at(TIMING.t_witness_stale_ms);
        assert!(stale < silent());
        for early in [stale, at(TIMING.t_shadow_promote_ms - 1)] {
            assert!(!renewed().vote(SHADOW, &promotion(SHADOW, "m"), early).granted);
        }
        let mut ledger = renewed();
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
        // The shadow repeats a request whose answer was lost.
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
        ledger.renew(PRIMARY, &renewal(SHADOW, "m", 2), at(10_000)).unwrap_err();
        assert!(!ledger.vote(PRIMARY, &end(PRIMARY, "m"), at(10_000)).granted);
    }

    #[test]
    fn the_silence_counts_from_when_the_grant_was_sent() {
        let mut ledger = WitnessLedger::default();
        ledger.renew(PRIMARY, &renewal(SHADOW, "m", 1), at(0)).unwrap().advance(at(5));
        assert!(!ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), at(5 + TIMING.t_shadow_promote_ms)).granted);
    }

    #[test]
    fn a_shadow_without_an_epoch_that_its_primary_knows_of_is_not_promoted() {
        let mut ledger = WitnessLedger::default();
        ledger.announce(PRIMARY, ("app", "m"), SHADOW, at(0)).unwrap();
        ledger.announce(OTHER, ("app", "x"), OTHER, at(1)).unwrap_err();
        assert!(!ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
        ledger.renew(PRIMARY, &renewal(SHADOW, "m", 1), at(1)).unwrap();
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), at(1 + TIMING.t_shadow_promote_ms)).granted);
    }

    #[test]
    fn a_renewal_that_arrives_late_or_twice_does_not_extend_the_lease() {
        let mut ledger = WitnessLedger::default();
        ledger.renew(PRIMARY, &renewal(SHADOW, "m", 7), at(0)).unwrap();
        for sent in [6, 7] {
            ledger.renew(PRIMARY, &renewal(SHADOW, "m", sent), silent()).unwrap_err();
        }
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
    }

    #[test]
    fn a_writer_is_followed_only_once_none_of_its_disk_roots_is_being_stored() {
        let mut ledger = renewed_as(&Renewal { writable_layer2: true, ..renewal(SHADOW, "m", 1) });
        ledger.begin_root_commit("app", PRIMARY).unwrap();
        ledger.begin_root_commit("app", PRIMARY).unwrap();
        for _ in 0..2 {
            assert!(!ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
            ledger.end_root_commit("app");
        }
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
        ledger.begin_root_commit("app", PRIMARY).unwrap_err();
        ledger.begin_root_commit("app", SHADOW).unwrap();
        ledger.begin_root_commit("another", PRIMARY).unwrap();

        let mut reader = renewed();
        reader.begin_root_commit("app", PRIMARY).unwrap();
        assert!(reader.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
    }

    #[test]
    fn a_voter_that_knows_no_lease_promotes_nobody() {
        let vote = WitnessLedger::default().vote(SHADOW, &promotion(SHADOW, "m"), at(10_000));
        assert!(!vote.granted, "{vote:?}");
    }

    #[test]
    fn a_restarted_voter_waits_as_if_the_primary_had_just_renewed_its_lease() {
        let start = at(10_000);
        let mut ledger = restarted(&renewed(), start);
        let early = start.saturating_add_ms(TIMING.t_shadow_promote_ms - 1);
        assert!(!ledger.vote(SHADOW, &promotion(SHADOW, "m"), early).granted);
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), start.saturating_add_ms(TIMING.t_shadow_promote_ms)).granted);
    }

    #[test]
    fn a_restarted_voter_keeps_to_its_decisions() {
        let mut ledger = renewed();
        assert!(ledger.has_unsaved());
        let (revision, _) = ledger.snapshot().unwrap();
        ledger.saved(revision);
        ledger.renew(PRIMARY, &renewal(SHADOW, "m", 2), at(1)).unwrap();
        assert!(!ledger.has_unsaved(), "a renewal that decides nothing is not worth a write");

        let mut promoted = renewed();
        assert!(promoted.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
        let mut ended = renewed();
        assert!(ended.vote(PRIMARY, &end(PRIMARY, "m"), at(1)).granted);
        for ledger in [promoted, ended] {
            assert!(ledger.has_unsaved());
            restarted(&ledger, at(20_000)).renew(PRIMARY, &renewal(SHADOW, "m", 2), at(20_001)).unwrap_err();
        }
    }

    #[test]
    fn a_primary_hears_that_it_is_superseded_only_from_a_shadow_that_runs() {
        let late = renewal(SHADOW, "m", 2);
        let mut ledger = renewed();
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent()).granted);
        assert!(!ledger.runs_instead(SHADOW, PRIMARY, &late));
        ledger.runs_now("app", "m");
        assert!(ledger.runs_instead(SHADOW, PRIMARY, &late));
        assert!(!ledger.runs_instead(OTHER, PRIMARY, &late), "a witness does not run the VM");
        // The shadow gets a shadow of its own, and the old primary comes back only then.
        ledger.renew(SHADOW, &renewal(OTHER, "next", 1), at(5_000)).unwrap();
        assert!(ledger.runs_instead(SHADOW, PRIMARY, &late));
        assert!(!ledger.runs_instead(SHADOW, PRIMARY, &renewal(SHADOW, "unknown", 3)));
    }

    #[test]
    fn a_session_that_ended_does_not_come_back() {
        let mut unseen = WitnessLedger::default();
        assert!(unseen.vote(PRIMARY, &end(PRIMARY, "m"), at(0)).granted);
        let mut seen = renewed();
        assert!(seen.vote(PRIMARY, &end(PRIMARY, "m"), at(1)).granted);
        for ledger in [&mut unseen, &mut seen] {
            ledger.renew(PRIMARY, &renewal(SHADOW, "m", 2), at(2)).unwrap_err();
            assert!(!ledger.vote(SHADOW, &promotion(SHADOW, "m"), at(10_000)).granted);
            ledger.renew(PRIMARY, &renewal(OTHER, "next", 3), at(10_001)).unwrap();
            // Sent before the end, and late.
            ledger.renew(PRIMARY, &renewal(SHADOW, "m", 4), at(10_002)).unwrap_err();
            assert!(ledger.vote(PRIMARY, &end(PRIMARY, "next"), at(10_003)).granted);
        }
    }

    #[test]
    fn another_host_gets_the_lease_only_after_the_owner_falls_silent() {
        let next = renewal(PRIMARY, "next", 1);
        renewed().renew(OTHER, &next, at(TIMING.t_witness_stale_ms - 1)).unwrap_err();
        renewed().renew(OTHER, &next, at(TIMING.t_witness_stale_ms)).unwrap();
    }
}

#[cfg(all(test, unix))]
mod daemon_tests {
    use fabric_schema::lease::Digest32;
    use fabric_schema::runtime::VcpuElasticityMode;
    use fabric_traits::{CasLeaseStore, NodeBoundHandler};

    use super::tests::{end, promotion, renewal};
    use super::*;
    use crate::daemon::sign_peer_frame;
    use crate::daemon::tests::{enrolled_pair, enrolled_pair_on};
    use crate::daemon_m20::{
        LiveMigBeginReq, LiveMigCutoverReq, LiveMigRamPagesReq, ShadowEpochAckResp, ShadowEpochPushReq, ShadowPromoteReq,
        ShadowSessionState,
    };
    use crate::daemon_m21::{
        CoreVmmMigBeginReq, CoreVmmMigCutoverReq, CoreVmmMigRamPagesReq, CoreVmmShadowEpochPushReq,
    };
    use crate::daemon_m21::tests::{SILICON, host_profile, origin_on};
    use crate::daemon_swap::{HandoverExtent, SwapHandoverReq};
    use crate::epoch_workspace::ShadowWorkspaceReq;
    use crate::node_bound::tests::{app, short_dir, staged_app, staged_core_vmm_app};
    use crate::shadow_lease::FIRST_HELD_EPOCH;
    use crate::shadow_lease::tests::RecordedPower;
    use crate::swap_tier::{SWAP_EXTENT_BYTES, swap_device_of_vm};
    use crate::workspace::LocalHostCapabilities;

    /// A host that is neither of the two that the tests run.
    const ELSEWHERE: HostId = HostId([9; 32]);

    /// Have `from` send `op` to `to`.
    async fn send<T: Encode<()>>(from: &FabricDaemon, to: &FabricDaemon, op: PeerFrameOp, req: &T) -> FabricResult<Vec<u8>> {
        let frame = sign_peer_frame(from.identity(), 1, op, minicbor::to_vec(req).unwrap());
        to.handle_peer_envelope(frame).await.map(|(_, answer)| answer)
    }

    async fn vote(from: &FabricDaemon, to: &FabricDaemon, req: &WitnessVoteReq) -> WitnessVoteResp {
        minicbor::decode(&send(from, to, PeerFrameOp::WitnessLeaseVote, req).await.unwrap()).unwrap()
    }

    /// Record on `daemon` a session `m` of the VM `app`, of which `primary` is the primary and `b` the shadow, with these witnesses.
    async fn session(daemon: &FabricDaemon, role: &str, primary: HostId, witnesses: &[&str]) {
        let st = ShadowSessionState {
            committed_epoch: 1,
            witness_nodes: witnesses.iter().map(|&name| name.to_owned()).collect(),
            ..ShadowSessionState::new("app", "m", role, ("a", primary), "b")
        };
        daemon.shadow_sessions.lock().await.insert("app".into(), st);
    }

    fn kvm_pages() -> LiveMigRamPagesReq {
        LiveMigRamPagesReq { mig_id: "m".into(), round: 0, pages: Vec::new(), disk_blocks: None }
    }

    fn core_vmm_pages() -> CoreVmmMigRamPagesReq {
        CoreVmmMigRamPagesReq { mig_id: "m".into(), round: 0, pages: Vec::new(), disk_blocks: None, virtio_mem_chunk: None }
    }

    fn kvm_cutover() -> LiveMigCutoverReq {
        LiveMigCutoverReq {
            mig_id: "m".into(),
            final_ram_pages: Vec::new(),
            dirty_disk_blocks: Vec::new(),
            config_json: b"{}".to_vec(),
            state_json: b"{}".to_vec(),
            workspace_manifest: None,
            checkpoint_digest: Digest32([0; 32]),
            gpu: None,
        }
    }

    fn core_vmm_cutover() -> CoreVmmMigCutoverReq {
        CoreVmmMigCutoverReq {
            mig_id: "m".into(),
            final_ram_pages: Vec::new(),
            dirty_disk_blocks: Vec::new(),
            state_cbor: Vec::new(),
            workspace_manifest: None,
            checkpoint_digest: Digest32([0; 32]),
            gpu: None,
        }
    }

    #[tokio::test]
    async fn a_host_adds_nothing_to_what_another_sends() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        for (source, is_taken) in [(ELSEWHERE, false), (a.identity().host_id, true)] {
            b.live_mig_staging.lock().await.insert("m".into(), staged_app(b, source, false).await);
            assert_eq!(send(a, b, PeerFrameOp::LiveMigRamPages, &kvm_pages()).await.is_ok(), is_taken);
            let swap = SwapHandoverReq::Import { mig_id: "m".into(), extents: Vec::new() };
            assert_eq!(send(a, b, PeerFrameOp::SwapHandover, &swap).await.is_ok(), is_taken);
            let abort = SwapHandoverReq::Abort { dst_vm_id_hex: b.live_mig_staging.lock().await["m"].dst_vm_id_hex.clone() };
            assert_eq!(send(a, b, PeerFrameOp::SwapHandover, &abort).await.is_ok(), is_taken);
            b.live_mig_staging.lock().await.clear();
            b.core_vmm_mig_staging.lock().await.insert("m".into(), staged_core_vmm_app(b, source, false).await);
            assert_eq!(send(a, b, PeerFrameOp::CoreVmmMigRamPages, &core_vmm_pages()).await.is_ok(), is_taken);
            b.core_vmm_mig_staging.lock().await.clear();
        }
    }

    #[tokio::test]
    async fn a_vm_starts_neither_for_another_host_nor_without_a_vote() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        // A shadow does not start by a cutover of its own primary either.
        for (source, for_shadow) in [(ELSEWHERE, false), (a.identity().host_id, true)] {
            b.live_mig_staging.lock().await.insert("m".into(), staged_app(b, source, for_shadow).await);
            send(a, b, PeerFrameOp::LiveMigCutover, &kvm_cutover()).await.unwrap_err();
            assert!(b.live_mig_staging.lock().await.remove("m").is_some());
            b.core_vmm_mig_staging.lock().await.insert("m".into(), staged_core_vmm_app(b, source, for_shadow).await);
            send(a, b, PeerFrameOp::CoreVmmMigCutover, &core_vmm_cutover()).await.unwrap_err();
            assert!(b.core_vmm_mig_staging.lock().await.remove("m").is_some());
        }
    }

    fn kvm_begin(mig_id: &str) -> LiveMigBeginReq {
        LiveMigBeginReq {
            mig_id: mig_id.into(),
            vm_name: "app".into(),
            vcpus: 1,
            memory_bytes: 4096,
            disk_size: 0,
            workspace_id: None,
            persistent: false,
            enable_gpu: false,
            for_shadow: true,
            shadow_peer_node: Some("a".into()),
        }
    }

    fn core_vmm_begin(mig_id: &str) -> CoreVmmMigBeginReq {
        CoreVmmMigBeginReq {
            mig_id: mig_id.into(),
            vm_name: "app".into(),
            vcpus: 1,
            memory_bytes: 4096,
            disk_size: 0,
            workspace_id: None,
            persistent: false,
            unmodified: false,
            enable_gpu: false,
            cmdline: String::new(),
            for_shadow: true,
            shadow_peer_node: Some("a".into()),
            source_profile: host_profile("linux", 4096, 25_000_000),
            origin: Some(origin_on(SILICON, VcpuElasticityMode::Fixed)),
        }
    }

    /// All of an epoch of session `m`, in one frame.
    fn kvm_epoch(epoch: u64, swap_extents: Vec<HandoverExtent>) -> ShadowEpochPushReq {
        ShadowEpochPushReq {
            vm_name: "app".into(),
            mig_id: "m".into(),
            epoch,
            ram_pages: Vec::new(),
            disk_blocks: Vec::new(),
            config_json: None,
            state_json: None,
            is_final: true,
            writable_layer2: false,
            lan_storage_domains: 3,
            t_max_shadow_ms: 800,
            rtt_us: 100,
            primary_node: "a".into(),
            fencing_token: 2,
            witness_nodes: Vec::new(),
            swap_extents,
            workspace_steps: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_shadow_that_has_an_epoch_only_in_part_is_not_promoted() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let primary = a.identity().host_id;
        session(b, "shadow", primary, &[]).await;
        let staged = staged_app(b, primary, true).await;
        let device = swap_device_of_vm(&staged.dst_vm_id_hex);
        b.live_mig_staging.lock().await.insert("m".into(), staged);
        b.swap_tier.set_short_of_memory(false);
        let bytes = vec![7; usize::try_from(SWAP_EXTENT_BYTES).unwrap()];
        let swap = |extent| HandoverExtent { extent, data: Some(bytes.clone()) };

        let mut first = kvm_epoch(2, vec![swap(0)]);
        first.is_final = false;
        let answer = send(a, b, PeerFrameOp::ShadowEpochPush, &first).await.unwrap();
        assert!(!minicbor::decode::<ShadowEpochAckResp>(&answer).unwrap().committed);
        assert_eq!(b.swap_tier.resident_bytes(), 0, "the shadow does not have the whole epoch");
        // An extent that no device has room for.
        send(a, b, PeerFrameOp::ShadowEpochPush, &kvm_epoch(2, vec![swap(u64::MAX)])).await.unwrap_err();
        let torn = b.promote_shadow_by_vote("app", None).await.unwrap_err();
        assert!(matches!(&torn, FabricError::Denied(why) if why.contains("only a part")), "{torn}");
        assert_eq!(b.shadow_sessions.lock().await["app"].committed_epoch, 1);

        let answer = send(a, b, PeerFrameOp::ShadowEpochPush, &kvm_epoch(3, vec![swap(0), swap(1)])).await.unwrap();
        let ack: ShadowEpochAckResp = minicbor::decode(&answer).unwrap();
        assert!(ack.committed);
        assert_eq!((ack.epoch, ack.swap_extents), (3, 2));
        let read = b.swap_store().read_swap_extent(device, 0, 2 * SWAP_EXTENT_BYTES).await.unwrap();
        assert!(read == bytes.repeat(2));
        b.check_shadow_is_whole("app").await.unwrap();

        b.drop_shadow("app", |_| true).await;
        assert_eq!(b.swap_tier.resident_bytes(), 0);
    }

    #[tokio::test]
    async fn a_host_does_not_take_the_place_of_the_primary_of_a_shadow() {
        let tmp = short_dir();
        let host_caps = || LocalHostCapabilities {
            core_vmm_profile: Some(host_profile("linux", 4096, 25_000_000)),
            ..LocalHostCapabilities::probe()
        };
        let [a, b] = &enrolled_pair_on(tmp.path(), [host_caps(), host_caps()]).await;
        session(b, "shadow", ELSEWHERE, &[]).await;
        b.witness_ledger().announce(ELSEWHERE, ("app", "m"), b.identity().host_id, BootTime::now()).unwrap();
        // The name of the primary is only shown to people, so to give it changes nothing.
        for refused in [
            send(a, b, PeerFrameOp::LiveMigBegin, &kvm_begin("n")).await,
            send(a, b, PeerFrameOp::CoreVmmMigBegin, &core_vmm_begin("n")).await,
        ] {
            let why = refused.unwrap_err().to_string();
            assert!(why.contains("already owned by active primary"), "{why}");
        }
        let kvm = kvm_epoch(2, Vec::new());
        let core_vmm = CoreVmmShadowEpochPushReq {
            vm_name: "app".into(),
            mig_id: "m".into(),
            epoch: 2,
            ram_pages: Vec::new(),
            disk_blocks: Vec::new(),
            state_cbor: None,
            is_final: true,
            writable_layer2: false,
            lan_storage_domains: 3,
            t_max_shadow_ms: 800,
            rtt_us: 100,
            primary_node: "a".into(),
            fencing_token: 2,
            witness_nodes: Vec::new(),
            swap_extents: Vec::new(),
            workspace_steps: Vec::new(),
        };
        let workspace = ShadowWorkspaceReq { vm_name: "app".into(), mig_id: "m".into(), steps: Vec::new() };
        for refused in [
            send(a, b, PeerFrameOp::ShadowWorkspace, &workspace).await,
            send(a, b, PeerFrameOp::ShadowEpochPush, &kvm).await,
            send(a, b, PeerFrameOp::CoreVmmShadowEpochPush, &core_vmm).await,
            send(a, b, PeerFrameOp::ShadowPromote, &ShadowPromoteReq { vm_name: "app".into() }).await,
        ] {
            assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
        }
        assert!(!vote(a, b, &end(a.identity().host_id, "m")).await.granted);
        assert_eq!(b.shadow_sessions.lock().await["app"].committed_epoch, 1);
    }

    #[tokio::test]
    async fn the_end_of_its_session_drops_a_shadow() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        session(b, "shadow", a.identity().host_id, &[]).await;
        b.witness_ledger().announce(a.identity().host_id, ("app", "m"), b.identity().host_id, BootTime::now()).unwrap();
        assert!(vote(a, b, &end(a.identity().host_id, "m")).await.granted);
        assert!(b.shadow_sessions.lock().await.is_empty());
    }

    /// `b` has the shadow of a VM of [`ELSEWHERE`], and `a` is the only witness. They last heard of the primary `silence_ms` ago.
    async fn silent_primary(a: &FabricDaemon, b: &FabricDaemon, silence_ms: u64) {
        session(b, "shadow", ELSEWHERE, &["a"]).await;
        let then = BootTime::from_millis(BootTime::now().as_millis().saturating_sub(silence_ms));
        for voter in [a, b] {
            voter.witness_ledger().renew(ELSEWHERE, &renewal(b.identity().host_id, "m", 1), then).unwrap();
        }
    }

    #[tokio::test]
    async fn a_shadow_is_not_promoted_against_the_vote_of_its_witness() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        silent_primary(a, b, 60_000).await;
        // The witness still hears the primary.
        a.witness_ledger().renew(ELSEWHERE, &renewal(b.identity().host_id, "m", 2), BootTime::now()).unwrap();
        for refused in [b.promote_shadow_by_vote("app", None).await.map(drop), {
            b.shadow_sessions.lock().await.get_mut("app").unwrap().primary_host = a.identity().host_id;
            send(a, b, PeerFrameOp::ShadowPromote, &ShadowPromoteReq { vm_name: "app".into() }).await.map(drop)
        }] {
            assert!(matches!(&refused, Err(FabricError::Denied(why)) if why.contains("renewed its lease")), "{refused:?}");
        }
        assert!(!b.shadow_sessions.lock().await["app"].promoted);
        // The shadow has not decided for itself either, so a primary that comes back keeps its lease here.
        b.witness_ledger().renew(ELSEWHERE, &renewal(b.identity().host_id, "m", 2), BootTime::now()).unwrap();
    }

    #[tokio::test]
    async fn a_shadow_is_promoted_once_its_witness_agrees() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        silent_primary(a, b, 60_000).await;
        // Nothing was staged for the shadow, which the daemon looks for only after the vote.
        let started = b.promote_shadow_by_vote("app", None).await;
        assert!(matches!(started, Err(ref e) if !matches!(e, FabricError::Denied(_))), "{started:?}");
        // The witness keeps to its vote.
        a.witness_ledger().renew(ELSEWHERE, &renewal(b.identity().host_id, "m", 2), BootTime::now()).unwrap_err();
        assert!(a.witness_ledger().vote(b.identity().host_id, &promotion(b.identity().host_id, "m"), BootTime::now()).granted);
    }

    #[tokio::test]
    async fn an_answer_that_refuses_and_a_voter_that_is_gone_are_no_votes() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let voters = ShadowVoters { vm_name: "app".into(), mig_id: "m".into(), shadow: "b".into(), witnesses: vec!["gone".into()] };
        // Another host has the lease at `b`, so `b` answers, and does not grant the end.
        b.witness_ledger().renew(ELSEWHERE, &renewal(HostId([8; 32]), "x", 1), BootTime::now()).unwrap();
        let lease = lease_of_app(b);
        assert_eq!(a.fence_for_degrading(&voters, &lease, "test").await, None);
        session(a, "active", a.identity().host_id, &["gone"]).await;
        a.disarm_active_shadow_session("app", "test").await.unwrap_err();
        assert!(a.shadow_sessions.lock().await.contains_key("app"));

        *b.witness_ledger() = WitnessLedger::default();
        a.disarm_active_shadow_session("app", "test").await.unwrap();
        assert!(a.shadow_sessions.lock().await.is_empty());
        let two_are_gone = ShadowVoters { witnesses: vec!["gone".into(), "gone too".into()], ..voters.clone() };
        assert_eq!(a.fence_for_degrading(&two_are_gone, &lease, "test").await, None);
        assert_eq!(a.fence_for_degrading(&voters, &lease, "test").await, Some(FenceEvidence::WitnessMajority));
    }

    /// The lease of a session of `app` whose shadow is on `shadow`.
    fn lease_of_app(shadow: &FabricDaemon) -> PrimaryLease {
        let (shadow, witness) = (shadow.identity().host_id, HostId([9; 32]));
        PrimaryLease::new(("app", "m"), shadow, [shadow, witness], false, Arc::new(RecordedPower::default()), Arc::default())
    }

    #[tokio::test]
    async fn a_primary_without_a_lease_asks_until_a_majority_has_ended_its_session() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let voters = ShadowVoters { vm_name: "app".into(), mig_id: "m".into(), shadow: "b".into(), witnesses: vec!["gone".into()] };
        let in_the_way = || b.witness_ledger().renew(ELSEWHERE, &renewal(HostId([8; 32]), "x", 1), BootTime::now()).unwrap();
        in_the_way();
        let lease = lease_of_app(b);
        lease.commit(FIRST_HELD_EPOCH, 1);
        assert!(lease.is_fenced(BootTime::now()));
        let clear = async {
            tokio::time::sleep(5 * renewal_interval()).await;
            *b.witness_ledger() = WitnessLedger::default();
        };
        let (ended, ()) = tokio::join!(a.fence_for_degrading(&voters, &lease, "test"), clear);
        assert_eq!(ended, Some(FenceEvidence::WitnessMajority));

        // The shadow has taken over, so there is nothing left to end.
        *b.witness_ledger() = WitnessLedger::default();
        in_the_way();
        lease.supersede();
        assert_eq!(a.fence_for_degrading(&voters, &lease, "test").await, None);
    }

    #[tokio::test]
    async fn a_device_is_plugged_in_only_after_the_standby_has_ended() {
        const GPU: &str = "0000:41:00.0";
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (_, vm) = app(a).await;
        session(a, "active", a.identity().host_id, &["gone"]).await;
        b.witness_ledger().renew(ELSEWHERE, &renewal(HostId([8; 32]), "x", 1), BootTime::now()).unwrap();
        let refused = a.node_bound().vfio_hotplug(vm, GPU, true).await;
        assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
        assert!(!a.node_bound().block_dormant_if_held(vm).await.unwrap());
        assert!(a.shadow_sessions.lock().await.contains_key("app"));

        *b.witness_ledger() = WitnessLedger::default();
        a.node_bound().vfio_hotplug(vm, GPU, true).await.unwrap();
        assert!(a.shadow_sessions.lock().await.is_empty());
        assert_eq!(a.suspended_standbys.lock().unwrap().len(), 1);
        a.node_bound().vfio_hotplug(vm, GPU, false).await.unwrap();
        // It is on its way back.
        assert!(a.suspended_standbys.lock().unwrap().is_empty());
    }
}
