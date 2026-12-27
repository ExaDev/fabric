//! Who may write in a `shadow_live` session, as its voters decide it.
//!
//! The voters are the primary, the shadow and the witnesses that the primary named when the session began. The primary renews its lease with them. Promoting the shadow and ending the session each take a majority of them, so any two majorities share a voter, and that voter keeps to the first of the two decisions that it made. The primary never votes for its shadow.

use std::collections::BTreeMap;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, hex_encode};
use crate::shadow_live::{FenceEvidence, ShadowLiveStatus};
use crate::stop_signal::StopSignal;

/// Silence of the primary after which a witness lets its shadow take over.
const WITNESS_STALE_PRIMARY_MS: u64 = 450;

/// Time between two renewals of the lease of a primary.
const RENEWAL_INTERVAL: Duration = Duration::from_millis(50);

/// How long a voter has to answer.
const VOTE_TIMEOUT: Duration = Duration::from_secs(2);

/// The least number of `voters` that no other such number of them can do without.
pub(crate) const fn majority(voters: usize) -> usize {
    voters / 2 + 1
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) enum WitnessVoteReq {
    /// The primary of a session renews its lease.
    #[n(0)]
    Heartbeat {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        owner_host_id: HostId,
        #[n(2)]
        owner_node: String,
        #[n(3)]
        epoch: u64,
        #[n(4)]
        fencing_token: u64,
        #[n(5)]
        t_max_shadow_ms: u64,
        /// The session, by the id of the transfer that began it.
        #[n(6)]
        mig_id: String,
        /// The only host that may be promoted when the primary falls silent.
        #[n(7)]
        shadow_host_id: HostId,
    },
    #[n(1)]
    RequestPromote {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        candidate_host_id: HostId,
        #[n(2)]
        proposed_fence: u64,
        #[n(3)]
        t_max_shadow_ms: u64,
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
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    /// The primary has the lease, and `shadow` may be promoted once it falls silent.
    Held { shadow: HostId },
    /// The primary ended the session.
    Ended,
    /// The shadow was promoted, and is the owner now.
    Promoted,
}

#[derive(Debug, Clone)]
struct WitnessLease {
    owner: HostId,
    mig_id: String,
    fencing_token: u64,
    granted_at: BootTime,
    decision: Decision,
    /// The session before this one, which a renewal that arrives late must not bring back.
    previous: Option<String>,
}

/// The decisions of this host as a voter, by the name of the VM.
#[derive(Debug, Default)]
pub(crate) struct WitnessLedger {
    leases: BTreeMap<String, WitnessLease>,
}

impl WitnessLedger {
    /// Decide on `req`, which `sender` signed. A request in the name of another host is refused.
    pub(crate) fn vote(&mut self, sender: HostId, req: &WitnessVoteReq, now: BootTime) -> WitnessVoteResp {
        let (vm_name, on_behalf_of) = match req {
            WitnessVoteReq::Heartbeat { vm_name, owner_host_id, .. }
            | WitnessVoteReq::RequestDegrade { vm_name, owner_host_id, .. } => (vm_name, *owner_host_id),
            WitnessVoteReq::RequestPromote { vm_name, candidate_host_id, .. } => (vm_name, *candidate_host_id),
        };
        let decided = if on_behalf_of == sender {
            match req {
                WitnessVoteReq::Heartbeat { mig_id, fencing_token, shadow_host_id, .. } => {
                    self.renew(vm_name, sender, mig_id, *fencing_token, *shadow_host_id, now)
                }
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

    fn renew(
        &mut self,
        vm_name: &str,
        owner: HostId,
        mig_id: &str,
        fencing_token: u64,
        shadow: HostId,
        now: BootTime,
    ) -> Result<&'static str, String> {
        if let Some(lease) = self.leases.get(vm_name) {
            if lease.previous.as_deref() == Some(mig_id) {
                return Err("another session has followed this one".into());
            }
            let same_session = lease.mig_id == mig_id;
            if same_session && lease.decision != (Decision::Held { shadow }) {
                return Err("this session is over, or has another shadow".into());
            }
            if same_session && lease.owner != owner {
                return Err("another host is the primary of this session".into());
            }
            if same_session && fencing_token < lease.fencing_token {
                return Err("older than the last renewal".into());
            }
            let in_use = lease.decision != Decision::Ended && !is_stale(lease, now);
            if lease.owner != owner && in_use {
                return Err("another host has the lease".into());
            }
        }
        let previous = match self.leases.remove(vm_name) {
            Some(lease) if lease.mig_id == mig_id => lease.previous,
            other => other.map(|lease| lease.mig_id),
        };
        let lease = WitnessLease {
            owner,
            mig_id: mig_id.to_owned(),
            fencing_token,
            granted_at: now,
            decision: Decision::Held { shadow },
            previous,
        };
        self.leases.insert(vm_name.to_owned(), lease);
        Ok("renewed")
    }

    fn promote(
        &mut self,
        vm_name: &str,
        candidate: HostId,
        mig_id: &str,
        proposed_fence: u64,
        now: BootTime,
    ) -> Result<&'static str, String> {
        let lease = self
            .leases
            .get_mut(vm_name)
            .filter(|lease| lease.mig_id == mig_id)
            .ok_or("no lease of this session is known here")?;
        match lease.decision {
            Decision::Promoted if lease.owner == candidate => return Ok("promoted before"),
            Decision::Held { shadow } if shadow == candidate => {}
            Decision::Held { .. } | Decision::Promoted => return Err("another host is the shadow of this session".into()),
            Decision::Ended => return Err("the primary ended this session".into()),
        }
        if !is_stale(lease, now) {
            let silence_ms = now.saturating_sub_ms(lease.granted_at);
            return Err(format!("the primary renewed its lease {silence_ms} ms ago"));
        }
        lease.owner = candidate;
        lease.fencing_token = proposed_fence.max(lease.fencing_token.saturating_add(1));
        lease.granted_at = now;
        lease.decision = Decision::Promoted;
        Ok("promoted")
    }

    fn end(&mut self, vm_name: &str, owner: HostId, mig_id: &str, now: BootTime) -> Result<&'static str, String> {
        let Some(lease) = self.leases.get_mut(vm_name) else {
            // Kept, so that a renewal which arrives late does not begin the session again.
            let lease = WitnessLease {
                owner,
                mig_id: mig_id.to_owned(),
                fencing_token: 0,
                granted_at: now,
                decision: Decision::Ended,
                previous: None,
            };
            self.leases.insert(vm_name.to_owned(), lease);
            return Ok("ended");
        };
        if lease.owner != owner || lease.mig_id != mig_id {
            return Err("the lease is of another host or session".into());
        }
        lease.decision = Decision::Ended;
        Ok("ended")
    }
}

/// Whether the owner of `lease` has been silent for so long that another host may have it.
fn is_stale(lease: &WitnessLease, now: BootTime) -> bool {
    now.saturating_sub_ms(lease.granted_at) >= WITNESS_STALE_PRIMARY_MS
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

    /// Vote on a request that `sender` signed.
    pub(crate) async fn handle_witness_lease_vote(&self, sender: HostId, req: WitnessVoteReq) -> WitnessVoteResp {
        let now = BootTime::now();
        if let WitnessVoteReq::Heartbeat { vm_name, mig_id, .. } | WitnessVoteReq::RequestDegrade { vm_name, mig_id, .. } = &req {
            let sessions = self.shadow_sessions.lock().await;
            // The shadow knows its primary from the transfer, before any lease.
            if let Some(Err(refused)) =
                sessions.get(vm_name).filter(|st| st.mig_id == *mig_id).map(|st| st.check_primary(sender))
            {
                return WitnessVoteResp { granted: false, fencing_token: 0, reason: refused.to_string() };
            }
        }
        let vote = self.witness_ledger().vote(sender, &req, now);
        if !vote.granted {
            return vote;
        }
        match req {
            WitnessVoteReq::Heartbeat { vm_name, mig_id, .. } => {
                if let Some(st) = self.shadow_sessions.lock().await.get_mut(&vm_name) {
                    if st.role == "shadow" && st.mig_id == mig_id {
                        st.last_primary_contact_ms = now.as_millis();
                    }
                }
            }
            WitnessVoteReq::RequestDegrade { vm_name, mig_id, .. } => {
                self.drop_shadow(&vm_name, |st| st.primary_host == sender && st.mig_id == mig_id).await;
            }
            WitnessVoteReq::RequestPromote { .. } => {}
        }
        vote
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
            if let Err(error) = self.slots.release(staged.dst_vm_id).await {
                eprintln!("fabricd: release the slot of the shadow of '{vm_name}': {error}");
            }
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
        Ok(FenceEvidence::WitnessMajority)
    }

    /// End the session for `reason`, because its shadow no longer keeps up. Without a result the session has to go on.
    pub(crate) async fn fence_for_degrading(&self, voters: &ShadowVoters, reason: &str) -> Option<FenceEvidence> {
        match self.end_shadow_lease(voters, reason).await {
            Ok(evidence) => Some(evidence),
            Err(refused) => {
                eprintln!("fabricd: '{}' keeps its shadow: {refused}", voters.vm_name);
                None
            }
        }
    }

    /// Renew the lease of a session with its shadow and its witnesses until the session ends.
    pub(crate) fn spawn_shadow_heartbeats(&self, voters: ShadowVoters, shadow: PeerEntry, stop: Arc<StopSignal>) {
        let daemon = self.clone();
        tokio::spawn(async move {
            loop {
                let (epoch, fencing_token, t_max_shadow_ms) = {
                    let sessions = daemon.shadow_sessions.lock().await;
                    match sessions.get(&voters.vm_name) {
                        Some(st) if st.is_renewed(&voters.mig_id) => {
                            (st.committed_epoch, st.fencing_token, st.t_max_shadow_ms)
                        }
                        _ => return,
                    }
                };
                let renewal = WitnessVoteReq::Heartbeat {
                    vm_name: voters.vm_name.clone(),
                    owner_host_id: daemon.identity.host_id,
                    owner_node: daemon.identity.node_name.clone(),
                    epoch,
                    fencing_token,
                    t_max_shadow_ms,
                    mig_id: voters.mig_id.clone(),
                    shadow_host_id: shadow.meta.host_id,
                };
                daemon.send_renewal(&voters, &renewal);
                tokio::select! {
                    () = stop.notified() => return,
                    () = daemon.shutdown_notify.notified() => return,
                    () = tokio::time::sleep(RENEWAL_INTERVAL) => {}
                }
            }
        });
    }

    fn send_renewal(&self, voters: &ShadowVoters, renewal: &WitnessVoteReq) {
        let payload = match minicbor::to_vec(renewal) {
            Ok(payload) => payload,
            Err(e) => return eprintln!("fabricd: encode the renewal of the lease of '{}': {e}", voters.vm_name),
        };
        for name in voters.others() {
            let (daemon, payload, vm_name) = (self.clone(), payload.clone(), voters.vm_name.clone());
            tokio::spawn(async move {
                let answer = async { daemon.ask_voter(&daemon.resolve_target_peer(&name).await?, payload).await };
                match answer.await {
                    Ok(vote) if vote.granted => {}
                    Ok(vote) => eprintln!("fabricd: {name} does not renew the lease of '{vm_name}': {}", vote.reason),
                    Err(e) => eprintln!("fabricd: renewing the lease of '{vm_name}' with {name} failed: {e}"),
                }
            });
        }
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
        let (witnesses, req) = {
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
                t_max_shadow_ms: st.t_max_shadow_ms,
                mig_id: st.mig_id.clone(),
            };
            (st.witness_nodes.clone(), req)
        };
        let own = self.witness_ledger().vote(self.identity.host_id, &req, BootTime::now());
        if !own.granted {
            return Err(FabricError::Denied(format!("this host does not promote '{vm_name}': {}", own.reason)));
        }
        // The primary is a voter that is not worth asking, because it never gives its lease away.
        let count = witnesses.len() + 2;
        self.ask_voters(witnesses, count, &req).await?;
        self.promote_shadow_vm_live(vm_name, silent_since_ms).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const PRIMARY: HostId = HostId([1; 32]);
    const SHADOW: HostId = HostId([2; 32]);
    const OTHER: HostId = HostId([3; 32]);

    pub(crate) fn heartbeat(owner: HostId, shadow: HostId, mig_id: &str) -> WitnessVoteReq {
        WitnessVoteReq::Heartbeat {
            vm_name: "app".into(),
            owner_host_id: owner,
            owner_node: "a".into(),
            epoch: 1,
            fencing_token: 1,
            t_max_shadow_ms: 800,
            mig_id: mig_id.into(),
            shadow_host_id: shadow,
        }
    }

    pub(crate) fn promotion(candidate: HostId, mig_id: &str) -> WitnessVoteReq {
        WitnessVoteReq::RequestPromote {
            vm_name: "app".into(),
            candidate_host_id: candidate,
            proposed_fence: 2,
            t_max_shadow_ms: 800,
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

    /// A voter that granted the lease of session `m` to [`PRIMARY`] at 0 ms.
    fn renewed() -> WitnessLedger {
        let mut ledger = WitnessLedger::default();
        assert!(ledger.vote(PRIMARY, &heartbeat(PRIMARY, SHADOW, "m"), at(0)).granted);
        ledger
    }

    #[test]
    fn a_majority_shares_a_voter_with_every_other() {
        assert_eq!([2, 3, 4, 5].map(majority), [2, 2, 3, 3]);
    }

    #[test]
    fn requests_and_answers_survive_the_wire() {
        for req in [heartbeat(PRIMARY, SHADOW, "m"), promotion(SHADOW, "m"), end(PRIMARY, "m")] {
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
            for req in [heartbeat(named, OTHER, "m"), end(named, "m")] {
                let mut ledger = renewed();
                let vote = ledger.vote(OTHER, &req, at(WITNESS_STALE_PRIMARY_MS));
                assert!(!vote.granted, "{req:?}");
                // The shadow can still take over, so the session has not ended, and the silence of the primary was not cut short.
                assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), at(WITNESS_STALE_PRIMARY_MS)).granted);
            }
        }
        for candidate in [SHADOW, nobody] {
            let vote = renewed().vote(OTHER, &promotion(candidate, "m"), at(WITNESS_STALE_PRIMARY_MS));
            assert!(!vote.granted);
        }
    }

    #[test]
    fn only_the_shadow_that_the_primary_named_takes_over_and_only_once_it_is_silent() {
        let silent = at(WITNESS_STALE_PRIMARY_MS);
        assert!(!renewed().vote(OTHER, &promotion(OTHER, "m"), silent).granted);
        assert!(!renewed().vote(SHADOW, &promotion(SHADOW, "older"), silent).granted);
        assert!(!renewed().vote(SHADOW, &promotion(SHADOW, "m"), at(WITNESS_STALE_PRIMARY_MS - 1)).granted);
        let mut ledger = renewed();
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent).granted);
        // The shadow repeats a request whose answer was lost.
        assert!(ledger.vote(SHADOW, &promotion(SHADOW, "m"), silent).granted);
        assert!(!ledger.vote(PRIMARY, &heartbeat(PRIMARY, SHADOW, "m"), at(10_000)).granted);
        assert!(!ledger.vote(PRIMARY, &end(PRIMARY, "m"), at(10_000)).granted);
    }

    #[test]
    fn a_voter_that_knows_no_lease_promotes_nobody() {
        let vote = WitnessLedger::default().vote(SHADOW, &promotion(SHADOW, "m"), at(10_000));
        assert!(!vote.granted, "{vote:?}");
    }

    #[test]
    fn a_session_that_ended_does_not_come_back() {
        let mut unseen = WitnessLedger::default();
        assert!(unseen.vote(PRIMARY, &end(PRIMARY, "m"), at(0)).granted);
        let mut seen = renewed();
        assert!(seen.vote(PRIMARY, &end(PRIMARY, "m"), at(1)).granted);
        for ledger in [&mut unseen, &mut seen] {
            assert!(!ledger.vote(PRIMARY, &heartbeat(PRIMARY, SHADOW, "m"), at(2)).granted);
            assert!(!ledger.vote(SHADOW, &promotion(SHADOW, "m"), at(10_000)).granted);
            assert!(ledger.vote(PRIMARY, &heartbeat(PRIMARY, OTHER, "next"), at(10_001)).granted);
            // Sent before the end, and late.
            assert!(!ledger.vote(PRIMARY, &heartbeat(PRIMARY, SHADOW, "m"), at(10_002)).granted);
            assert!(ledger.vote(PRIMARY, &end(PRIMARY, "next"), at(10_003)).granted);
        }
    }

    #[test]
    fn another_host_gets_the_lease_only_after_the_owner_falls_silent() {
        let next = heartbeat(OTHER, PRIMARY, "next");
        assert!(!renewed().vote(OTHER, &next, at(WITNESS_STALE_PRIMARY_MS - 1)).granted);
        assert!(renewed().vote(OTHER, &next, at(WITNESS_STALE_PRIMARY_MS)).granted);
    }
}

#[cfg(all(test, unix))]
mod daemon_tests {
    use fabric_schema::lease::Digest32;
    use fabric_traits::NodeBoundHandler;

    use super::tests::{end, heartbeat, promotion};
    use super::*;
    use crate::daemon::sign_peer_frame;
    use crate::daemon::tests::{enrolled_pair, enrolled_pair_on};
    use crate::daemon_m20::{
        LiveMigBeginReq, LiveMigCutoverReq, LiveMigRamPagesReq, ShadowEpochPushReq, ShadowPromoteReq, ShadowSessionState,
    };
    use crate::daemon_m21::{
        CoreVmmMigBeginReq, CoreVmmMigCutoverReq, CoreVmmMigRamPagesReq, CoreVmmShadowEpochPushReq,
    };
    use crate::daemon_m21::tests::host_profile;
    use crate::daemon_swap::SwapHandoverReq;
    use crate::node_bound::tests::{app, short_dir, staged_app, staged_core_vmm_app};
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
        }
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
        // The name of the primary is only shown to people, so to give it changes nothing.
        for refused in [
            send(a, b, PeerFrameOp::LiveMigBegin, &kvm_begin("n")).await,
            send(a, b, PeerFrameOp::CoreVmmMigBegin, &core_vmm_begin("n")).await,
        ] {
            let why = refused.unwrap_err().to_string();
            assert!(why.contains("already owned by active primary"), "{why}");
        }
        let kvm = ShadowEpochPushReq {
            vm_name: "app".into(),
            mig_id: "m".into(),
            epoch: 2,
            ram_pages: Vec::new(),
            disk_blocks: Vec::new(),
            config_json: None,
            state_json: None,
            workspace_manifest: None,
            is_final: true,
            writable_layer2: false,
            lan_storage_domains: 3,
            t_max_shadow_ms: 800,
            rtt_us: 100,
            primary_node: "a".into(),
            fencing_token: 2,
            witness_nodes: Vec::new(),
        };
        let core_vmm = CoreVmmShadowEpochPushReq {
            vm_name: "app".into(),
            mig_id: "m".into(),
            epoch: 2,
            ram_pages: Vec::new(),
            disk_blocks: Vec::new(),
            state_cbor: None,
            workspace_manifest: None,
            is_final: true,
            writable_layer2: false,
            lan_storage_domains: 3,
            t_max_shadow_ms: 800,
            rtt_us: 100,
            primary_node: "a".into(),
            fencing_token: 2,
            witness_nodes: Vec::new(),
        };
        for refused in [
            send(a, b, PeerFrameOp::ShadowEpochPush, &kvm).await,
            send(a, b, PeerFrameOp::CoreVmmShadowEpochPush, &core_vmm).await,
            send(a, b, PeerFrameOp::ShadowPromote, &ShadowPromoteReq { vm_name: "app".into() }).await,
        ] {
            assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
        }
        assert!(!vote(a, b, &heartbeat(a.identity().host_id, b.identity().host_id, "m")).await.granted);
        assert!(!vote(a, b, &end(a.identity().host_id, "m")).await.granted);
        assert_eq!(b.shadow_sessions.lock().await["app"].committed_epoch, 1);
    }

    #[tokio::test]
    async fn a_renewal_of_its_primary_refreshes_a_shadow() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        session(b, "shadow", a.identity().host_id, &[]).await;
        let last_contact = async || b.shadow_sessions.lock().await["app"].last_primary_contact_ms;
        b.shadow_sessions.lock().await.get_mut("app").unwrap().last_primary_contact_ms = 0;
        assert!(vote(a, b, &heartbeat(a.identity().host_id, b.identity().host_id, "m")).await.granted);
        assert!(last_contact().await > 0);
        assert!(vote(a, b, &end(a.identity().host_id, "m")).await.granted);
        assert!(b.shadow_sessions.lock().await.is_empty());
    }

    /// `b` has the shadow of a VM of [`ELSEWHERE`], and `a` is the only witness. They last heard of the primary `silence_ms` ago.
    async fn silent_primary(a: &FabricDaemon, b: &FabricDaemon, silence_ms: u64) {
        session(b, "shadow", ELSEWHERE, &["a"]).await;
        let then = BootTime::from_millis(BootTime::now().as_millis().saturating_sub(silence_ms));
        for voter in [a, b] {
            let renewal = heartbeat(ELSEWHERE, b.identity().host_id, "m");
            assert!(voter.witness_ledger().vote(ELSEWHERE, &renewal, then).granted);
        }
    }

    #[tokio::test]
    async fn a_shadow_is_not_promoted_against_the_vote_of_its_witness() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        silent_primary(a, b, 60_000).await;
        // The witness still hears the primary.
        assert!(a.witness_ledger().vote(ELSEWHERE, &heartbeat(ELSEWHERE, b.identity().host_id, "m"), BootTime::now()).granted);
        for refused in [b.promote_shadow_by_vote("app", None).await.map(drop), {
            b.shadow_sessions.lock().await.get_mut("app").unwrap().primary_host = a.identity().host_id;
            send(a, b, PeerFrameOp::ShadowPromote, &ShadowPromoteReq { vm_name: "app".into() }).await.map(drop)
        }] {
            assert!(matches!(&refused, Err(FabricError::Denied(why)) if why.contains("renewed its lease")), "{refused:?}");
        }
        assert!(!b.shadow_sessions.lock().await["app"].promoted);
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
        assert!(!a.witness_ledger().vote(ELSEWHERE, &heartbeat(ELSEWHERE, b.identity().host_id, "m"), BootTime::now()).granted);
        assert!(a.witness_ledger().vote(b.identity().host_id, &promotion(b.identity().host_id, "m"), BootTime::now()).granted);
    }

    #[tokio::test]
    async fn an_answer_that_refuses_and_a_voter_that_is_gone_are_no_votes() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let voters = ShadowVoters { vm_name: "app".into(), mig_id: "m".into(), shadow: "b".into(), witnesses: vec!["gone".into()] };
        // Another host has the lease at `b`, so `b` answers, and does not grant the end.
        assert!(b.witness_ledger().vote(ELSEWHERE, &heartbeat(ELSEWHERE, HostId([8; 32]), "x"), BootTime::now()).granted);
        assert_eq!(a.fence_for_degrading(&voters, "test").await, None);
        session(a, "active", a.identity().host_id, &["gone"]).await;
        a.disarm_active_shadow_session("app", "test").await.unwrap_err();
        assert!(a.shadow_sessions.lock().await.contains_key("app"));

        *b.witness_ledger() = WitnessLedger::default();
        a.disarm_active_shadow_session("app", "test").await.unwrap();
        assert!(a.shadow_sessions.lock().await.is_empty());
        let two_are_gone = ShadowVoters { witnesses: vec!["gone".into(), "gone too".into()], ..voters.clone() };
        assert_eq!(a.fence_for_degrading(&two_are_gone, "test").await, None);
        assert_eq!(a.fence_for_degrading(&voters, "test").await, Some(FenceEvidence::WitnessMajority));
    }

    #[tokio::test]
    async fn a_device_is_plugged_in_only_after_the_standby_has_ended() {
        const GPU: &str = "0000:41:00.0";
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (_, vm) = app(a).await;
        session(a, "active", a.identity().host_id, &["gone"]).await;
        assert!(b.witness_ledger().vote(ELSEWHERE, &heartbeat(ELSEWHERE, HostId([8; 32]), "x"), BootTime::now()).granted);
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
