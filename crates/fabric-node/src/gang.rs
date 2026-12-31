//! Gangs: microVMs that need room on several hosts at the same time, or none of them starts.
//!
//! The host that is asked for a gang arbitrates it with the lease of [`crate::arbiter_lease`], so a host without a majority of the authorities reserves nothing, not even its own room. Each host of the gang asks a majority who the arbiter is, then decides on its own room and locks it. Once all have, each turns its lock into room that it holds under the name of its member until that microVM boots.
//!
//! The next arbiter ends every lock of the ones before it, so a gang is locked and placed within one lease.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fabric_sched::admission::Demand;
use fabric_sched::{ArbiterClaim, GangPlacementSpec, GangReservation};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, HostId};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;

use crate::arbiter_lease::ArbiterLease;
use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp};
use crate::failover::DEFAULT_VM_LEASE_TTL_MS;
use crate::host_scheduler::{GuestRoom, SITE, demand, runtime};

/// Room for one microVM on each of as many hosts as there are members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GangRequest {
    /// The names that the microVMs boot with.
    #[n(0)]
    pub members: Vec<String>,
    /// Of each member.
    #[n(1)]
    pub vcpus: u32,
    /// Of each member.
    #[n(2)]
    pub memory_bytes: u64,
    /// What each host has to be able to run.
    #[n(3)]
    pub runtime_id: String,
    /// How long the room waits for the microVMs to boot.
    #[n(4)]
    pub hold_ms: u64,
}

/// Where the room for a gang is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GangPlacement {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub gang_id: [u8; 16],
    /// The sequence number of the token of the lease that the gang was arbitrated with.
    #[n(1)]
    pub arbiter_epoch: u64,
    /// The name of the host of each member, in the order of the request.
    #[n(2)]
    pub nodes: Vec<String>,
}

/// What an arbiter tells a host of its gang. Answered with `Ack` once it is done.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct GangCall {
    #[cbor(n(0), with = "minicbor::bytes")]
    gang_id: [u8; 16],
    #[n(1)]
    arbiter_epoch: u64,
    /// What the member runs.
    #[n(2)]
    runtime_id: String,
    #[n(3)]
    step: Step,
}

#[derive(Debug, Clone, Encode, Decode)]
enum Step {
    /// Lock room for a member, if the receiver has a direct link by cable to each of the other `hosts`.
    #[n(0)]
    Lock {
        #[n(0)]
        cpu_millis: u64,
        #[n(1)]
        mem_bytes: u64,
        #[n(2)]
        hosts: Vec<HostId>,
    },
    /// Hold the locked room for the microVM `vm_name`.
    #[n(1)]
    Commit {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        hold_ms: u64,
    },
    /// Give up the lock, and the room of a member that has not booted.
    #[n(2)]
    Release,
}

/// Room on this host for a member that has not booted.
#[derive(Debug)]
struct Held {
    gang_id: [u8; 16],
    arbiter: HostId,
    room: GuestRoom,
}

/// A gang that this host arbitrated, until its room is no longer held.
#[derive(Debug)]
struct Placed {
    plan: GangReservation,
    /// By the names of the members.
    hosts: BTreeMap<String, HostId>,
    until: BootTime,
}

/// The gangs that this host has to do with.
#[derive(Debug, Default)]
pub(crate) struct Gangs {
    /// Held by the one request, of a gang or for a device, that this host arbitrates. It would replace its own lease for another.
    pub(crate) arbitrating: AsyncMutex<()>,
    /// On this host, by the names of the members.
    held: Arc<Mutex<BTreeMap<String, Held>>>,
    placed: Mutex<BTreeMap<[u8; 16], Placed>>,
}

/// A panic elsewhere leaves these maps whole, since no change of them spans a call that can panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gangs {
    /// The room that waits for the microVM `vm_name`, made as large as `size`. `None` if there is none.
    ///
    /// # Errors
    ///
    /// `Denied` when the host does not have as much as `size`. The room then goes on waiting.
    pub(crate) fn claim(&self, vm_name: &str, size: Demand) -> FabricResult<Option<GuestRoom>> {
        let mut held = lock(&self.held);
        if let Some(waiting) = held.get(vm_name) {
            waiting.room.resize(size)?;
        }
        Ok(held.remove(vm_name).map(|waiting| waiting.room))
    }

    /// Give up the room that is one of `rooms`.
    pub(crate) fn drop_rooms(&self, rooms: &BTreeSet<EntityId>) {
        lock(&self.held).retain(|_, waiting| !rooms.contains(&waiting.room.entity_id()));
    }

    /// Have room wait for the microVM `vm_name` for `hold_ms`.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` when room waits for a microVM of that name.
    fn hold(&self, vm_name: String, waiting: Held, hold_ms: u64) -> FabricResult<()> {
        let gang_id = waiting.gang_id;
        match lock(&self.held).entry(vm_name.clone()) {
            Entry::Vacant(free) => {
                free.insert(waiting);
            }
            Entry::Occupied(_) => {
                return Err(FabricError::AlreadyExists(format!("room is held for a microVM '{vm_name}' already")));
            }
        }
        let held = Arc::clone(&self.held);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(hold_ms)).await;
            let mut held = lock(&held);
            if held.get(&vm_name).is_some_and(|waiting| waiting.gang_id == gang_id) {
                held.remove(&vm_name);
            }
        });
        Ok(())
    }

    /// The host on which this one reserved room for the microVM `vm_name`.
    fn host_of(&self, vm_name: &str) -> Option<HostId> {
        let now = BootTime::now();
        lock(&self.placed).values().filter(|gang| now < gang.until).find_map(|gang| gang.hosts.get(vm_name).copied())
    }
}

fn call_of(plan: &GangReservation, step: Step) -> GangCall {
    GangCall {
        gang_id: plan.gang_id,
        arbiter_epoch: plan.arbiter_epoch,
        runtime_id: plan.runtime_id.as_str().to_owned(),
        step,
    }
}

impl GangRequest {
    fn check(&self) -> FabricResult<()> {
        let names: BTreeSet<&String> = self.members.iter().collect();
        if names.is_empty() || names.len() != self.members.len() || self.members.iter().any(String::is_empty) {
            return Err(FabricError::InvalidState("a gang needs members, each with a name of its own".into()));
        }
        if self.hold_ms == 0 {
            return Err(FabricError::InvalidState("a gang needs a time to hold its room".into()));
        }
        Ok(())
    }
}

impl FabricDaemon {
    /// Reserve room for a gang, each member on another host, all of which have direct links by cable to each other. Either every member gets its room or none does.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities makes this host the arbiter, and when too few hosts take a member. `AlreadyExists` when this host has reserved room for one of the names, whose gang has to be released first. `InvalidState` for a request that makes no sense.
    pub(crate) async fn reserve_gang(&self, request: &GangRequest) -> FabricResult<GangPlacement> {
        request.check()?;
        // Measuring takes a while, during which nobody else could arbitrate.
        let candidates = self.gang_candidates().await?;
        let _turn = self.gangs.arbitrating.lock().await;
        if let Some(name) = request.members.iter().find(|name| self.gangs.host_of(name).is_some()) {
            return Err(FabricError::AlreadyExists(format!("room is reserved for a microVM '{name}' already")));
        }
        let mut arbiter = self.wait_for_arbiter().await?;
        let placed = self.arbitrate(&mut arbiter, request, candidates).await;
        arbiter.give_back().await;
        placed
    }

    /// Give up the room of the members of a gang that have not booted. Those that have go on.
    ///
    /// # Errors
    ///
    /// `NotFound` for a gang that this host did not reserve or whose room is no longer held, and the error of a host that could not be told. The call can then be repeated.
    pub(crate) async fn release_gang(&self, gang_id: [u8; 16]) -> FabricResult<()> {
        let now = BootTime::now();
        let plan = lock(&self.gangs.placed).get(&gang_id).filter(|gang| now < gang.until).map(|gang| gang.plan.clone());
        let plan = plan.ok_or_else(|| FabricError::NotFound("this host holds no room for the gang".into()))?;
        if let Some((_, error)) = self.tell_all(&plan, &Step::Release).await.into_iter().next() {
            return Err(error);
        }
        lock(&self.gangs.placed).remove(&gang_id);
        Ok(())
    }

    /// Where this host reserved room for the microVM `vm_name`: a peer, or `Some(None)` for this host itself.
    pub(crate) async fn reserved_target(&self, vm_name: Option<&str>) -> Option<Option<PeerEntry>> {
        let host = self.gangs.host_of(vm_name?)?;
        if host == self.identity.host_id {
            return Some(None);
        }
        self.peers.lock().await.get(&host).cloned().map(Some)
    }

    /// The peers that a gang with this host in it may be on.
    async fn gang_candidates(&self) -> FabricResult<Vec<PeerEntry>> {
        let takes_part =
            |peer: &PeerEntry| peer.check_understands(PeerFrameOp::GangMember).is_ok() && !self.is_closed(&peer.meta);
        let peers: Vec<PeerEntry> = self.member_entries().await.into_iter().filter(takes_part).collect();
        let links = self.paths.measure_wired(&peers).await?;
        Ok(peers.into_iter().zip(links).filter_map(|(peer, link)| link.is_ok().then_some(peer)).collect())
    }

    /// Lock room for `request` on some of this host and `candidates`, and have it held.
    async fn arbitrate(
        &self,
        arbiter: &mut ArbiterLease,
        request: &GangRequest,
        mut candidates: Vec<PeerEntry>,
    ) -> FabricResult<GangPlacement> {
        let here = self.identity.host_id;
        let size = demand(request.vcpus.max(1), request.memory_bytes);
        let spec = GangPlacementSpec {
            gang_id: crate::swap_tier::random_bytes()?,
            site_id: SITE.into(),
            runtime_id: runtime(&request.runtime_id)?,
            per_member_cpu: size.cpu_millis,
            per_member_mem: size.mem_bytes,
            gang_size: request.members.len(),
            residency_allow: Vec::new(),
        };
        let mut refusals: Vec<String> = Vec::new();
        let plan = loop {
            arbiter.keep().await;
            let claim = arbiter.claim(DEFAULT_VM_LEASE_TTL_MS)?;
            let plan = self.scheduler.reserve_gang(&self.local_meta(), &candidates, &spec, &claim).map_err(|error| {
                match error {
                    FabricError::Denied(why) if !refusals.is_empty() => {
                        FabricError::Denied(format!("{why}; {}", refusals.join("; ")))
                    }
                    other => other,
                }
            })?;
            let step = Step::Lock {
                cpu_millis: size.cpu_millis,
                mem_bytes: size.mem_bytes,
                hosts: plan.hosts.clone(),
            };
            let refused = self.tell_all(&plan, &step).await;
            if refused.is_empty() {
                break plan;
            }
            self.give_up(&plan).await;
            for (host, error) in refused {
                if host == here {
                    return Err(error);
                }
                refusals.push(error.to_string());
                candidates.retain(|peer| peer.meta.host_id != host);
            }
        };
        let placed = self.commit(arbiter, request, &plan).await;
        match placed {
            // The peers have the locks that count. Those of this scheduler only helped to choose.
            Ok(_) => self.scheduler.release_gang(&plan),
            Err(_) => self.give_up(&plan).await,
        }
        placed
    }

    /// Have the hosts of `plan`, which all have a lock, hold the room.
    async fn commit(
        &self,
        arbiter: &ArbiterLease,
        request: &GangRequest,
        plan: &GangReservation,
    ) -> FabricResult<GangPlacement> {
        let hosts: BTreeMap<String, HostId> = request.members.iter().cloned().zip(plan.hosts.iter().copied()).collect();
        let nodes = self.names_of(&plan.hosts).await?;
        // An arbiter that has lost its lease meanwhile places nothing.
        arbiter.epoch()?;
        let commit = |vm_name: &String| {
            call_of(plan, Step::Commit { vm_name: vm_name.clone(), hold_ms: request.hold_ms })
        };
        let until = BootTime::now().checked_add_ms(request.hold_ms)?;
        let refused = self.tell_members(hosts.iter().map(|(name, host)| (*host, commit(name)))).await;
        if let Some((_, error)) = refused.into_iter().next() {
            return Err(error);
        }
        let now = BootTime::now();
        let mut placed = lock(&self.gangs.placed);
        placed.retain(|_, gang| now < gang.until);
        placed.insert(plan.gang_id, Placed { plan: plan.clone(), hosts, until });
        Ok(GangPlacement { gang_id: plan.gang_id, arbiter_epoch: plan.arbiter_epoch, nodes })
    }

    async fn names_of(&self, hosts: &[HostId]) -> FabricResult<Vec<String>> {
        let peers = self.peers.lock().await;
        let name = |host: &HostId| {
            if *host == self.identity.host_id {
                return Ok(self.identity.node_name.clone());
            }
            let peer = peers.get(host).ok_or_else(|| FabricError::NotFound("a host of the gang has left".into()))?;
            Ok(peer.meta.node_name.clone())
        };
        hosts.iter().map(name).collect()
    }

    /// Have every host of `plan` give up what it locked or holds, also one that did not answer. A host that does not hear of it gives it up when its time is over.
    async fn give_up(&self, plan: &GangReservation) {
        self.scheduler.release_gang(plan);
        for (host, error) in self.tell_all(plan, &Step::Release).await {
            eprintln!("fabricd: {host:?} was not told to give up its room for a gang: {error}");
        }
    }

    /// Tell every host of `plan` the same.
    async fn tell_all(&self, plan: &GangReservation, step: &Step) -> Vec<(HostId, FabricError)> {
        self.tell_members(plan.hosts.iter().map(|host| (*host, call_of(plan, step.clone())))).await
    }

    /// Tell each host its step, all at the same time. Returns those that did not take it.
    async fn tell_members(&self, calls: impl Iterator<Item = (HostId, GangCall)>) -> Vec<(HostId, FabricError)> {
        let mut told = JoinSet::new();
        for (host, call) in calls {
            let daemon = self.clone();
            told.spawn(async move { (host, daemon.tell_member(host, call).await) });
        }
        told.join_all().await.into_iter().filter_map(|(host, done)| done.err().map(|error| (host, error))).collect()
    }

    async fn tell_member(&self, host: HostId, call: GangCall) -> FabricResult<()> {
        if host == self.identity.host_id {
            return self.take_gang_step(host, call).await;
        }
        let peer = self.peers.lock().await.get(&host).cloned();
        let peer = peer.ok_or_else(|| FabricError::NotFound("a host of the gang has left".into()))?;
        let payload =
            minicbor::to_vec(&call).map_err(|e| FabricError::InvalidState(format!("encode GangCall: {e}")))?;
        self.call_peer_entry(&peer, PeerFrameOp::GangMember, payload).await.map(drop)
    }

    /// Do what `sender` tells this host as a member of its gang.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities says that `sender` is the arbiter, and when this host does not take the member. `StaleFence` when it follows a later arbiter.
    pub(crate) async fn take_gang_step(&self, sender: HostId, call: GangCall) -> FabricResult<()> {
        let GangCall { gang_id, arbiter_epoch, runtime_id, step } = call;
        let here = self.identity.host_id;
        let member = GangReservation { gang_id, runtime_id: runtime(&runtime_id)?, arbiter_epoch, hosts: vec![here] };
        match step {
            Step::Lock { cpu_millis, mem_bytes, hosts } => {
                self.refuse_overdue_consumer(sender)?;
                self.check_arbiter(SITE, sender, arbiter_epoch).await?;
                self.check_links(&hosts).await?;
                let spec = GangPlacementSpec {
                    gang_id,
                    site_id: SITE.into(),
                    runtime_id: member.runtime_id,
                    per_member_cpu: cpu_millis,
                    per_member_mem: mem_bytes,
                    gang_size: hosts.len(),
                    residency_allow: Vec::new(),
                };
                let claim =
                    ArbiterClaim { arbiter: sender, arbiter_epoch, reservation_ttl_ms: DEFAULT_VM_LEASE_TTL_MS };
                self.scheduler.lock_gang_member(&self.local_meta(), &spec, &claim)
            }
            Step::Commit { vm_name, hold_ms } => {
                self.check_arbiter(SITE, sender, arbiter_epoch).await?;
                let room = self.scheduler.commit_gang_member(here, &member)?;
                self.gangs.hold(vm_name, Held { gang_id, arbiter: sender, room }, hold_ms)
            }
            Step::Release => {
                lock(&self.gangs.held).retain(|_, held| held.gang_id != gang_id || held.arbiter != sender);
                self.scheduler.release_gang(&member);
                Ok(())
            }
        }
    }

    /// Fails with `Denied` unless this host has a direct link by cable to each other one of `hosts`.
    async fn check_links(&self, hosts: &[HostId]) -> FabricResult<()> {
        let node = &self.identity.node_name;
        let peers: Vec<PeerEntry> = {
            let known = self.peers.lock().await;
            let others = hosts.iter().filter(|host| **host != self.identity.host_id);
            let entry = |host: &HostId| {
                let unknown = || FabricError::Denied(format!("{node} does not know a host of the gang: {host:?}"));
                known.get(host).cloned().ok_or_else(unknown)
            };
            others.map(entry).collect::<FabricResult<_>>()?
        };
        for (peer, link) in peers.iter().zip(self.paths.measure_wired(&peers).await?) {
            link.map_err(|why| {
                let other = &peer.meta.node_name;
                FabricError::Denied(format!("{node} has no direct link by cable to {other}, which is in the same gang: {why}"))
            })?;
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use overwire::DIRECT_LINK_RTT;

    use super::*;
    use crate::daemon::tests::{enrolled_pair, enrolled_pair_on, track_fake_vm};
    use crate::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
    use crate::enrolment::tests::{enrol_for, set_budget};
    use crate::peer_paths::tests::{none_near, on_wifi};
    use crate::vm_lease::tests::{split, three_hosts, until};
    use crate::workspace::LocalHostCapabilities;

    const OWNER: &str = "alice";
    const MEMORY: u64 = 256 << 20;
    /// Longer than any test waits.
    const HOLD_MS: u64 = 10 * 60 * 1_000;

    fn request(host: &FabricDaemon, members: &[&str]) -> GangRequest {
        GangRequest {
            members: members.iter().map(ToString::to_string).collect(),
            vcpus: 1,
            memory_bytes: MEMORY,
            // Every host of a test is the same machine.
            runtime_id: host.local_meta().runtimes.unwrap().swap_remove(0),
            hold_ms: HOLD_MS,
        }
    }

    fn used(host: &FabricDaemon) -> u64 {
        host.local_meta().guests.unwrap().cpu_used_millis
    }

    /// Have the owner of `host` leave room for one processor, which only `host` itself knows.
    async fn leave_one_processor(host: &FabricDaemon) {
        enrol_for(host, host, OWNER).await;
        set_budget(host, host, OWNER, 1, Some(1_000), false).await;
    }

    fn denied<T: std::fmt::Debug>(outcome: FabricResult<T>, what: &str) {
        assert!(matches!(outcome, Err(FabricError::Denied(_))), "{what}: {outcome:?}");
    }

    fn lock_call(host: &FabricDaemon, id: u8, arbiter_epoch: u64) -> GangCall {
        GangCall {
            gang_id: [id; 16],
            arbiter_epoch,
            runtime_id: request(host, &[]).runtime_id,
            step: Step::Lock { cpu_millis: 1_000, mem_bytes: MEMORY, hosts: vec![host.identity.host_id] },
        }
    }

    fn commit_call(host: &FabricDaemon, id: u8, arbiter_epoch: u64, vm_name: &str) -> GangCall {
        let step = Step::Commit { vm_name: vm_name.into(), hold_ms: HOLD_MS };
        GangCall { step, ..lock_call(host, id, arbiter_epoch) }
    }

    #[tokio::test]
    async fn only_the_majority_side_of_a_split_reserves_a_gang() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b, c] = &three_hosts(dir.path()).await;
        split(a, &[b, c], true);
        // It has the room itself, and nobody to ask but the authorities.
        denied(a.reserve_gang(&request(a, &["alone"])).await, "a minority");
        assert_eq!(used(a), 0);

        let placed = b.reserve_gang(&request(b, &["one", "two"])).await.unwrap();
        let nodes: BTreeSet<&str> = placed.nodes.iter().map(String::as_str).collect();
        assert_eq!(nodes, ["b", "c"].into());
        assert_eq!([a, b, c].map(used), [0, 1_000, 1_000]);
    }

    #[tokio::test]
    async fn a_host_takes_no_step_from_one_that_is_not_the_arbiter() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b, c] = &three_hosts(dir.path()).await;
        let host = b.identity.host_id;
        denied(a.tell_member(host, lock_call(b, 1, u64::MAX)).await, "nobody arbitrates");

        let arbiter = c.wait_for_arbiter().await.unwrap();
        let epoch = arbiter.epoch().unwrap();
        denied(a.tell_member(host, lock_call(b, 1, epoch)).await, "another host arbitrates");
        denied(c.tell_member(host, lock_call(b, 1, epoch + 1)).await, "no epoch of the arbiter");
        c.tell_member(host, lock_call(b, 1, epoch)).await.unwrap();
        denied(a.tell_member(host, commit_call(b, 1, epoch, "one")).await, "the lock of another host");
        arbiter.give_back().await;

        // None of the refused epochs shuts out the next arbiter, and that one replaces the last.
        a.reserve_gang(&request(a, &["one", "two", "three"])).await.unwrap();
        denied(c.tell_member(host, commit_call(b, 1, epoch, "late")).await, "a replaced arbiter");
        assert_eq!([a, b, c].map(used), [1_000; 3]);
    }

    #[tokio::test]
    async fn a_gang_of_which_one_member_has_no_room_takes_none() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b, c] = &three_hosts(dir.path()).await;
        leave_one_processor(b).await;
        leave_one_processor(c).await;
        let taken = c.admit_guest(None, 1, MEMORY).await.unwrap();
        // `a` has not heard of the budget, so it asks `c`.
        denied(a.reserve_gang(&request(a, &["one", "two", "three"])).await, "a full host");
        assert_eq!([a, b, c].map(used), [0, 0, 1_000]);

        // The others are free at once, and the gang does without the full one.
        drop(b.admit_guest(None, 1, MEMORY).await.unwrap());
        let placed = a.reserve_gang(&request(a, &["one", "two"])).await.unwrap();
        assert!(!placed.nodes.contains(&"c".to_owned()), "{placed:?}");
        a.release_gang(placed.gang_id).await.unwrap();
        drop(taken);
        a.reserve_gang(&request(a, &["four", "five", "six"])).await.unwrap();
    }

    #[tokio::test]
    async fn a_gang_of_which_one_member_cannot_be_held_takes_no_room() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(dir.path()).await;
        let names = ["one", "two"];
        // Room for both names is on `b`, which `a` does not know, so `b` has no name left for its member.
        let arbiter = b.wait_for_arbiter().await.unwrap();
        let (host, epoch) = (b.identity.host_id, arbiter.epoch().unwrap());
        for (id, name) in (1..).zip(names) {
            b.take_gang_step(host, lock_call(b, id, epoch)).await.unwrap();
            b.take_gang_step(host, commit_call(b, id, epoch, name)).await.unwrap();
        }
        arbiter.give_back().await;

        a.reserve_gang(&request(a, &names)).await.unwrap_err();
        assert_eq!([a, b].map(used), [0, 2_000]);
    }

    #[tokio::test]
    async fn room_waits_for_its_member_until_it_boots_or_the_time_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let [a, _b] = &enrolled_pair(dir.path()).await;
        leave_one_processor(a).await;
        let gang = request(a, &["app", "other"]);
        let placed = a.reserve_gang(&gang).await.unwrap();
        let on_b = placed.nodes.iter().position(|node| node == "b").unwrap();
        let (here, there) = (&gang.members[1 - on_b], &gang.members[on_b]);
        assert!(a.reserved_target(Some(here)).await.unwrap().is_none());
        assert_eq!(a.reserved_target(Some(there)).await.unwrap().unwrap().meta.node_name, "b");
        assert!(a.reserved_target(Some("stranger")).await.is_none());

        denied(a.admit_guest(Some("stranger"), 1, MEMORY).await, "the room of another");
        denied(a.admit_guest(Some(here), 2, MEMORY).await, "more than there is");
        let member = track_fake_vm(a, [1; 16], Some(here), dir.path().join("guest.sock")).await;
        assert_eq!(used(a), 1_000);
        // A member that runs makes no way, and its gang is no longer waiting for it.
        denied(a.admit_guest(Some("stranger"), 1, MEMORY).await, "the room of a member that runs");
        a.release_gang(placed.gang_id).await.unwrap();
        assert_eq!(used(a), 1_000);
        // It ends with an error, because this microVM never had a slot.
        drop(a.stop_local_vm_internal(&member, false).await);
        assert_eq!(used(a), 0);

        let short = GangRequest { hold_ms: 1, ..request(a, &["app", "other"]) };
        a.reserve_gang(&short).await.unwrap();
        until("the time is over", async || used(a) == 0).await;
        assert!(a.reserved_target(Some("app")).await.is_none());
        a.admit_guest(Some("stranger"), 1, MEMORY).await.unwrap();
    }

    #[tokio::test]
    async fn a_gang_takes_only_hosts_with_direct_links_to_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let [mut a, mut b, c] = three_hosts(dir.path()).await;
        none_near(&mut b);
        let arbiter = c.wait_for_arbiter().await.unwrap();
        let epoch = arbiter.epoch().unwrap();
        let [here, sender] = [&b, &c].map(|host| host.identity.host_id);
        let lock_with = |id, hosts| GangCall {
            step: Step::Lock { cpu_millis: 1_000, mem_bytes: MEMORY, hosts },
            ..lock_call(&b, id, epoch)
        };
        denied(b.take_gang_step(sender, lock_with(1, vec![here, sender])).await, "no direct link to a member");
        b.take_gang_step(sender, lock_with(2, vec![here])).await.unwrap();
        arbiter.give_back().await;

        none_near(&mut a);
        assert!(a.gang_candidates().await.unwrap().is_empty());
        denied(a.reserve_gang(&request(&a, &["one", "two"])).await, "no direct link from the arbiter");
        assert_eq!(a.reserve_gang(&request(&a, &["alone"])).await.unwrap().nodes, ["a"]);
    }

    #[tokio::test]
    async fn hosts_on_a_machine_that_is_always_busy_take_a_gang() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b, c] = &three_hosts(dir.path()).await;
        // All three hosts share this thread, so every answer waits for at least one of these turns.
        let busy = tokio::spawn(async {
            loop {
                std::thread::sleep(DIRECT_LINK_RTT);
                tokio::task::yield_now().await;
            }
        });
        a.reserve_gang(&request(a, &["one", "two", "three"])).await.unwrap();
        busy.abort();
        assert_eq!([a, b, c].map(used), [1_000; 3]);
    }

    #[tokio::test]
    async fn a_host_says_which_member_it_has_no_link_to_and_why() {
        let dir = tempfile::tempdir().unwrap();
        let [_a, mut b, c] = three_hosts(dir.path()).await;
        let [here, other] = [&b, &c].map(|host| host.identity.host_id);
        let why = async |b: &FabricDaemon, other| match b.check_links(&[here, other]).await {
            Err(FabricError::Denied(why)) => why,
            outcome => panic!("{outcome:?}"),
        };
        b.check_links(&[here, other]).await.unwrap();

        let stranger = HostId([7; 32]);
        assert_eq!(why(&b, stranger).await, format!("b does not know a host of the gang: {stranger:?}"));

        let no_link = "b has no direct link by cable to c, which is in the same gang: ";
        let answers_at = {
            // Nothing listens there once this is dropped.
            let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            let mut peers = b.peers.lock().await;
            std::mem::replace(&mut peers.get_mut(&other).unwrap().connect_addr, gone.to_string())
        };
        assert_eq!(why(&b, other).await, format!("{no_link}it does not answer"));
        b.peers.lock().await.get_mut(&other).unwrap().connect_addr = answers_at;

        none_near(&mut b);
        let slow = why(&b, other).await;
        assert!(slow.starts_with(&format!("{no_link}its fastest answer took ")), "{slow}");
        assert!(slow.ends_with(&format!(", and the limit is {DIRECT_LINK_RTT:?}")), "{slow}");

        on_wifi(&mut b).await;
        assert_eq!(why(&b, other).await, format!("{no_link}none of its addresses is on such a link"));
    }

    #[tokio::test]
    async fn a_gang_takes_no_host_on_wifi() {
        let dir = tempfile::tempdir().unwrap();
        let [mut a, mut b, c] = three_hosts(dir.path()).await;
        on_wifi(&mut b).await;
        let arbiter = c.wait_for_arbiter().await.unwrap();
        let epoch = arbiter.epoch().unwrap();
        let [here, sender] = [&b, &c].map(|host| host.identity.host_id);
        let step = Step::Lock { cpu_millis: 1_000, mem_bytes: MEMORY, hosts: vec![here, sender] };
        denied(b.take_gang_step(sender, GangCall { step, ..lock_call(&b, 1, epoch) }).await, "a member on Wi-Fi");
        arbiter.give_back().await;

        // The address at which the hosts of a test connect belongs to an interface without a name.
        a.peers.lock().await.get_mut(&sender).unwrap().meta.wifi_interfaces = Some(vec![String::new()]);
        denied(a.reserve_gang(&request(&a, &["one", "two", "three"])).await, "one of three on Wi-Fi");
        let placed = a.reserve_gang(&request(&a, &["one", "two"])).await.unwrap();
        assert_eq!(placed.nodes.iter().map(String::as_str).collect::<BTreeSet<_>>(), ["a", "b"].into());
        a.release_gang(placed.gang_id).await.unwrap();

        on_wifi(&mut a).await;
        assert!(a.gang_candidates().await.unwrap().is_empty());
        denied(a.reserve_gang(&request(&a, &["one", "two"])).await, "an arbiter on Wi-Fi");
        assert_eq!(a.reserve_gang(&request(&a, &["alone"])).await.unwrap().nodes, ["a"]);
    }

    #[tokio::test]
    async fn a_member_boots_on_the_host_that_has_its_room() {
        let dir = tempfile::tempdir().unwrap();
        // A boot without a kernel ends at the host that it was sent to, which says so.
        let no_kernel = || LocalHostCapabilities { default_kernel: None, ..LocalHostCapabilities::probe() };
        let [a, _b] = &enrolled_pair_on(dir.path(), [no_kernel(), no_kernel()]).await;
        let gang = request(a, &["one", "two"]);
        let placed = a.reserve_gang(&gang).await.unwrap();
        for (name, node) in gang.members.iter().zip(&placed.nodes) {
            let boot = DaemonControlReq::VmBootFleet {
                target_peer: None,
                required_arch: None,
                required_gpu: false,
                kernel_path: None,
                initrd_path: None,
                cmdline: String::new(),
                vcpus: 1,
                memory_bytes: MEMORY,
                workspace_dir: None,
                workspace_id: None,
                enable_rosetta: false,
                vm_name: Some(name.clone()),
                rootfs_image: None,
                persistent: None,
                unmodified: None,
                enable_gpu: None,
                runtime_id: None,
            };
            let answer = send_daemon_request(&dir.path().join("a.sock"), &boot).await.unwrap();
            let DaemonControlResp::Error { message } = answer else { panic!("{name}: {answer:?}") };
            assert!(message.contains(&format!("no default kernel configured on {node}")), "{name}: {message}");
        }
    }

    #[tokio::test]
    async fn a_released_gang_leaves_no_room_behind() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(dir.path()).await;
        let placed = a.reserve_gang(&request(a, &["one", "two"])).await.unwrap();
        assert_eq!([a, b].map(used), [1_000; 2]);
        assert!(matches!(b.release_gang(placed.gang_id).await, Err(FabricError::NotFound(_))));
        let again = a.reserve_gang(&request(a, &["one", "three"])).await;
        assert!(matches!(again, Err(FabricError::AlreadyExists(_))), "{again:?}");
        assert_eq!([a, b].map(used), [1_000; 2]);
        a.release_gang(placed.gang_id).await.unwrap();
        assert_eq!([a, b].map(used), [0; 2]);
        assert!(matches!(a.release_gang(placed.gang_id).await, Err(FabricError::NotFound(_))));
    }

    #[tokio::test]
    async fn room_for_a_gang_leaves_with_everything_else_when_the_owner_takes_the_host_back() {
        let dir = tempfile::tempdir().unwrap();
        let [a, _b] = &enrolled_pair(dir.path()).await;
        leave_one_processor(a).await;
        a.reserve_gang(&request(a, &["one", "two"])).await.unwrap();
        set_budget(a, a, OWNER, 2, None, true).await;
        until("the room is given up", async || used(a) == 0).await;
    }

    #[tokio::test]
    async fn a_request_that_makes_no_sense_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let [a, _b] = &enrolled_pair(dir.path()).await;
        let no_time = GangRequest { hold_ms: 0, ..request(a, &["one"]) };
        for request in [request(a, &[]), request(a, &["one", "one"]), request(a, &[""]), no_time] {
            let outcome = a.reserve_gang(&request).await;
            assert!(matches!(outcome, Err(FabricError::InvalidState(_))), "{outcome:?}");
        }
    }
}
