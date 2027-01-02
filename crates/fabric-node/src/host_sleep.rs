//! Keeps the guests of this host still over a sleep of the host, and lets each run again only while nobody else has taken it over.
//!
//! The clocks of a guest stand still in the sleep and its peers cannot reach it, so a peer may start it from its disk meanwhile. Before the sleep the workloads and then the processors stop, and the leases become free. After it, a guest runs again only once this host has its lease again. If it cannot get that, the guest ends, and starts from its disk only once it is certain that no other host has it.

// Only macOS tells of its sleep in a way that holds it back. The other hosts have this for the tests.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::guest_rpc::GuestAgentReq;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::daemon::{FabricDaemon, MigratingVmGuard, PeerEntry, PeerFrameOp};
use crate::daemon_m16::ClusterLeaseSyncPayload;
use crate::failover::{ClusterVmLease, DEFAULT_VM_LEASE_TTL_MS};
use crate::shadow_votes::ShadowVoters;

/// How long each step may take.
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// Everything before the sleep. `IOKit` lets the host sleep after 30 seconds, ready or not.
    before_sleep: Duration,
    /// A move of a guest that has begun, before its processors stop all the same.
    move_ends: Duration,
    /// An answer of a guest or of a peer.
    answer: Duration,
    /// To get a lease back. The network of the host may only come up in this time.
    lease: Duration,
    /// Before something is tried again.
    again: Duration,
}

/// How long an answer of a guest or of a peer may take.
pub(crate) const ANSWER_LIMIT: Duration = Duration::from_secs(5);

const LIMITS: Limits = Limits {
    before_sleep: Duration::from_secs(25),
    move_ends: Duration::from_secs(2),
    answer: ANSWER_LIMIT,
    lease: Duration::from_millis(3 * DEFAULT_VM_LEASE_TTL_MS),
    again: Duration::from_secs(1),
};

/// A guest that must not run until this host has settled who has its lease.
#[derive(Default)]
struct Fenced {
    /// Its workloads were asked to stop, and did.
    frozen: bool,
    /// The peers that may have taken it over.
    rivals: BTreeSet<HostId>,
    /// Keeps everything else from starting its processors. Missing if a move had begun and did not end in time.
    processors: Option<MigratingVmGuard>,
    /// Set once the guest has ended and only its disk is left.
    ended: Option<Ended>,
}

/// A guest that starts from its disk once it is certain that no other host has it.
#[derive(Clone)]
struct Ended {
    lease_name: String,
    /// The voters that may have promoted its shadow.
    voters: Option<ShadowVoters>,
}

#[derive(Default)]
pub(crate) struct HostSleep {
    /// The guests of this host that are held still, by the id of the microVM.
    fenced: Mutex<BTreeMap<String, Fenced>>,
    /// The peers that answered this host when it last told them of its leases.
    heard: Mutex<BTreeSet<HostId>>,
    /// Lets the guests run again after the last sleep.
    waking: Mutex<Option<JoinHandle<()>>>,
    /// The guests whose processors were stopped for another reason all the time. They get the time once they run.
    late: Mutex<BTreeSet<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl HostSleep {
    pub(crate) fn is_fenced(&self, vm_id_hex: &str) -> bool {
        lock(&self.fenced).contains_key(vm_id_hex)
    }

    /// Fails with `InvalidState` while the guest is held still.
    pub(crate) fn refuse_fenced(&self, vm_id_hex: &str) -> FabricResult<()> {
        if self.is_fenced(vm_id_hex) {
            return Err(FabricError::InvalidState(format!("vm {vm_id_hex} is held still, because this host sleeps or has just woken")));
        }
        Ok(())
    }

    /// Whether the guest with the lease `lease_name` ended here while another host may have it.
    pub(crate) fn may_run_elsewhere(&self, lease_name: &str) -> bool {
        lock(&self.fenced).values().filter_map(|fenced| fenced.ended.as_ref()).any(|ended| ended.lease_name == lease_name)
    }

    pub(crate) fn heard_from(&self, peers: BTreeSet<HostId>) {
        *lock(&self.heard) = peers;
    }

    fn change(&self, vm_id_hex: &str, change: impl FnOnce(&mut Fenced)) {
        if let Some(fenced) = lock(&self.fenced).get_mut(vm_id_hex) {
            change(fenced);
        }
    }
}

/// What this has to know of a microVM.
struct Guest {
    vm_id: [u8; 16],
    /// The name of its lease, if other hosts take it over.
    lease_name: Option<String>,
    has_agent: bool,
}

#[cfg(unix)]
impl FabricDaemon {
    /// Hold every guest still and set its lease free, as far as that is possible in time.
    async fn fence_guests(&self, limits: Limits) {
        let deadline = Instant::now() + limits.before_sleep;
        // A sleep can come before everything runs again after the last one.
        if let Some(waking) = lock(&self.sleep.waking).take() {
            waking.abort();
        }
        let guests: Vec<String> = {
            let vms = self.vms.lock().await;
            let runs = vms.iter().filter(|(_, vm)| vm.live_core_vmm_sock.is_some() || vm.live_vz.is_some() || vm.live_ch);
            runs.map(|(id, _)| id.clone()).collect()
        };
        {
            let heard = lock(&self.sleep.heard).clone();
            let mut fenced = lock(&self.sleep.fenced);
            for id in &guests {
                fenced.entry(id.clone()).or_default().rivals.extend(&heard);
            }
        }
        let mut stopping = JoinSet::new();
        for id in guests {
            let daemon = self.clone();
            stopping.spawn(async move { (daemon.stop_for_sleep(&id, limits).await, id) });
        }
        let mut still = Vec::new();
        while let Ok(Some(stopped)) = timeout_at(deadline, stopping.join_next()).await {
            match stopped {
                Ok((Ok(()), id)) => still.push(id),
                Ok((Err(e), id)) => eprintln!("fabricd: vm {id} runs until the host sleeps, and keeps its lease: {e}"),
                Err(e) => eprintln!("fabricd: hold a guest still before the host sleeps: {e}"),
            }
        }
        // A peer that hears nothing takes a guest over once its lease has run out.
        if timeout_at(deadline, self.free_leases(&still)).await.is_err() {
            eprintln!("fabricd: the host sleeps before every peer knows that the leases of its guests are free");
        }
    }

    async fn guest(&self, vm_id_hex: &str) -> FabricResult<Guest> {
        let vms = self.vms.lock().await;
        let vm = vms.get(vm_id_hex).ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        Ok(Guest {
            vm_id: vm.vm_id,
            lease_name: vm.info.vm_name.clone().filter(|_| vm.info.persistent == Some(true)),
            has_agent: vm.interactive && vm.vsock_socket.is_some() && vm.info.unmodified != Some(true),
        })
    }

    async fn stop_for_sleep(&self, vm_id_hex: &str, limits: Limits) -> FabricResult<()> {
        let guest = self.guest(vm_id_hex).await?;
        self.hold_processors(vm_id_hex, guest.vm_id, limits.move_ends, limits.again).await;
        // One that has not run since the last sleep cannot answer.
        let frozen = lock(&self.sleep.fenced).get(vm_id_hex).is_some_and(|fenced| fenced.frozen);
        if guest.has_agent && !frozen && !self.usage.is_throttled(guest.vm_id) {
            match self.ask_to(vm_id_hex, &GuestAgentReq::FreezeWorkloads, limits.answer).await {
                Ok(()) => self.sleep.change(vm_id_hex, |fenced| fenced.frozen = true),
                Err(e) => eprintln!("fabricd: the workloads of vm {vm_id_hex} stop only with its processors: {e}"),
            }
        }
        self.order_processors(guest.vm_id, false).await
    }

    /// Wait for `limit` until nothing else stops or starts the processors of a fenced guest, and keep it so.
    async fn hold_processors(&self, vm_id_hex: &str, vm_id: [u8; 16], limit: Duration, again: Duration) {
        let held = |fenced: &BTreeMap<String, Fenced>| fenced.get(vm_id_hex).is_some_and(|fenced| fenced.processors.is_some());
        if held(&lock(&self.sleep.fenced)) {
            return;
        }
        let deadline = Instant::now() + limit;
        loop {
            match self.guard_processors(vm_id).await {
                Ok(guard) => {
                    self.sleep.change(vm_id_hex, |fenced| fenced.processors = Some(guard));
                    return;
                }
                Err(e) if Instant::now() >= deadline => {
                    eprintln!("fabricd: hold vm {vm_id_hex} still all the same: {e}");
                    return;
                }
                Err(_) => sleep(again.min(limit)).await,
            }
        }
    }

    /// Send the guest agent of a local VM a request that it answers with `Ack` within `limit`.
    pub(crate) async fn ask_to(&self, vm_id_hex: &str, request: &GuestAgentReq, limit: Duration) -> FabricResult<()> {
        timeout(limit, self.tell_guest(vm_id_hex, request))
            .await
            .unwrap_or_else(|_| Err(FabricError::Transport("the guest did not answer in time".into())))
    }

    /// Tell every peer that it may take over these guests, which are still, as soon as this host no longer answers.
    async fn free_leases(&self, guests: &[String]) {
        let mut freed = Vec::new();
        for id in guests {
            let Ok(Guest { lease_name: Some(name), .. }) = self.guest(id).await else { continue };
            let mut leases = self.cluster_leases.lock().await;
            let Some((lease, seen)) = leases.get_mut(&name) else { continue };
            if lease.owner_host_id == self.identity.host_id && !lease.is_revoked() {
                *lease = lease.clone().freed();
                *seen = BootTime::now().as_millis();
                freed.push(lease.clone());
            }
        }
        if freed.is_empty() {
            return;
        }
        let answered = self.tell_leases(freed).await;
        for fenced in lock(&self.sleep.fenced).values_mut() {
            fenced.rivals.extend(&answered);
        }
    }

    /// Send `leases` to every peer at once and take in what each knows. Returns those that answered.
    async fn tell_leases(&self, leases: Vec<ClusterVmLease>) -> BTreeSet<HostId> {
        let news = ClusterLeaseSyncPayload { leases, vips: self.vips.records().await, decided: self.vm_leases.all_decided(), ..ClusterLeaseSyncPayload::default() };
        let news = match minicbor::to_vec(&news) {
            Ok(news) => news,
            Err(e) => {
                eprintln!("fabricd: encode the leases of this host: {e}");
                return BTreeSet::new();
            }
        };
        let mut asked = JoinSet::new();
        for peer in self.member_entries().await {
            let (daemon, news) = (self.clone(), news.clone());
            asked.spawn(async move { daemon.tell_peer(&peer, news).await.map(|()| peer.meta.host_id) });
        }
        let mut answered = BTreeSet::new();
        while let Some(answer) = asked.join_next().await {
            match answer {
                Ok(Ok(peer)) => {
                    answered.insert(peer);
                }
                Ok(Err(e)) => eprintln!("fabricd: tell a peer of the leases of this host: {e}"),
                Err(e) => eprintln!("fabricd: tell a peer of the leases of this host: {e}"),
            }
        }
        answered
    }

    async fn tell_peer(&self, peer: &PeerEntry, news: Vec<u8>) -> FabricResult<()> {
        let answer = timeout(LIMITS.answer, self.call_peer_entry(peer, PeerFrameOp::ClusterLeaseSync, news))
            .await
            .map_err(|_| FabricError::Transport(format!("{} did not answer in time", peer.meta.node_name)))??;
        let known: ClusterLeaseSyncPayload = minicbor::decode(&answer.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode the leases of {}: {e}", peer.meta.node_name)))?;
        self.merge_cluster_lease_sync(peer.meta.host_id, known).await;
        Ok(())
    }

    /// Let every guest that is held still run again if nobody has taken it over. The others end, and each starts from its disk once no other host can have it.
    async fn release_guests(&self, limits: Limits) {
        let guests: Vec<String> = lock(&self.sleep.fenced).keys().cloned().collect();
        let mut waking = JoinSet::new();
        for id in guests {
            let daemon = self.clone();
            waking.spawn(async move { (daemon.release_guest(&id, limits).await, id) });
        }
        while let Some(woken) = waking.join_next().await {
            let starts_again = match woken {
                Ok((starts_again, id)) => {
                    lock(&self.sleep.fenced).remove(&id);
                    starts_again
                }
                Err(e) => {
                    eprintln!("fabricd: let a guest run after the sleep of the host: {e}");
                    false
                }
            };
            if starts_again && !self.takes_no_guests() {
                self.start_persistent_vms().await;
            }
        }
    }

    /// Let the guest run again, or end it. Returns whether it is to start from its disk, which is only known once no other host can have it.
    async fn release_guest(&self, vm_id_hex: &str, limits: Limits) -> bool {
        let has_ended = lock(&self.sleep.fenced).get(vm_id_hex).is_some_and(|fenced| fenced.ended.is_some());
        if !has_ended {
            let Err(e) = self.run_or_end(vm_id_hex, limits).await else { return false };
            eprintln!("fabricd: vm {vm_id_hex} does not go on after the sleep of the host: {e}");
        }
        self.is_left_to_this_host(vm_id_hex, limits).await
    }

    /// # Errors
    ///
    /// Why the guest ended. It has not run since the sleep, or only without its workloads.
    async fn run_or_end(&self, vm_id_hex: &str, limits: Limits) -> FabricResult<()> {
        let released = match self.guest(vm_id_hex).await {
            Ok(guest) => self.go_on(vm_id_hex, &guest, limits).await,
            // Someone stopped it in the meantime.
            Err(FabricError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        };
        if released.is_err() {
            // The end of the microVM forgets who voted on its shadow.
            let ended = self.what_ends(vm_id_hex).await;
            self.sleep.change(vm_id_hex, |fenced| fenced.ended = ended);
            let (daemon, id) = (self.clone(), vm_id_hex.to_owned());
            // On its own, because the next sleep interrupts this, and half an end would leave the processes of the microVM.
            let end = tokio::spawn(async move { daemon.stop_local_vm_internal_mode(&id, false, false).await });
            match end.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("fabricd: end vm {vm_id_hex}: {e}"),
                Err(e) => eprintln!("fabricd: end vm {vm_id_hex}: {e}"),
            }
            self.sleep.change(vm_id_hex, |fenced| fenced.processors = None);
        }
        released
    }

    /// What has to be settled before the guest can start from its disk. A guest that is not persistent never does.
    async fn what_ends(&self, vm_id_hex: &str) -> Option<Ended> {
        let lease_name = self.guest(vm_id_hex).await.ok()?.lease_name?;
        let sessions = self.shadow_sessions.lock().await;
        let shadowed = sessions.get(&lease_name).filter(|session| session.is_renewed(&session.mig_id));
        let voters = shadowed.map(|session| session.voters());
        Some(Ended { lease_name, voters })
    }

    /// Wait until it is certain who has a guest that ended here. Returns whether it is this host.
    async fn is_left_to_this_host(&self, vm_id_hex: &str, limits: Limits) -> bool {
        loop {
            let ended = lock(&self.sleep.fenced).get(vm_id_hex).and_then(|fenced| fenced.ended.clone());
            let Some(Ended { lease_name, voters }) = ended else { return false };
            let taken = self.cluster_leases.lock().await.get(&lease_name).is_some_and(|(lease, _)| self.is_lost(lease));
            if taken {
                return false;
            }
            if let Some(voters) = voters {
                if self.end_shadow_lease(&voters, "host-sleep").await.is_ok() {
                    self.sleep.change(vm_id_hex, |fenced| fenced.ended = Some(Ended { lease_name, voters: None }));
                    continue;
                }
            } else if self.take_lease_back(&lease_name, vm_id_hex, limits).await.is_ok() {
                return true;
            }
            sleep(limits.again).await;
        }
    }

    /// Whether `lease` leaves this host no right to the guest.
    fn is_lost(&self, lease: &ClusterVmLease) -> bool {
        lease.owner_host_id != self.identity.host_id || lease.is_revoked()
    }

    async fn go_on(&self, vm_id_hex: &str, guest: &Guest, limits: Limits) -> FabricResult<()> {
        self.hold_processors(vm_id_hex, guest.vm_id, limits.lease, limits.again).await;
        // They may not have stopped in time before the sleep, or a move that failed may have started them.
        self.order_processors(guest.vm_id, false).await?;
        if let Some(name) = &guest.lease_name {
            self.take_lease_back(name, vm_id_hex, limits).await?;
            self.confirm_vm_lease(name, limits.lease, limits.again).await?;
        }
        if self.usage.is_throttled(guest.vm_id) {
            // It runs again when its receipts are signed.
            if guest.has_agent {
                lock(&self.sleep.late).insert(vm_id_hex.to_owned());
            }
            return Ok(());
        }
        self.order_processors(guest.vm_id, true).await?;
        if !guest.has_agent {
            return Ok(());
        }
        let frozen = lock(&self.sleep.fenced).get(vm_id_hex).is_some_and(|fenced| fenced.frozen);
        let deadline = Instant::now() + limits.lease;
        loop {
            match self.thaw(vm_id_hex, limits.answer).await {
                Ok(()) => {
                    self.sleep.change(vm_id_hex, |fenced| fenced.frozen = false);
                    return Ok(());
                }
                // An agent that could not stop them may be too old to know this.
                Err(e) if !frozen => {
                    eprintln!("fabricd: vm {vm_id_hex} goes on with the clock and the caches that it had: {e}");
                    return Ok(());
                }
                Err(e) if Instant::now() >= deadline => return Err(e),
                Err(_) => sleep(limits.again).await,
            }
        }
    }

    /// Give a guest that runs the time of this host, and start its workloads.
    pub(crate) async fn thaw(&self, vm_id_hex: &str, limit: Duration) -> FabricResult<()> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let now = now.map_err(|e| FabricError::InvalidState(format!("read the clock of this host: {e}")))?;
        let unix_ms = now.as_secs() * 1_000 + u64::from(now.subsec_millis());
        self.ask_to(vm_id_hex, &GuestAgentReq::ThawWorkloads { unix_ms }, limit).await
    }

    /// Take the lease `name` back for a guest that did not run while others could take it.
    ///
    /// # Errors
    ///
    /// `Denied` if another host has it, or a peer that may have it did not answer in time.
    async fn take_lease_back(&self, name: &str, vm_id_hex: &str, limits: Limits) -> FabricResult<()> {
        let Some(claim) = self.cluster_leases.lock().await.get(name).map(|(lease, _)| lease.clone()) else {
            // No peer has heard of the guest, because none has got a lease for it.
            return Ok(());
        };
        let claim = claim.claimed(vm_id_hex.to_owned());
        let rivals = lock(&self.sleep.fenced).get(vm_id_hex).map(|fenced| fenced.rivals.clone()).unwrap_or_default();
        let deadline = Instant::now() + limits.lease;
        loop {
            let answered = if claim.owner_host_id == self.identity.host_id {
                self.tell_leases(vec![claim.clone()]).await
            } else {
                BTreeSet::new()
            };
            let mut leases = self.cluster_leases.lock().await;
            if let Some((held, _)) = leases.get(name).filter(|(held, _)| self.is_lost(held)) {
                return Err(FabricError::Denied(format!("{} has the lease of '{name}'", held.owner_node)));
            }
            let silent: Vec<String> = {
                let peers = self.peers.lock().await;
                let could = |peer: &&PeerEntry| rivals.contains(&peer.meta.host_id) && peer.meta.arch == claim.owner_arch;
                peers.values().filter(could).filter(|peer| !answered.contains(&peer.meta.host_id)).map(|peer| peer.meta.node_name.clone()).collect()
            };
            if silent.is_empty() {
                leases.insert(name.to_owned(), (claim, BootTime::now().as_millis()));
                return Ok(());
            }
            drop(leases);
            if Instant::now() >= deadline {
                return Err(FabricError::Denied(format!("nothing says that none of {silent:?} has the lease of '{name}'")));
            }
            sleep(limits.again).await;
        }
    }

    /// After the processors of a guest started again that did not run when the host woke.
    pub(crate) async fn catch_up_with_sleep(&self, vm_id_hex: &str) {
        if !lock(&self.sleep.late).remove(vm_id_hex) {
            return;
        }
        if let Err(e) = self.thaw(vm_id_hex, LIMITS.answer).await {
            eprintln!("fabricd: vm {vm_id_hex} goes on with the clock and the caches that it had: {e}");
        }
    }

    /// Follow the sleep of this host until the daemon shuts down.
    #[cfg(target_os = "macos")]
    pub(crate) fn watch_host_sleep(&self) {
        let handler = OfDaemon { daemon: self.clone(), runtime: tokio::runtime::Handle::current() };
        match fabric_macos_ffi::system_power::HostSleepWatch::start(handler) {
            Ok(watch) => {
                let stopped = std::sync::Arc::clone(&self.shutdown_notify).notified_owned();
                tokio::spawn(async move {
                    stopped.await;
                    // It waits for the handler, which waits for tasks of this runtime.
                    let _ = tokio::task::spawn_blocking(move || drop(watch)).await;
                });
            }
            Err(e) => eprintln!("fabricd: guests go on over a sleep of this host as if there was none: {e}"),
        }
    }
}

#[cfg(target_os = "macos")]
struct OfDaemon {
    daemon: FabricDaemon,
    runtime: tokio::runtime::Handle,
}

#[cfg(target_os = "macos")]
impl fabric_macos_ffi::system_power::HostSleepHandler for OfDaemon {
    fn before_sleep(&self) {
        let limit = LIMITS.before_sleep;
        let fenced = self.runtime.block_on(async { timeout(limit, self.daemon.fence_guests(LIMITS)).await });
        if fenced.is_err() {
            eprintln!("fabricd: the host sleeps before its guests are all held still");
        }
    }

    fn after_wake(&self) {
        let daemon = self.daemon.clone();
        // Another sleep can come before this ends, so the thread that hears of it does not wait.
        let waking = self.runtime.spawn(async move { daemon.release_guests(LIMITS).await });
        if let Some(before) = lock(&self.daemon.sleep.waking).replace(waking) {
            before.abort();
        }
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::sync::Arc;

    use fabric_schema::guest_rpc::GuestAgentResp;
    use fabric_vmm::core_vmm::protocol::{CoreVmmWorkerReq, CoreVmmWorkerResp};
    use fabric_vmm::core_vmm::requests::{receive_request, write_frame};

    use super::*;
    use crate::daemon::tests::{enrolled_pair, track_fake_vm};
    use crate::daemon_m20::ShadowSessionState;
    use crate::liveness::Renewal;
    use crate::shadow_votes::WitnessVoteReq;
    use crate::vm_resources::BindRequest;

    const QUICK: Limits = Limits {
        before_sleep: Duration::from_secs(20),
        move_ends: Duration::from_millis(50),
        answer: Duration::from_secs(5),
        lease: Duration::from_millis(200),
        again: Duration::from_millis(20),
    };

    /// What the guest and the program that runs it were told, in this order.
    #[derive(Clone, Default)]
    pub(crate) struct Told(Arc<Mutex<Vec<&'static str>>>);

    impl Told {
        fn note(&self, what: &'static str) {
            lock(&self.0).push(what);
        }

        pub(crate) fn take(&self) -> Vec<&'static str> {
            std::mem::take(&mut lock(&self.0))
        }
    }

    /// What the daemon asks the agent of a guest.
    fn read_agent_frame(stream: &mut impl Read) -> Vec<u8> {
        let mut head = [0; 4];
        stream.read_exact(&mut head).unwrap();
        let mut raw = vec![0; u32::from_be_bytes(head) as usize];
        stream.read_exact(&mut raw).unwrap();
        raw
    }

    /// The program that runs a microVM. It cannot stop the processors if `stuck`.
    pub(crate) fn serve_worker(socket: &Path, told: Told, stuck: bool) {
        let listener = UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let answer = match receive_request(&mut stream).unwrap().0 {
                    CoreVmmWorkerReq::Pause if stuck => CoreVmmWorkerResp::Error("a processor does not stop".into()),
                    CoreVmmWorkerReq::Pause => {
                        told.note("pause");
                        CoreVmmWorkerResp::Ack
                    }
                    CoreVmmWorkerReq::Resume => {
                        told.note("resume");
                        CoreVmmWorkerResp::Ack
                    }
                    _ => CoreVmmWorkerResp::Ack,
                };
                write_frame(&mut stream, &answer).unwrap();
            }
        });
    }

    fn serve_agent(socket: &Path, told: Told) {
        let listener = UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut handshake = [0; b"CONNECT 5000\n".len()];
                stream.read_exact(&mut handshake).unwrap();
                stream.write_all(b"OK 5000\n").unwrap();
                match minicbor::decode(&read_agent_frame(&mut stream)).unwrap() {
                    GuestAgentReq::FreezeWorkloads => told.note("freeze"),
                    GuestAgentReq::ThawWorkloads { unix_ms } => {
                        assert!(unix_ms > 1_700_000_000_000, "it is the time of the host: {unix_ms}");
                        told.note("thaw");
                    }
                    other => panic!("unexpected request {other:?}"),
                }
                let answer = minicbor::to_vec(GuestAgentResp::Ack).unwrap();
                stream.write_all(&u32::try_from(answer.len()).unwrap().to_be_bytes()).unwrap();
                stream.write_all(&answer).unwrap();
            }
        });
    }

    /// Two hosts, of which the first runs the persistent microVM `box`, which the other knows of.
    async fn hosts(dir: &Path, stuck: bool) -> ([FabricDaemon; 2], String, Told) {
        let pair = enrolled_pair(dir).await;
        let told = Told::default();
        let (agent, worker) = (dir.join("agent.sock"), dir.join("worker.sock"));
        serve_agent(&agent, told.clone());
        serve_worker(&worker, told.clone(), stuck);
        let id = track_fake_vm(&pair[0], [0xb0; 16], Some("box"), agent).await;
        {
            let mut vms = pair[0].vms.lock().await;
            let vm = vms.get_mut(&id).unwrap();
            vm.interactive = true;
            vm.info.persistent = Some(true);
            vm.live_core_vmm_sock = Some(worker);
        }
        pair[0].gossip_and_check_failover_once().await;
        assert_eq!(lease(&pair[1]).await.lease_ttl_ms, DEFAULT_VM_LEASE_TTL_MS);
        (pair, id, told)
    }

    async fn lease(daemon: &FabricDaemon) -> ClusterVmLease {
        daemon.cluster_leases.lock().await["box"].0.clone()
    }

    async fn runs(daemon: &FabricDaemon, id: &str) -> bool {
        daemon.vms.lock().await.contains_key(id)
    }

    #[tokio::test]
    async fn a_guest_is_still_from_before_the_sleep_until_its_lease_is_back() {
        let tmp = tempfile::tempdir().unwrap();
        let ([sleeper, peer], id, told) = hosts(tmp.path(), false).await;

        sleeper.fence_guests(QUICK).await;
        assert_eq!(told.take(), ["freeze", "pause"]);
        let freed = lease(&peer).await;
        assert_eq!((freed.lease_ttl_ms, freed.active_vm_id_hex), (0, None), "the peer may take the guest over");

        // A Mac runs for a while now and then in its sleep.
        sleeper.gossip_and_check_failover_once().await;
        assert_eq!(lease(&peer).await.lease_ttl_ms, 0, "the lease stays free");
        std::fs::create_dir_all(sleeper.config.state_dir.join("disks")).unwrap();
        std::fs::write(sleeper.config.state_dir.join("disks/box.ext4"), b"disk").unwrap();
        let bind = BindRequest { source: tmp.path().into(), target: "/mnt".into(), read_only: true, root: None };
        for refused in [sleeper.sync_durable_disk_once("box").await.map(drop), sleeper.vm_attach_bind(&id, bind).await] {
            assert!(matches!(&refused, Err(FabricError::InvalidState(why)) if why.contains("held still")), "{refused:?}");
        }
        assert!(sleeper.is_vm_migrating("box"), "nothing else starts its processors");
        assert!(told.take().is_empty());

        sleeper.release_guests(QUICK).await;
        assert_eq!(told.take(), ["pause", "resume", "thaw"]);
        let back = lease(&peer).await;
        assert_eq!((back.owner_host_id, back.lease_ttl_ms, back.active_vm_id_hex), (sleeper.identity.host_id, DEFAULT_VM_LEASE_TTL_MS, Some(id.clone())));
        assert!(!sleeper.sleep.is_fenced(&id) && !sleeper.is_vm_migrating("box"));
        assert!(sleeper.sync_durable_disk_once("box").await.is_ok());
    }

    #[tokio::test]
    async fn a_guest_that_a_peer_took_over_never_runs_again() {
        let tmp = tempfile::tempdir().unwrap();
        let ([sleeper, peer], id, told) = hosts(tmp.path(), false).await;
        sleeper.fence_guests(QUICK).await;
        told.take();

        let freed = lease(&peer).await;
        let taken = ClusterVmLease {
            owner_host_id: peer.identity.host_id,
            owner_node: "b".into(),
            epoch: freed.epoch + 1,
            fencing_token: 1,
            ..freed
        };
        peer.cluster_leases.lock().await.insert("box".into(), (taken.clone(), BootTime::now().as_millis()));
        sleeper.release_guests(QUICK).await;
        assert_eq!(told.take(), ["pause"]);
        assert!(!runs(&sleeper, &id).await && !sleeper.sleep.is_fenced(&id));
        assert_eq!(lease(&peer).await, taken, "the peer keeps it");
        assert_eq!(lease(&sleeper).await, taken);
    }

    #[tokio::test]
    async fn a_guest_ends_if_a_peer_that_may_have_it_says_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let ([sleeper, peer], id, told) = hosts(tmp.path(), false).await;
        sleeper.fence_guests(QUICK).await;
        told.take();
        peer.shutdown();
        while !sleeper.tell_leases(Vec::new()).await.is_empty() {
            sleep(QUICK.again).await;
        }
        ends_and_waits(&sleeper, &id).await;
        assert_eq!(told.take(), ["pause"]);
        assert!(!runs(&sleeper, &id).await);
        assert!(!sleeper.is_free_to_start("box").await, "the peer may have started it from its disk");
        sleeper.fence_guests(QUICK).await;
        assert!(!sleeper.is_free_to_start("box").await, "another sleep changes nothing about that");

        // The host that said nothing has left the pool.
        sleeper.peers.lock().await.clear();
        sleeper.release_guests(QUICK).await;
        assert!(sleeper.is_free_to_start("box").await);
        assert_eq!(lease(&sleeper).await.lease_ttl_ms, DEFAULT_VM_LEASE_TTL_MS);
    }

    /// Wake `sleeper`, which must end the guest and not come to know who has it, and then let it sleep again.
    async fn ends_and_waits(sleeper: &FabricDaemon, id: &str) {
        let ended = async {
            while runs(sleeper, id).await {
                sleep(QUICK.again).await;
            }
            sleep(QUICK.lease * 2).await;
        };
        tokio::select! {
            () = sleeper.release_guests(QUICK) => panic!("nobody has said who has the guest"),
            () = ended => {}
        }
    }

    /// Make `sleeper` the primary of a shadow of `box` on its peer.
    async fn shadow(sleeper: &FabricDaemon) {
        let primary = ("a", sleeper.identity.host_id);
        let session = ShadowSessionState::new("box", "m", "active", primary, "b");
        sleeper.shadow_sessions.lock().await.insert("box".into(), session);
    }

    /// What the primary sent once its shadow had an epoch.
    fn renewal(shadow: &FabricDaemon) -> Renewal {
        Renewal {
            vm_name: "box".into(),
            mig_id: "m".into(),
            shadow_host_id: shadow.identity.host_id,
            committed_epoch: 1,
            fencing_token: 1,
            sent_boot_ms: 1,
            writable_layer2: false,
        }
    }

    fn promotion(shadow: &FabricDaemon) -> WitnessVoteReq {
        WitnessVoteReq::RequestPromote {
            vm_name: "box".into(),
            candidate_host_id: shadow.identity.host_id,
            proposed_fence: 2,
            mig_id: "m".into(),
        }
    }

    #[tokio::test]
    async fn a_shadow_can_no_longer_be_promoted_when_the_lease_is_free() {
        let tmp = tempfile::tempdir().unwrap();
        let ([sleeper, peer], id, told) = hosts(tmp.path(), false).await;
        shadow(&sleeper).await;
        let long_ago = BootTime::from_millis(0);
        peer.witness_ledger().renew(sleeper.identity.host_id, &renewal(&peer), long_ago).unwrap();
        sleeper.fence_guests(QUICK).await;
        assert_eq!(told.take(), ["freeze", "pause"]);
        assert_eq!(lease(&peer).await.lease_ttl_ms, 0);
        let promoted = peer.witness_ledger().vote(peer.identity.host_id, &promotion(&peer), BootTime::now());
        assert!(!promoted.granted, "{promoted:?}");
        sleeper.release_guests(QUICK).await;
        assert!(runs(&sleeper, &id).await);
    }

    #[tokio::test]
    async fn a_guest_whose_shadow_was_promoted_in_the_sleep_neither_goes_on_nor_starts_again() {
        let tmp = tempfile::tempdir().unwrap();
        let ([sleeper, peer], id, told) = hosts(tmp.path(), false).await;
        shadow(&sleeper).await;
        let long_ago = BootTime::from_millis(0);
        peer.witness_ledger().renew(sleeper.identity.host_id, &renewal(&peer), long_ago).unwrap();
        assert!(peer.witness_ledger().vote(peer.identity.host_id, &promotion(&peer), BootTime::now()).granted);

        sleeper.fence_guests(QUICK).await;
        assert_eq!(told.take(), ["freeze"], "it runs until the host sleeps");
        assert_ne!(lease(&peer).await.lease_ttl_ms, 0, "nobody starts it from its disk beside its shadow");

        ends_and_waits(&sleeper, &id).await;
        assert!(!told.take().contains(&"resume"));
        assert!(!runs(&sleeper, &id).await && !sleeper.is_free_to_start("box").await);

        let left = lease(&peer).await;
        let taken = ClusterVmLease { owner_host_id: peer.identity.host_id, owner_node: "b".into(), epoch: left.epoch + 1, fencing_token: 1, ..left };
        peer.cluster_leases.lock().await.insert("box".into(), (taken.clone(), BootTime::now().as_millis()));
        sleeper.gossip_and_check_failover_once().await;
        sleeper.release_guests(QUICK).await;
        assert_eq!(lease(&sleeper).await, taken);
        assert!(!sleeper.sleep.is_fenced(&id) && !sleeper.is_free_to_start("box").await);
    }

    #[tokio::test]
    async fn a_guest_without_a_lease_or_an_agent_only_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let ([sleeper, peer], id, told) = hosts(tmp.path(), false).await;
        {
            let mut vms = sleeper.vms.lock().await;
            let info = &mut vms.get_mut(&id).unwrap().info;
            info.persistent = None;
            info.unmodified = Some(true);
        }
        let before = lease(&peer).await;
        sleeper.fence_guests(QUICK).await;
        sleeper.release_guests(QUICK).await;
        assert_eq!(told.take(), ["pause", "pause", "resume"]);
        assert_eq!(lease(&peer).await, before, "nobody takes it over");
    }

    #[tokio::test]
    async fn a_guest_that_does_not_stop_keeps_its_lease_and_ends_after_the_sleep() {
        let tmp = tempfile::tempdir().unwrap();
        let ([sleeper, peer], id, told) = hosts(tmp.path(), true).await;
        sleeper.fence_guests(QUICK).await;
        assert_ne!(lease(&peer).await.lease_ttl_ms, 0);
        sleeper.release_guests(QUICK).await;
        assert_eq!(told.take(), ["freeze"]);
        assert!(!runs(&sleeper, &id).await);
    }

    #[tokio::test]
    async fn a_guest_goes_on_only_after_the_last_of_two_sleeps() {
        let tmp = tempfile::tempdir().unwrap();
        let ([sleeper, _peer], id, told) = hosts(tmp.path(), false).await;
        sleeper.fence_guests(QUICK).await;
        sleeper.fence_guests(QUICK).await;
        assert_eq!(told.take(), ["freeze", "pause", "pause"], "it cannot answer while it is still");
        sleeper.release_guests(QUICK).await;
        assert_eq!(told.take(), ["pause", "resume", "thaw"]);
        assert!(runs(&sleeper, &id).await);
    }

    #[tokio::test]
    async fn the_host_that_starts_a_guest_leaves_it_to_an_owner_that_woke() {
        let tmp = tempfile::tempdir().unwrap();
        let ([sleeper, peer], id, _told) = hosts(tmp.path(), false).await;
        sleeper.fence_guests(QUICK).await;
        let freed = lease(&peer).await;
        peer.refuse_renewed(&freed).await.unwrap();
        sleeper.release_guests(QUICK).await;
        assert!(runs(&sleeper, &id).await);
        let refused = peer.refuse_renewed(&freed).await;
        assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
    }
}
