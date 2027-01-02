//! Sessions that go dormant, and the connections that wake them (Architecture Layer 6, bounded queuing and single-flight wake).
//!
//! A dormant session is a persistent microVM that runs nowhere. Its volumes are in the replicated store, and its [`ClusterVmLease`] stays with one host, in the phase [`SessionPhase::Dormant`]. That host alone decides who wakes it, so a fleet starts it once however many hosts have a connection for it:
//!
//! 1. A host with a connection for the session asks the owner of the lease, once for all its connections, which wait.
//! 2. The owner gives the lease to the first of `HRW(wg_vip, epoch)` among itself and the standby, in the phase [`SessionPhase::Waking`] and under the next epoch.
//! 3. The new owner starts the microVM, and its lease has no phase from then on.
//!
//! The [`ClusterVmLease`] says who is to wake the session. That only one host runs it follows from the lease of [`crate::vm_lease`], which the new owner has to get before it touches the disk.
//!
//! A session that runs is started again by another host when its own is gone, and the connections that arrive meanwhile wait for that too. One of two hosts never does so, since it cannot tell a crash from a split, and there the connections wait only for the owner.
//!
//! When the owner of a dormant session is gone, the lease goes to another host the way that of a running microVM does, but the session stays dormant until a connection wakes it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
#[cfg(unix)]
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::daemon::{
    DaemonVmInfo, FabricDaemon, PeerEntry, PeerFrameOp, PersistentVmRecord, VmLocation, guest_agent_limit,
};
use crate::daemon_m16::ClusterLeaseSyncPayload;
use crate::durable_disk::write_atomic;
use crate::failover::{
    ClusterVmLease, DEFAULT_VM_LEASE_TTL_MS, LEASE_RENEWAL_INTERVAL, SessionPhase, elect_standby_shadow,
    hrw_select_host,
};
use crate::stack_members::AdmittedConnection;
use crate::warm_vms::{StartWarmVm, WithHostKernel};
use crate::workspace::{WorkspaceTree, owner_store};

/// How long a host asks for a wake before it gives up: until the lease of an owner that is gone has passed to another host, and that host has started the microVM. As much again as the lease lasts is for the gossip and the volumes.
fn wake_limit() -> Duration {
    Duration::from_millis(2 * DEFAULT_VM_LEASE_TTL_MS) + guest_agent_limit()
}

/// How long to wait before asking again for a session whose owner did not answer.
const ASK_AGAIN: Duration = Duration::from_millis(500);

/// How long the owner of a lease can be silent before connections wait for another host to take the session over. An owner that renews the lease is heard once in each interval.
const SILENT_AFTER: Duration = LEASE_RENEWAL_INTERVAL;

/// How many connections of this host wait for one session. Each holds a socket of the daemon.
const MAX_WAITING: usize = 1_024;

/// The command line with which a host starts a microVM that it knows only by its lease.
pub(crate) const LEASE_CMDLINE: &str = "quiet";

/// Starts the microVMs that nobody asks this host for by a boot request.
#[async_trait]
pub(crate) trait StartVm: StartWarmVm {
    /// Start the session of `lease`, wait until its guest agent answers, and return the id of the microVM. `record` is how this host started it before, if it did.
    async fn start_session(
        &self,
        daemon: &FabricDaemon,
        lease: &ClusterVmLease,
        record: Option<PersistentVmRecord>,
    ) -> FabricResult<String> {
        let started = match record {
            Some(record) => daemon.start_persistent_vm(record).await?,
            None => daemon.boot_from_lease(lease).await?,
        };
        Ok(started.vm_id_hex)
    }
}

impl StartVm for WithHostKernel {}

/// How a wake or the way into dormancy ended.
type Outcome = Result<(), String>;

#[derive(Debug, Default)]
struct Session {
    /// The connections that this host carries to it.
    carried: usize,
    /// The connections that wait for it to run.
    waiting: usize,
    /// Set while the session goes dormant or wakes. Gets the outcome.
    moving: Option<watch::Receiver<Option<Outcome>>>,
}

/// What this host knows of its sessions beyond their leases.
#[derive(Debug)]
pub(crate) struct Sessions {
    /// Starts a session that woke, or one whose host is lost.
    pub(crate) starter: Arc<dyn StartVm>,
    by_name: Mutex<BTreeMap<String, Session>>,
    file: PathBuf,
    /// The leases of the dormant sessions of this host, as they are in `file`.
    dormant: Mutex<BTreeMap<String, ClusterVmLease>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The end of a wait for a session, or of a connection to it, is the drop of this.
struct Counted {
    sessions: Arc<Sessions>,
    name: String,
    count: fn(&mut Session) -> &mut usize,
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.sessions.change(&self.name, |session| *(self.count)(session) -= 1);
    }
}

/// The only change of a session under way on this host. Its drop lets everybody who waits for it go on.
struct Transition {
    sessions: Arc<Sessions>,
    name: String,
    ended: watch::Sender<Option<Outcome>>,
    outcome: Outcome,
}

impl Transition {
    fn finish(mut self, outcome: Outcome) {
        self.outcome = outcome;
    }
}

impl Drop for Transition {
    fn drop(&mut self) {
        // First, so that whoever hears the outcome can start the next one.
        self.sessions.change(&self.name, |session| session.moving = None);
        self.ended.send_replace(Some(self.outcome.clone()));
    }
}

/// A connection to a session that runs, which cannot go dormant until this is dropped.
pub(crate) struct Entered {
    _carried: Counted,
    _admitted: Option<AdmittedConnection>,
}

impl Sessions {
    /// Read the dormant sessions of this host in `state_dir`, which `starter` will wake.
    pub(crate) fn open(state_dir: &Path, starter: Arc<dyn StartVm>) -> FabricResult<Self> {
        let file = state_dir.join("dormant-sessions.json");
        let dormant: Vec<ClusterVmLease> = match std::fs::read(&file) {
            Ok(raw) => serde_json::from_slice(&raw)
                .map_err(|e| FabricError::InvalidState(format!("decode {}: {e}", file.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(FabricError::Transport(format!("read {}: {e}", file.display()))),
        };
        let dormant = dormant.into_iter().map(|lease| (lease.vm_name.clone(), lease)).collect();
        Ok(Self { starter, by_name: Mutex::default(), file, dormant: Mutex::new(dormant) })
    }

    /// The leases of the dormant sessions that this host had when it stopped, as it knows them at `now_ms`.
    pub(crate) fn leases(&self, now_ms: u64) -> BTreeMap<String, (ClusterVmLease, u64)> {
        lock(&self.dormant).iter().map(|(name, lease)| (name.clone(), (lease.clone(), now_ms))).collect()
    }

    /// Whether the session `name` goes dormant or wakes on this host at this moment.
    pub(crate) fn is_moving(&self, name: &str) -> bool {
        lock(&self.by_name).get(name).is_some_and(|session| session.moving.is_some())
    }

    /// The session `name` is not dormant on this host any more.
    pub(crate) fn forget(&self, name: &str) -> FabricResult<()> {
        self.keep(name, None)
    }

    fn keep(&self, name: &str, lease: Option<&ClusterVmLease>) -> FabricResult<()> {
        let mut dormant = lock(&self.dormant);
        let mut changed = dormant.clone();
        match lease {
            Some(lease) => changed.insert(name.to_string(), lease.clone()),
            None => changed.remove(name),
        };
        if changed == *dormant {
            return Ok(());
        }
        let raw = serde_json::to_vec_pretty(&changed.values().collect::<Vec<_>>())
            .map_err(|e| FabricError::InvalidState(format!("encode the dormant sessions: {e}")))?;
        write_atomic(&self.file, &raw)?;
        *dormant = changed;
        Ok(())
    }

    fn change<T>(&self, name: &str, change: impl FnOnce(&mut Session) -> T) -> T {
        let mut by_name = lock(&self.by_name);
        let session = by_name.entry(name.to_string()).or_default();
        let changed = change(session);
        if session.carried == 0 && session.waiting == 0 && session.moving.is_none() {
            by_name.remove(name);
        }
        changed
    }

    fn start_transition(self: &Arc<Self>, name: &str, session: &mut Session) -> Transition {
        let (ended, moving) = watch::channel(None);
        session.moving = Some(moving);
        let outcome = Err(format!("the change of session '{name}' was given up"));
        Transition { sessions: Arc::clone(self), name: name.to_string(), ended, outcome }
    }

    /// Start a change of a session that nobody uses.
    fn begin(self: &Arc<Self>, name: &str) -> FabricResult<Transition> {
        self.change(name, |session| {
            if session.moving.is_some() {
                return Err(FabricError::InvalidState(format!("session '{name}' already goes dormant or wakes")));
            }
            if session.carried > 0 {
                let carried = session.carried;
                return Err(FabricError::InvalidState(format!("session '{name}' has {carried} open connections")));
            }
            Ok(self.start_transition(name, session))
        })
    }

    /// Wait for the change of the session under way, or start one if there is none.
    fn join(self: &Arc<Self>, name: &str) -> (watch::Receiver<Option<Outcome>>, Option<Transition>) {
        self.change(name, |session| match &session.moving {
            Some(moving) => (moving.clone(), None),
            None => {
                let transition = self.start_transition(name, session);
                (transition.ended.subscribe(), Some(transition))
            }
        })
    }

    fn queue(self: &Arc<Self>, name: &str) -> FabricResult<Counted> {
        self.change(name, |session| {
            if session.waiting >= MAX_WAITING {
                return Err(FabricError::Denied(format!("{MAX_WAITING} connections already wait for session '{name}'")));
            }
            session.waiting += 1;
            Ok(Counted { sessions: Arc::clone(self), name: name.to_string(), count: |session| &mut session.waiting })
        })
    }

    /// Count a connection to the session, or `None` while it goes dormant or wakes.
    fn carry(self: &Arc<Self>, name: &str) -> Option<Counted> {
        self.change(name, |session| {
            if session.moving.is_some() {
                return None;
            }
            session.carried += 1;
            Some(Counted { sessions: Arc::clone(self), name: name.to_string(), count: |session| &mut session.carried })
        })
    }
}

impl FabricDaemon {
    /// The name of the session of `vm`, which is that or the id of a microVM of this host.
    async fn session_name(&self, vm: &str) -> String {
        let vms = self.vms.lock().await;
        vms.get(vm).and_then(|vm| vm.info.vm_name.clone()).unwrap_or_else(|| vm.to_string())
    }

    /// The lease of the session `name` while it is dormant or wakes.
    pub(crate) async fn dormant_lease(&self, name: &str) -> Option<ClusterVmLease> {
        let leases = self.cluster_leases.lock().await;
        leases.get(name).map(|(lease, _)| lease).filter(|lease| lease.phase.is_some()).cloned()
    }

    /// Wait until the session of `vm` runs, and wake it if it is dormant. Returns at once for one that is neither dormant nor on its way there.
    ///
    /// # Errors
    ///
    /// When too many connections of this host wait for the session already, and when it does not start.
    pub(crate) async fn await_session(&self, vm: &str) -> FabricResult<()> {
        let name = self.session_name(vm).await;
        if !self.sessions.is_moving(&name) && self.dormant_lease(&name).await.is_none() {
            return Ok(());
        }
        let _queued = self.sessions.queue(&name)?;
        let running = async {
            // The first change to end can be the way into dormancy.
            while self.sessions.is_moving(&name) || self.dormant_lease(&name).await.is_some() {
                let (mut moving, started) = self.sessions.join(&name);
                if let Some(transition) = started {
                    // A task of its own, because the wake goes on without the connection that asked for it.
                    let (daemon, name) = (self.clone(), name.clone());
                    tokio::spawn(async move {
                        let woken = daemon.wake(&name).await;
                        transition.finish(woken.map_err(|e| e.to_string()));
                    });
                }
                let outcome = moving.wait_for(Option::is_some).await.map(|outcome| outcome.clone());
                if let Ok(Some(Err(why))) = outcome {
                    return Err(FabricError::Transport(why));
                }
            }
            Ok(())
        };
        tokio::time::timeout(wake_limit(), running)
            .await
            .map_err(|_| FabricError::Transport(format!("session '{name}' did not wake in time")))?
    }

    /// Wait while the host that runs the session of `vm` is silent, until it is heard again or another host has started the session. Returns whether to connect once more, which is no use when the host was not silent, or when nobody took the session over in time.
    ///
    /// # Errors
    ///
    /// When too many connections of this host wait for the session already.
    pub(crate) async fn await_respawn(&self, vm: &str) -> FabricResult<bool> {
        let name = self.session_name(vm).await;
        if !self.is_orphaned(&name).await {
            return Ok(false);
        }
        let _queued = self.sessions.queue(&name)?;
        let taken_over = async {
            while self.is_orphaned(&name).await {
                tokio::time::sleep(ASK_AGAIN).await;
            }
        };
        Ok(tokio::time::timeout(wake_limit(), taken_over).await.is_ok())
    }

    /// Whether the session `name` runs on another host that has stopped to renew its lease.
    async fn is_orphaned(&self, name: &str) -> bool {
        let leases = self.cluster_leases.lock().await;
        leases.get(name).is_some_and(|(lease, last_seen_ms)| {
            let silent = Duration::from_millis(BootTime::now().as_millis().saturating_sub(*last_seen_ms));
            lease.persistent
                && lease.phase.is_none()
                && lease.owner_host_id != self.identity.host_id
                && silent > SILENT_AFTER
        })
    }

    /// Enter a connection to `port` of the session of `vm`, which starts for it if it is dormant.
    pub(crate) async fn enter_session(&self, vm: &str, port: u16) -> FabricResult<Entered> {
        loop {
            self.await_session(vm).await?;
            // The microVM of a session that woke has another id than before.
            let name = self.session_name(vm).await;
            if let Some(carried) = self.sessions.carry(&name) {
                let admitted = self.admit_ingress(vm, Some(port)).await?;
                return Ok(Entered { _carried: carried, _admitted: admitted });
            }
        }
    }

    /// Have the session `name` run somewhere, as its only transition on this host.
    async fn wake(&self, name: &str) -> FabricResult<()> {
        let deadline = Instant::now() + wake_limit();
        while let Some(lease) = self.dormant_lease(name).await {
            if lease.owner_host_id == self.identity.host_id {
                match self.elect_waker(&lease).await {
                    Some(peer) => self.give_to(&lease, &peer).await?,
                    None => return self.wake_here(lease).await,
                }
                continue;
            }
            let silent = match self.ask_to_wake(&lease, deadline).await {
                Ok(()) => continue,
                Err(refused @ FabricError::Denied(_)) => return Err(refused),
                Err(silent) => silent,
            };
            if Instant::now() + ASK_AGAIN >= deadline {
                return Err(silent);
            }
            tokio::time::sleep(ASK_AGAIN).await;
        }
        Ok(())
    }

    /// The host other than this one that is to wake the session of `lease`, which this host owns.
    async fn elect_waker(&self, lease: &ClusterVmLease) -> Option<PeerEntry> {
        // Whoever has it in this phase was elected.
        if lease.phase != Some(SessionPhase::Dormant) || !self.is_portable(&lease.vm_name) {
            return None;
        }
        let standby = lease.standby_shadow_node.as_deref()?;
        let known = self.member_entries().await.into_iter().find(|peer| {
            peer.meta.node_name == standby
                && peer.meta.arch == lease.owner_arch
                && peer.check_understands(PeerFrameOp::SessionWake).is_ok()
                && self.check_target(&peer.meta, lease.vcpus, lease.memory_bytes).is_ok()
        })?;
        let mut candidates = vec![(known.meta.host_id, known.meta.node_name.clone())];
        if !self.takes_no_guests() {
            candidates.push((self.identity.host_id, self.identity.node_name.clone()));
        }
        let (elected, _) = hrw_select_host(&lease.wg_vip, lease.epoch.saturating_add(1), &candidates)?;
        if elected != known.meta.host_id {
            return None;
        }
        // A host that is gone would hold the lease until it runs out, and the other one has to know whom to ask for it.
        let news = ClusterLeaseSyncPayload { decided: self.vm_leases.all_decided(), ..ClusterLeaseSyncPayload::default() };
        self.call_peer_entry(&known, PeerFrameOp::ClusterLeaseSync, minicbor::to_vec(news).ok()?).await.ok()?;
        Some(known)
    }

    /// Whether another host starts the session `name` from its lease just as this one would.
    fn is_portable(&self, name: &str) -> bool {
        let records = self.load_persistent_vm_records();
        let Some(record) = records.iter().find(|record| record.vm_name == name) else {
            return true;
        };
        let initrd = self.host_caps.default_initrd.as_ref().filter(|_| !record.unmodified);
        Some(&record.kernel_path) == self.host_caps.default_kernel.as_ref()
            && record.initrd_path.as_ref() == initrd
            && record.rootfs_image.as_deref() == Some("auto")
            && record.cmdline == LEASE_CMDLINE
            && !record.enable_rosetta
            && record.consumer.is_none()
    }

    /// Give the lease of a dormant session of this host to `peer`, which wakes it once it hears of it.
    async fn give_to(&self, lease: &ClusterVmLease, peer: &PeerEntry) -> FabricResult<()> {
        self.give_up_vm_lease(&lease.vm_name).await;
        let given = self.change_own_lease(&lease.vm_name, |lease| {
            lease.owner_host_id = peer.meta.host_id;
            lease.owner_node.clone_from(&peer.meta.node_name);
            lease.epoch = lease.epoch.saturating_add(1);
            lease.fencing_token = 1;
            lease.standby_shadow_node = Some(self.identity.node_name.clone());
            lease.phase = Some(SessionPhase::Waking);
        });
        if given.await.is_some() {
            self.sessions.forget(&lease.vm_name)?;
            self.remove_persistent_vm_record(&lease.vm_name);
        }
        Ok(())
    }

    /// Ask the owner of `lease` to have the session run, and take the lease that it answers with.
    async fn ask_to_wake(&self, lease: &ClusterVmLease, deadline: Instant) -> FabricResult<()> {
        let (name, node) = (&lease.vm_name, &lease.owner_node);
        let peer = self.peers.lock().await.get(&lease.owner_host_id).cloned();
        let peer = peer.ok_or_else(|| {
            FabricError::NotFound(format!("{node}, which has the lease of session '{name}', is no peer"))
        })?;
        let ask = minicbor::to_vec(lease)
            .map_err(|e| FabricError::InvalidState(format!("encode SessionWake: {e}")))?;
        let answer = tokio::time::timeout_at(deadline, self.call_peer_entry(&peer, PeerFrameOp::SessionWake, ask))
            .await
            .map_err(|_| FabricError::Transport(format!("{node} did not wake session '{name}' in time")))??;
        let answered: ClusterVmLease = minicbor::decode(&answer.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode SessionWake: {e}")))?;
        if answered.phase.is_some() && !answered.replaces(lease) {
            return Err(FabricError::Transport(format!("{node} did not wake session '{name}'")));
        }
        self.hear_of(peer.meta.host_id, answered).await;
        Ok(())
    }

    async fn hear_of(&self, sender: HostId, lease: ClusterVmLease) {
        let heard = ClusterLeaseSyncPayload { leases: vec![lease], ..ClusterLeaseSyncPayload::default() };
        self.merge_cluster_lease_sync(sender, heard).await;
    }

    /// Have the session of `asked` run for `sender`, whose lease that is, if this host has it. Returns the lease as this host then knows it.
    pub(crate) async fn wake_for_peer(
        &self,
        sender: HostId,
        asked: ClusterVmLease,
    ) -> FabricResult<ClusterVmLease> {
        let name = asked.vm_name.clone();
        self.hear_of(sender, asked).await;
        // Another owner is for the sender to ask, so that no two hosts wait for each other.
        if self.dormant_lease(&name).await.is_some_and(|lease| lease.owner_host_id == self.identity.host_id) {
            self.await_session(&name).await?;
        }
        let leases = self.cluster_leases.lock().await;
        leases
            .get(&name)
            .map(|(lease, _)| lease.clone())
            .ok_or_else(|| FabricError::NotFound(format!("no lease of session '{name}'")))
    }

    /// Change the lease of a dormant session if this host still has it, and tell the peers. Returns the new lease.
    async fn change_own_lease(
        &self,
        name: &str,
        change: impl FnOnce(&mut ClusterVmLease),
    ) -> Option<ClusterVmLease> {
        let changed = {
            let mut leases = self.cluster_leases.lock().await;
            let (lease, last_seen_ms) = leases.get_mut(name)?;
            if lease.owner_host_id != self.identity.host_id || lease.phase.is_none() {
                return None;
            }
            change(lease);
            *last_seen_ms = BootTime::now().as_millis();
            lease.clone()
        };
        self.announce(&ClusterLeaseSyncPayload { leases: vec![changed.clone()], ..ClusterLeaseSyncPayload::default() }).await;
        Some(changed)
    }

    async fn wake_here(&self, lease: ClusterVmLease) -> FabricResult<()> {
        let name = lease.vm_name.clone();
        let waking = self.change_own_lease(&name, |lease| {
            lease.fencing_token = lease.fencing_token.saturating_add(1);
            lease.phase = Some(SessionPhase::Waking);
        });
        // The next look at the lease tells who has it now.
        let Some(lease) = waking.await else { return Ok(()) };
        let started = match self.resolve_local_vm_id(&name).await {
            Some(id) => Ok(id),
            None => {
                let record = self.load_persistent_vm_records().into_iter().find(|record| record.vm_name == name);
                self.sessions.starter.start_session(self, &lease, record).await
            }
        };
        match started {
            Ok(id) => self.is_awake(&lease, &id).await,
            Err(error) => {
                eprintln!("fabricd: session '{name}' does not wake: {error}");
                // Under another epoch another host can be elected.
                self.change_own_lease(&name, |lease| {
                    lease.epoch = lease.epoch.saturating_add(1);
                    lease.fencing_token = 1;
                    lease.phase = Some(SessionPhase::Dormant);
                })
                .await;
                Err(error)
            }
        }
    }

    /// The microVM `vm_id_hex` of this host runs the session of `woken`. It stops again if another host has got the lease in the meantime.
    async fn is_awake(&self, woken: &ClusterVmLease, vm_id_hex: &str) -> FabricResult<()> {
        let name = &woken.vm_name;
        if let Err(taken) = self.refuse_renewed(woken).await {
            self.stop_local_vm_internal_mode(vm_id_hex, false, false).await?;
            self.remove_persistent_vm_record(name);
            return Err(taken);
        }
        let running = {
            let mut leases = self.cluster_leases.lock().await;
            let vip = self.vips.take_over(name, &self.identity.node_name, woken.epoch).await;
            let lease = ClusterVmLease {
                epoch: vip.epoch,
                fencing_token: 1,
                lease_ttl_ms: DEFAULT_VM_LEASE_TTL_MS,
                active_vm_id_hex: Some(vm_id_hex.to_string()),
                phase: None,
                ..woken.clone()
            };
            leases.insert(name.clone(), (lease.clone(), BootTime::now().as_millis()));
            ClusterLeaseSyncPayload { leases: vec![lease], vips: vec![vip], decided: self.vm_leases.all_decided(), ..ClusterLeaseSyncPayload::default() }
        };
        self.sessions.forget(name)?;
        self.announce(&running).await;
        Ok(())
    }

    /// Let the session of the persistent microVM `vm` go dormant, on whichever host runs it. The next connection wakes it.
    ///
    /// # Errors
    ///
    /// When the session has a connection, a device or a directory of its host, when its guest holds a record lock or does not say whether it does, when it is on the move, and when its volumes cannot be stored. It runs on then.
    pub(crate) async fn vm_dormant(&self, vm: &str) -> FabricResult<()> {
        match self.resolve_vm_owner(vm).await? {
            VmLocation::Local(id) => self.vm_dormant_local(&id).await,
            VmLocation::Remote(route) => {
                let id = &route.info.vm_id_hex;
                let ask = minicbor::to_vec(id)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmDormantRemote: {e}")))?;
                self.call_peer_addr(&route.connect_addr, PeerFrameOp::VmDormantRemote, ask).await?;
                self.remote_vms.lock().await.remove(id);
                Ok(())
            }
        }
    }

    /// The same for a microVM of this host.
    pub(crate) async fn vm_dormant_local(&self, vm: &str) -> FabricResult<()> {
        let missing = || FabricError::NotFound(format!("vm '{vm}' does not run on this host"));
        let id = self.resolve_local_vm_id(vm).await.ok_or_else(missing)?;
        let _hold = self.hold_vm_for_move(&id).await?;
        let name = {
            let vms = self.vms.lock().await;
            let vm = vms.get(&id).ok_or_else(missing)?;
            if !vm.binds.held.is_empty() {
                return Err(FabricError::Denied(format!("vm {id} has a file or directory of its host")));
            }
            let persistent = vm.info.vm_name.clone().filter(|_| vm.info.persistent == Some(true));
            persistent.ok_or_else(|| FabricError::Unsupported(format!("vm {id} is not persistent")))?
        };
        self.sleep.refuse_fenced(&id)?;
        let _stays = self.begin_vm_migration_guard(&name)?;
        let transition = self.sessions.begin(&name)?;
        let dormant = self.go_dormant(&name, &id).await;
        // Whoever waits looks again, whether the session is dormant now or runs on.
        transition.finish(Ok(()));
        dormant
    }

    async fn go_dormant(&self, name: &str, vm_id_hex: &str) -> FabricResult<()> {
        let records = self.load_persistent_vm_records();
        let record = records.into_iter().find(|record| record.vm_name == name).ok_or_else(|| {
            FabricError::InvalidState(format!("this host has no record to start session '{name}' again from"))
        })?;
        self.vm_leases.check(name)?;
        // Until the disk is stored, which nobody else may write before.
        let _lease = self.vm_leases.busy(name);
        // Most of the disk is stored while the session runs, and so is found whether it can be.
        self.sync_durable_disk_once(name).await?;
        self.refresh_local_persistent_leases().await;
        #[cfg(unix)]
        self.refuse_locked(vm_id_hex).await?;
        let workspace = {
            let vms = self.vms.lock().await;
            vms.get(vm_id_hex).and_then(|vm| vm.workspace_dir.clone().map(|dir| (dir, owner_store(vm.live_ch))))
        };
        self.stop_local_vm_internal(vm_id_hex, false).await?;

        let stored = async {
            let (disk_root, ..) = self.sync_durable_disk_once(name).await?;
            let manifest = match workspace {
                Some((dir, owners)) => {
                    let tree = WorkspaceTree::read(&dir, owners)?.whole()?;
                    let packed = self.pack_workspace(record.workspace_id.clone(), tree).await?;
                    minicbor::to_vec(&packed)
                        .map_err(|e| FabricError::InvalidState(format!("encode the workspace: {e}")))?
                }
                None => Vec::new(),
            };
            self.set_dormant(name, disk_root, manifest).await
        };
        let stored = stored.await;
        let lease = match stored {
            Ok(lease) => lease,
            Err(error) => {
                eprintln!("fabricd: session '{name}' starts again, because it cannot go dormant: {error}");
                let known = self.cluster_leases.lock().await.get(name).map(|(lease, _)| lease.clone());
                if let Some(lease) = known.filter(|lease| lease.owner_host_id == self.identity.host_id) {
                    self.sessions.starter.start_session(self, &lease, Some(record)).await?;
                }
                return Err(error);
            }
        };
        self.rest_vm_lease(name).await;
        self.tell_peers_of(lease).await;
        Ok(())
    }

    /// Fails while the programs of the guest hold record locks, which would be gone after the next start. An agent that does not say is refused too. A guest without an agent has nobody to ask, and goes dormant.
    ///
    /// The programs run on, so one that takes a lock after the answer loses it, as at any other stop.
    #[cfg(unix)]
    async fn refuse_locked(&self, vm_id_hex: &str) -> FabricResult<()> {
        if self.vms.lock().await.get(vm_id_hex).is_none_or(|vm| vm.vsock_socket.is_none()) {
            return Ok(());
        }
        let asked = self.send_guest_agent_rpc(vm_id_hex, &GuestAgentReq::Telemetry);
        let answer = tokio::time::timeout(guest_agent_limit(), asked).await.map_err(|_| {
            FabricError::Transport(format!("the guest of vm {vm_id_hex} does not answer whether it holds POSIX locks"))
        })??;
        match answer {
            GuestAgentResp::Telemetry { posix_locks: Some(0), .. } => Ok(()),
            GuestAgentResp::Telemetry { posix_locks: Some(held), .. } => {
                Err(FabricError::Denied(format!("the guest of vm {vm_id_hex} holds {held} POSIX locks")))
            }
            _ => Err(FabricError::Unsupported(format!(
                "the guest of vm {vm_id_hex} does not say whether it holds POSIX locks"
            ))),
        }
    }

    /// Put the lease of a session of this host that has just stopped into the phase [`SessionPhase::Dormant`].
    async fn set_dormant(&self, name: &str, disk_root: Digest32, manifest: Vec<u8>) -> FabricResult<ClusterVmLease> {
        self.vm_leases.check(name)?;
        let mut leases = self.cluster_leases.lock().await;
        let held = leases.get(name).map(|(lease, _)| lease);
        let held = held.filter(|lease| lease.owner_host_id == self.identity.host_id).ok_or_else(|| {
            FabricError::Denied(format!("this host has lost the lease of session '{name}'"))
        })?;
        let lease = ClusterVmLease {
            fencing_token: held.fencing_token.saturating_add(1),
            latest_disk_root: Some(disk_root),
            active_vm_id_hex: None,
            workspace_manifest_cbor: manifest,
            phase: Some(SessionPhase::Dormant),
            ..held.clone()
        };
        self.sessions.keep(name, Some(&lease))?;
        leases.insert(name.to_string(), (lease.clone(), BootTime::now().as_millis()));
        Ok(lease)
    }

    /// Take the lease of a dormant session whose owner is gone. `live` are the hosts that could be its standby.
    pub(crate) async fn adopt_dormant(
        &self,
        expired: &ClusterVmLease,
        live: &[(HostId, String, String)],
    ) -> FabricResult<()> {
        let adopted = {
            let mut leases = self.cluster_leases.lock().await;
            if leases.get(&expired.vm_name).is_none_or(|(known, _)| known != expired) {
                return Ok(());
            }
            let (host, node) = (self.identity.host_id, &self.identity.node_name);
            let vip = self.vips.take_over(&expired.vm_name, node, expired.epoch).await;
            let lease = ClusterVmLease {
                owner_host_id: host,
                owner_node: node.clone(),
                epoch: vip.epoch,
                fencing_token: 1,
                standby_shadow_node: elect_standby_shadow(&expired.wg_vip, vip.epoch, host, live, &expired.owner_arch),
                phase: Some(SessionPhase::Dormant),
                ..expired.clone()
            };
            self.sessions.keep(&expired.vm_name, Some(&lease))?;
            leases.insert(expired.vm_name.clone(), (lease.clone(), BootTime::now().as_millis()));
            ClusterLeaseSyncPayload { leases: vec![lease], vips: vec![vip], ..ClusterLeaseSyncPayload::default() }
        };
        self.announce(&adopted).await;
        Ok(())
    }

    /// Stop the dormant session `name` for good, on the host that has it. Returns whether there is one.
    pub(crate) async fn stop_dormant(&self, name: &str) -> FabricResult<bool> {
        let Some(lease) = self.dormant_lease(name).await else { return Ok(false) };
        if lease.owner_host_id == self.identity.host_id {
            return self.stop_dormant_local(name).await;
        }
        let peer = self.peers.lock().await.get(&lease.owner_host_id).cloned();
        let peer = peer.ok_or_else(|| {
            FabricError::NotFound(format!("{}, which has session '{name}', is no peer", lease.owner_node))
        })?;
        let ask = minicbor::to_vec(name)
            .map_err(|e| FabricError::InvalidState(format!("encode VmStopRemote: {e}")))?;
        self.call_peer_entry(&peer, PeerFrameOp::VmStopRemote, ask).await?;
        Ok(true)
    }

    /// The same for a session whose lease this host has.
    pub(crate) async fn stop_dormant_local(&self, name: &str) -> FabricResult<bool> {
        if self.dormant_lease(name).await.is_none_or(|lease| lease.owner_host_id != self.identity.host_id) {
            return Ok(false);
        }
        let transition = self.sessions.begin(name)?;
        self.remove_persistent_vm_record(name);
        self.sessions.forget(name)?;
        self.give_up_vm_lease(name).await;
        self.revoke_cluster_lease(name).await;
        #[cfg(unix)]
        self.unpublish_ports_of(name).await?;
        transition.finish(Ok(()));
        Ok(true)
    }

    /// Add the dormant sessions of the fleet to `running`. One that is dormant has its name as its id.
    pub(crate) async fn with_dormant(&self, mut running: Vec<DaemonVmInfo>) -> Vec<DaemonVmInfo> {
        let leases = self.cluster_leases.lock().await;
        for (lease, _) in leases.values() {
            let name = &lease.vm_name;
            let state = match lease.phase {
                Some(SessionPhase::Dormant) => "Dormant",
                Some(SessionPhase::Waking) => "Waking",
                None => continue,
            };
            if running.iter().any(|vm| vm.vm_name.as_ref() == Some(name)) {
                continue;
            }
            running.push(DaemonVmInfo {
                vm_id_hex: name.clone(),
                runtime_id: "none".into(),
                state: state.into(),
                vcpus: lease.vcpus,
                memory_bytes: lease.memory_bytes,
                started_at_boot_ms: 0,
                last_snapshot_root: None,
                owner_node: Some(lease.owner_node.clone()),
                workspace_id: lease.workspace_id.clone(),
                vm_name: Some(name.clone()),
                rootfs_image: None,
                persistent: Some(true),
                unmodified: Some(lease.unmodified),
                enable_gpu: Some(lease.enable_gpu),
                wg_vip: Some(lease.wg_vip.clone()),
                standby_shadow: lease.standby_shadow_node.clone(),
                durable_disk_root_hex: lease.latest_disk_root.map(|root| crate::daemon::hex_encode(&root.0)),
                guest_ip: None,
            });
        }
        running
    }
}

#[cfg(all(test, unix))]
mod tests {
    //! Clients connect to addresses of two hosts, whose daemons run as in production but for the VMM: a microVM is the real agent of a guest, in front of a program that echoes.

    use super::*;

    use std::collections::BTreeSet;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};

    use fabric_proxy::ingress::IngressRoute;
    use fabric_schema::guest_rpc::GUEST_AGENT_VSOCK_PORT;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixListener};
    use tokio::sync::Semaphore;
    use tokio::task::JoinSet;

    use crate::daemon::tests::{enrolled_pair_with, enrolled_witness, track_fake_vm};
    use crate::daemon::{
        BindState, DaemonControlReq, DaemonControlResp, HeldBind, read_framed_bytes, write_framed_bytes,
    };
    use crate::ingress::tests::{control, echo, free_address, serve_guest, until};
    use crate::offload::tests::without_boot_files;
    use crate::routes::Route;
    use crate::vm_lease::vm_key;
    use crate::warm_vms::WarmBoot;
    use crate::workspace::LocalHostCapabilities;

    /// Like [`serve_guest`], but for the telemetry, in which the agent would count the locks of the machine that runs the test.
    fn serve_guest_with(vsock: &Path, locks: Arc<Mutex<Option<u32>>>) {
        let agent = vsock.with_extension("agent");
        serve_guest(&agent);
        let listener = UnixListener::bind(vsock).unwrap();
        tokio::spawn(async move {
            while let Ok((mut host, _)) = listener.accept().await {
                let (agent, locks) = (agent.clone(), locks.clone());
                tokio::spawn(async move {
                    let mut connect = [0; b"CONNECT 5000\n".len()];
                    host.read_exact(&mut connect).await.unwrap();
                    host.write_all(b"OK 5000\n").await.unwrap();
                    let asked = read_framed_bytes(&mut host).await.unwrap();
                    if minicbor::decode(&asked).is_ok_and(|asked: GuestAgentReq| matches!(asked, GuestAgentReq::Telemetry)) {
                        let telemetry = GuestAgentResp::Telemetry {
                            online_vcpus: 1,
                            total_vcpus: 1,
                            mem_total_bytes: 0,
                            mem_available_bytes: 0,
                            swap_total_bytes: 0,
                            swap_used_bytes: 0,
                            psi_cpu_bp: 0,
                            psi_mem_bp: 0,
                            posix_locks: *lock(&locks),
                        };
                        return write_framed_bytes(&mut host, &minicbor::to_vec(&telemetry).unwrap()).await.unwrap();
                    }
                    let mut guest = FabricDaemon::vsock_connect_stream(&agent, GUEST_AGENT_VSOCK_PORT, guest_agent_limit()).await.unwrap();
                    write_framed_bytes(&mut guest, &asked).await.unwrap();
                    // Either side can end the connection.
                    let _ = tokio::io::copy_bidirectional(&mut host, &mut guest).await;
                });
            }
        });
    }

    /// Runs the agent of a guest in place of a microVM.
    #[derive(Debug)]
    struct FakeVmm {
        dir: PathBuf,
        /// The host of each microVM that was started, in order.
        started: Mutex<Vec<String>>,
        /// A guest comes up only while this has a permit.
        gate: Semaphore,
        broken: AtomicBool,
        /// What the agents of the guests say of the locks that their programs hold.
        locks: Arc<Mutex<Option<u32>>>,
    }

    impl FakeVmm {
        fn started(&self) -> Vec<String> {
            lock(&self.started).clone()
        }

        async fn run(&self, daemon: &FabricDaemon, name: &str, number: u8) -> String {
            let vsock = self.dir.join(format!("guest-{number}.sock"));
            serve_guest_with(&vsock, self.locks.clone());
            let id = track_fake_vm(daemon, [number; 16], Some(name), vsock).await;
            let mut vms = daemon.vms.lock().await;
            let vm = vms.get_mut(&id).unwrap();
            vm.info.persistent = Some(true);
            // Its stop reports no error, as that of a microVM that no driver knows does.
            vm.live_core_vmm_sock = Some(self.dir.join(format!("vmm-{number}.sock")));
            id
        }
    }

    #[async_trait]
    impl StartWarmVm for FakeVmm {
        async fn start(&self, _: &FabricDaemon, _: &WarmBoot) -> FabricResult<String> {
            Err(FabricError::Unsupported("this host has no warm microVMs".into()))
        }
    }

    #[async_trait]
    impl StartVm for FakeVmm {
        async fn start_session(
            &self,
            daemon: &FabricDaemon,
            lease: &ClusterVmLease,
            _: Option<PersistentVmRecord>,
        ) -> FabricResult<String> {
            // As every start of a persistent microVM does first. One that is refused is no start.
            let _lease = daemon.take_vm_lease(&lease.vm_name).await?;
            let number = {
                let mut started = lock(&self.started);
                started.push(daemon.identity().node_name.clone());
                u8::try_from(started.len()).unwrap() + 1
            };
            let _open = self.gate.acquire().await.unwrap();
            if self.broken.load(Ordering::Relaxed) {
                return Err(FabricError::Transport("the guest does not start".into()));
            }
            Ok(self.run(daemon, &lease.vm_name, number).await)
        }
    }

    /// Two hosts that both listen for the clients of one session, which runs on the first.
    struct Fleet {
        hosts: [FabricDaemon; 2],
        addresses: [SocketAddr; 2],
        vmm: Arc<FakeVmm>,
        session: String,
        witness: Option<FabricDaemon>,
        _dir: tempfile::TempDir,
    }

    /// `portable` says whether the second host could start the session as the first one does. It is the one elected to wake it then. With `witness` a third host decides on its lease too, so that the second one can have it when the first is lost.
    async fn fleet(portable: bool, witness: bool) -> Fleet {
        let dir = tempfile::tempdir().unwrap();
        let vmm = Arc::new(FakeVmm {
            dir: dir.path().to_path_buf(),
            started: Mutex::default(),
            gate: Semaphore::new(1),
            broken: AtomicBool::new(false),
            locks: Arc::new(Mutex::new(Some(0))),
        });
        let caps = || LocalHostCapabilities {
            default_kernel: portable.then(|| "kernel".into()),
            default_initrd: portable.then(|| "initrd".into()),
            ..without_boot_files()
        };
        let hosts = enrolled_pair_with(dir.path(), [caps(), caps()], [vmm.clone(), vmm.clone()]).await;
        let witness = if witness { Some(enrolled_witness(dir.path(), &hosts).await) } else { None };
        let [a, b] = &hosts;
        until("the hosts know each other", async || b.peers.lock().await.len() == 1 + usize::from(witness.is_some())).await;

        let candidates = [a, b].into_iter().chain(&witness);
        let candidates: Vec<_> =
            candidates.map(|host| (host.identity().host_id, host.identity().node_name.clone())).collect();
        let session = (0..)
            .map(|number| format!("web-{number}"))
            .find(|name| {
                let (vip, _) = overwire::derive_vm_vip(a.identity().fabric_id, name);
                let elects_b = |epoch, among: &[_]| hrw_select_host(&vip.to_string(), epoch, among).unwrap().1 == "b";
                // The lease of a session that ran on one host only has the epoch 1. When the first host is lost, the others elect one of them to have the lease, and then one to wake the session.
                elects_b(2, &candidates) && elects_b(3, &candidates[1..])
            })
            .unwrap();

        let disks = a.config.state_dir.join("disks");
        std::fs::create_dir_all(&disks).unwrap();
        std::fs::write(disks.join(format!("{session}.ext4")), b"disk").unwrap();
        a.upsert_persistent_vm_record(PersistentVmRecord {
            vm_name: session.clone(),
            kernel_path: "kernel".into(),
            initrd_path: Some("initrd".into()),
            rootfs_image: Some("auto".into()),
            cmdline: LEASE_CMDLINE.into(),
            vcpus: 1,
            memory_bytes: 256 << 20,
            workspace_dir: None,
            workspace_id: None,
            enable_rosetta: false,
            unmodified: false,
            enable_gpu: false,
            consumer: None,
        })
        .unwrap();
        let lease = a.take_vm_lease(&session).await.unwrap();
        vmm.run(a, &session, 1).await;
        drop(lease);
        a.gossip_and_check_failover_once().await;

        let addresses = [free_address(), free_address()];
        let route = IngressRoute {
            name: "web".into(),
            listeners: hosts.each_ref().map(|host| host.identity().host_id).into_iter().zip(addresses).collect(),
            tls: None,
            group: session.clone(),
            port: echo().await,
            http: false,
        };
        let put = DaemonControlReq::ProxyRoutePut { route: Route::Ingress(route), secret: None };
        assert_eq!(control(a, &put).await, DaemonControlResp::ProxyRouteChanged { unreached: Vec::new() });
        for address in addresses {
            assert_eq!(ask(address).await.unwrap(), "question");
        }
        Fleet { hosts, addresses, vmm, session, witness, _dir: dir }
    }

    impl Fleet {
        /// Have the second host ask for the session to go dormant.
        async fn go_dormant(&self) {
            let request = DaemonControlReq::VmDormant { vm_id_hex: self.session.clone() };
            // The connections of the clients before can take a moment to end.
            until("the session goes dormant", async || {
                control(&self.hosts[1], &request).await == DaemonControlResp::Ack
            })
            .await;
            for host in &self.hosts {
                assert_eq!(self.lease(host).await.phase, Some(SessionPhase::Dormant));
            }
            assert!(self.hosts[0].vms.lock().await.is_empty());
        }

        async fn lease(&self, host: &FabricDaemon) -> ClusterVmLease {
            host.cluster_leases.lock().await[&self.session].0.clone()
        }
    }

    /// What the program answers to a client of `address`, which is what that asked.
    async fn ask(address: SocketAddr) -> io::Result<String> {
        let mut client = TcpStream::connect(address).await?;
        client.write_all(b"question").await?;
        client.shutdown().await?;
        let mut answer = String::new();
        client.read_to_string(&mut answer).await?;
        Ok(answer)
    }

    async fn is_answered(address: SocketAddr) -> bool {
        ask(address).await.is_ok_and(|answer| answer == "question")
    }

    #[tokio::test]
    async fn connections_to_a_dormant_session_wait_for_one_start_on_the_whole_fleet() {
        const CLIENTS_OF_EACH_HOST: usize = 4;
        let fleet = fleet(false, false).await;
        let [a, b] = &fleet.hosts;
        let slept = {
            fleet.go_dormant().await;
            fleet.lease(a).await
        };
        a.start_persistent_vms().await;
        for host in &fleet.hosts {
            host.gossip_and_check_failover_once().await;
            let listed = host.with_dormant(Vec::new()).await;
            assert_eq!((listed.len(), listed[0].state.as_str()), (1, "Dormant"));
        }
        assert!(fleet.vmm.started().is_empty(), "nothing but a connection wakes it");

        let closed = fleet.vmm.gate.acquire().await.unwrap();
        let mut clients = JoinSet::new();
        for address in fleet.addresses {
            for _ in 0..CLIENTS_OF_EACH_HOST {
                clients.spawn(ask(address));
            }
        }
        until("every client waits for the start", async || {
            fleet.vmm.started() == ["a"]
                && fleet.hosts.iter().all(|host| {
                lock(&host.sessions.by_name).get(&fleet.session).is_some_and(|session| session.waiting >= CLIENTS_OF_EACH_HOST)
            })
        })
        .await;
        assert_eq!(fleet.lease(a).await.phase, Some(SessionPhase::Waking));
        assert!(clients.try_join_next().is_none());

        drop(closed);
        while let Some(answer) = clients.join_next().await {
            assert_eq!(answer.unwrap().unwrap(), "question");
        }
        assert_eq!(fleet.vmm.started(), ["a"]);
        until("both hosts know that it runs", async || {
            fleet.lease(a).await.phase.is_none() && fleet.lease(b).await.phase.is_none()
        })
        .await;
        assert!(fleet.lease(b).await.epoch > slept.epoch);
    }

    #[tokio::test]
    async fn a_dormant_replica_sleeps_on_while_another_takes_the_clients() {
        const CLIENTS: usize = 20;
        let fleet = fleet(false, false).await;
        let [a, _] = &fleet.hosts;
        fleet.go_dormant().await;
        let lease = a.take_vm_lease("awake").await.unwrap();
        fleet.vmm.run(a, "awake", 9).await;
        drop(lease);
        let members = BTreeSet::from([fleet.session.clone(), "awake".into()]);
        a.put_workload_groups([("both".to_owned(), members)].into()).await.unwrap();
        let address = free_address();
        let route = IngressRoute {
            name: "both".into(),
            listeners: [(a.identity().host_id, address)].into(),
            tls: None,
            group: "both".into(),
            port: echo().await,
            http: false,
        };
        let put = DaemonControlReq::ProxyRoutePut { route: Route::Ingress(route), secret: None };
        assert_eq!(control(a, &put).await, DaemonControlResp::ProxyRouteChanged { unreached: Vec::new() });
        for _ in 0..CLIENTS {
            assert_eq!(ask(address).await.unwrap(), "question");
        }
        assert!(fleet.vmm.started().is_empty());
    }

    #[tokio::test]
    async fn the_elected_host_wakes_a_session_that_both_can_start() {
        let fleet = fleet(true, false).await;
        fleet.go_dormant().await;
        for address in fleet.addresses {
            assert_eq!(ask(address).await.unwrap(), "question");
        }
        assert_eq!(fleet.vmm.started(), ["b"]);
        let [a, b] = &fleet.hosts;
        for host in [a, b] {
            assert_eq!(fleet.lease(host).await.owner_host_id, b.identity().host_id);
        }
        assert!(a.load_persistent_vm_records().is_empty());
    }

    #[tokio::test]
    async fn a_session_that_does_not_start_is_dormant_again() {
        let fleet = fleet(false, false).await;
        fleet.go_dormant().await;
        fleet.vmm.broken.store(true, Ordering::Relaxed);
        assert!(!is_answered(fleet.addresses[1]).await);
        assert_eq!(fleet.vmm.started(), ["a"]);
        assert_eq!(fleet.lease(&fleet.hosts[0]).await.phase, Some(SessionPhase::Dormant));

        fleet.vmm.broken.store(false, Ordering::Relaxed);
        assert_eq!(ask(fleet.addresses[1]).await.unwrap(), "question");
        assert_eq!(fleet.vmm.started(), ["a", "a"]);
    }

    #[tokio::test]
    async fn a_host_knows_its_dormant_sessions_after_a_restart() {
        let fleet = fleet(false, false).await;
        let a = &fleet.hosts[0];
        let on_record = || Sessions::open(&a.config.state_dir, Arc::new(WithHostKernel)).unwrap().leases(0);
        assert!(on_record().is_empty());
        fleet.go_dormant().await;
        assert_eq!(on_record()[&fleet.session].0, fleet.lease(a).await);
        ask(fleet.addresses[0]).await.unwrap();
        assert!(on_record().is_empty());
    }

    #[tokio::test]
    async fn a_session_whose_guest_holds_a_lock_goes_dormant_once_that_is_released() {
        let fleet = fleet(false, false).await;
        let [a, _] = &fleet.hosts;
        // The second is an agent that does not say what locks there are.
        for (locks, reason) in [(Some(2), "holds 2 POSIX locks"), (None, "does not say whether it holds POSIX locks")] {
            *lock(&fleet.vmm.locks) = locks;
            // The connections of the clients before can take a moment to end.
            until(reason, async || {
                let refused = a.vm_dormant(&fleet.session).await.expect_err("the session goes dormant");
                refused.to_string().contains(reason)
            })
            .await;
            assert_eq!(fleet.lease(a).await.phase, None);
            assert_eq!(ask(fleet.addresses[1]).await.unwrap(), "question");
        }
        assert!(fleet.vmm.started().is_empty(), "the session ran on");

        *lock(&fleet.vmm.locks) = Some(0);
        fleet.go_dormant().await;
    }

    #[tokio::test]
    async fn a_session_stays_dormant_when_its_host_is_lost() {
        let fleet = fleet(false, true).await;
        let [a, b] = &fleet.hosts;
        fleet.go_dormant().await;
        a.shutdown();
        until("the other host has the lease", async || {
            if let Some((lease, _)) = b.cluster_leases.lock().await.get_mut(&fleet.session) {
                // As if the lease had run out.
                lease.lease_ttl_ms = 0;
            }
            b.gossip_and_check_failover_once().await;
            fleet.lease(b).await.owner_host_id == b.identity().host_id
        })
        .await;
        assert_eq!(fleet.lease(b).await.phase, Some(SessionPhase::Dormant));
        assert!(fleet.vmm.started().is_empty());

        assert_eq!(ask(fleet.addresses[1]).await.unwrap(), "question");
        assert_eq!(fleet.vmm.started(), ["b"]);
    }

    #[tokio::test]
    async fn connections_wait_while_another_host_starts_the_session_of_a_lost_one() {
        let fleet = fleet(false, true).await;
        let [a, b] = &fleet.hosts;
        let before = fleet.lease(b).await.epoch;
        let closed = fleet.vmm.gate.acquire().await.unwrap();
        a.shutdown();
        until("the other host starts the session", async || {
            if let Some((_, last_seen_ms)) = b.cluster_leases.lock().await.get_mut(&fleet.session) {
                // As if the lease had run out.
                *last_seen_ms = 0;
            }
            !fleet.vmm.started().is_empty()
        })
        .await;

        let client = tokio::spawn(ask(fleet.addresses[1]));
        until("the client has tried in vain and waits", async || {
            assert!(!client.is_finished(), "the connection was given up");
            lock(&b.sessions.by_name).get(&fleet.session).is_some_and(|session| session.waiting == 1)
        })
        .await;
        drop(closed);
        assert_eq!(client.await.unwrap().unwrap(), "question");
        assert_eq!(fleet.vmm.started(), ["b"]);
        let lease = fleet.lease(b).await;
        assert_eq!(lease.owner_host_id, b.identity().host_id);
        assert!(lease.epoch > before);
    }

    #[tokio::test]
    async fn a_session_tied_to_its_host_does_not_go_dormant() {
        let fleet = fleet(false, false).await;
        let a = &fleet.hosts[0];
        let id = a.resolve_local_vm_id(&fleet.session).await.unwrap();
        let moving = a.begin_vm_migration_guard(&fleet.session).unwrap();
        let refused = a.vm_dormant(&id).await;
        assert!(matches!(&refused, Err(FabricError::InvalidState(why)) if why.contains("migration")), "{refused:?}");
        drop(moving);

        let directory =
            HeldBind { name: "bind-0".into(), target: "/data".into(), root: None, state: BindState::Mounted };
        a.vms.lock().await.get_mut(&id).unwrap().binds.held.push(directory);
        let refused = a.vm_dormant(&id).await;
        assert!(matches!(&refused, Err(FabricError::Denied(why)) if why.contains("directory")), "{refused:?}");
        a.vms.lock().await.get_mut(&id).unwrap().binds.held.clear();

        a.vms.lock().await.get_mut(&id).unwrap().info.persistent = None;
        let refused = a.vm_dormant(&id).await;
        assert!(matches!(&refused, Err(FabricError::Unsupported(why)) if why.contains("not persistent")), "{refused:?}");

        assert!(a.vms.lock().await.contains_key(&id));
        assert_eq!(fleet.lease(a).await.phase, None);
    }

    #[tokio::test]
    async fn a_host_that_takes_a_session_over_says_who_decides_on_its_lease() {
        let fleet = fleet(false, true).await;
        let [a, b] = &fleet.hosts;
        let witness = fleet.witness.as_ref().unwrap();
        let owner_on = async |host: &FabricDaemon| host.cluster_leases.lock().await.get(&fleet.session).map(|(lease, _)| lease.owner_host_id);
        a.shutdown();
        until("the third host hears of the new owner", async || {
            if let Some((_, last_seen_ms)) = b.cluster_leases.lock().await.get_mut(&fleet.session) {
                // As if the lease had run out.
                *last_seen_ms = 0;
            }
            owner_on(witness).await == Some(b.identity().host_id)
        })
        .await;
        // A host learns this before the lease of the same message, so it has not heard of the owner without it.
        let decided = |host: &FabricDaemon| host.vm_leases.decided(&vm_key(&fleet.session)).unwrap();
        assert_eq!(decided(witness), decided(b));
    }

    #[tokio::test]
    async fn a_running_session_of_one_of_two_hosts_waits_for_its_silent_owner() {
        let fleet = fleet(false, false).await;
        let [a, b] = &fleet.hosts;
        for (host, other) in [(a, b), (b, a)] {
            *host.cut_off.lock().unwrap() = [other.identity().host_id].into();
        }
        until("the owner counts as silent", async || b.is_orphaned(&fleet.session).await).await;
        let waits = tokio::spawn({
            let (b, session) = (b.clone(), fleet.session.clone());
            async move { b.await_respawn(&session).await }
        });
        until("a connection waits", async || {
            lock(&b.sessions.by_name).get(&fleet.session).is_some_and(|session| session.waiting == 1)
        })
        .await;
        if let Some((lease, _)) = b.cluster_leases.lock().await.get_mut(&fleet.session) {
            // As if the lease had run out.
            lease.lease_ttl_ms = 0;
        }
        b.gossip_and_check_failover_once().await;
        assert!(fleet.vmm.started().is_empty(), "the owner may run on the other side of a split");
        assert!(!waits.is_finished());

        for host in [a, b] {
            host.cut_off.lock().unwrap().clear();
        }
        assert!(waits.await.unwrap().unwrap(), "the owner is heard again, so it is worth to connect once more");
        assert_eq!(fleet.lease(b).await.owner_host_id, a.identity().host_id);
        assert!(fleet.vmm.started().is_empty());
    }

    #[tokio::test]
    async fn a_dormant_session_of_one_of_two_hosts_stays_with_it() {
        let fleet = fleet(false, false).await;
        let [a, b] = &fleet.hosts;
        fleet.go_dormant().await;
        for (host, other) in [(a, b), (b, a)] {
            *host.cut_off.lock().unwrap() = [other.identity().host_id].into();
        }
        if let Some((lease, _)) = b.cluster_leases.lock().await.get_mut(&fleet.session) {
            // As if the lease had run out.
            lease.lease_ttl_ms = 0;
        }
        b.gossip_and_check_failover_once().await;
        assert_eq!(fleet.lease(b).await.owner_host_id, a.identity().host_id);

        assert_eq!(ask(fleet.addresses[0]).await.unwrap(), "question");
        assert_eq!(fleet.vmm.started(), ["a"], "it does not need the other host");
    }

    #[tokio::test]
    async fn a_session_in_use_does_not_go_dormant() {
        let fleet = fleet(false, false).await;
        let [a, _] = &fleet.hosts;
        // The disk is missing, so another host could not start the session.
        let disk = a.config.state_dir.join("disks").join(format!("{}.ext4", fleet.session));
        let moved = disk.with_extension("away");
        std::fs::rename(&disk, &moved).unwrap();
        until("no client is left", async || {
            matches!(a.vm_dormant(&fleet.session).await, Err(FabricError::NotFound(_)))
        })
        .await;
        std::fs::rename(&moved, &disk).unwrap();

        let carried = || lock(&a.sessions.by_name).get(&fleet.session).map_or(0, |session| session.carried);
        // The host that runs the session has to know of a client that came to another host too.
        for address in fleet.addresses {
            until("no client is left", async || carried() == 0).await;
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(b"question").await.unwrap();
            until("the connection is there", async || carried() == 1).await;
            let refused = a.vm_dormant(&fleet.session).await;
            assert!(matches!(&refused, Err(FabricError::InvalidState(why)) if why.contains("open connections")), "{refused:?}");
            client.shutdown().await.unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).await.unwrap();
            assert_eq!(answer, "question");
        }
        assert!(fleet.vmm.started().is_empty());
    }

    #[tokio::test]
    async fn a_dormant_session_is_stopped_for_good_from_any_host() {
        let fleet = fleet(false, false).await;
        fleet.go_dormant().await;
        let [a, b] = &fleet.hosts;
        let stop = DaemonControlReq::VmStop { vm_id_hex: fleet.session.clone() };
        assert_eq!(control(b, &stop).await, DaemonControlResp::Ack);
        for host in [a, b] {
            assert!(fleet.lease(host).await.is_revoked());
        }
        assert!(a.load_persistent_vm_records().is_empty());
        b.take_vm_lease(&fleet.session).await.expect("a microVM with this name can start on any host");
        assert!(!is_answered(fleet.addresses[0]).await);
        assert!(fleet.vmm.started().is_empty());
    }

    #[tokio::test]
    async fn only_so_many_connections_wait_for_a_session() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = Arc::new(Sessions::open(dir.path(), Arc::new(WithHostKernel)).unwrap());
        let mut waiting: Vec<_> = (0..MAX_WAITING).map(|_| sessions.queue("web").unwrap()).collect();
        assert!(matches!(sessions.queue("web"), Err(FabricError::Denied(_))));
        drop(sessions.queue("db").unwrap());
        waiting.pop();
        waiting.push(sessions.queue("web").unwrap());
        drop(waiting);
        assert!(lock(&sessions.by_name).is_empty());
    }
}
