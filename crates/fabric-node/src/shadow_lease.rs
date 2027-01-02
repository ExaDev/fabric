//! The lease that the primary of a `shadow_live` session holds while a majority of its voters acknowledges its renewals, and what stops the VM when the lease runs out.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::shadow_timing::{SHADOW_RECOVERY_LIMIT_MS, ShadowTiming};
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::cloud_hypervisor::ChApiClient;
use fabric_vmm::core_vmm::driver::call_worker;
use fabric_vmm::core_vmm::protocol::{CoreVmmWorkerReq, CoreVmmWorkerResp};
use tokio::sync::{Mutex, Notify};

use crate::packet_hold::PacketHold;
use crate::shadow_votes::majority;
use crate::stop_signal::StopSignal;

/// The longest lease that a voter grants. All hosts of a fabric use the same thresholds, so no host can ask another to wait for less.
const T_MAX_SHADOW_MS: u64 = 800;

/// Half of what the longest lease leaves of the recovery limit. It absorbs the skew between hosts, and the shadow starts within the other half.
const EPSILON_MS: u64 = (SHADOW_RECOVERY_LIMIT_MS - T_MAX_SHADOW_MS) / 2;

/// The thresholds of every `shadow_live` session.
pub(crate) static TIMING: LazyLock<ShadowTiming> =
    LazyLock::new(|| ShadowTiming::derive(T_MAX_SHADOW_MS, EPSILON_MS).expect("the constants keep the thresholds apart"));

/// The first epoch after which the shadow can take over. The one before copies the whole VM, which takes too long to hold back what the VM sends meanwhile.
pub(crate) const FIRST_HELD_EPOCH: u64 = 2;

/// The time between two renewals.
pub(crate) fn renewal_interval() -> Duration {
    Duration::from_millis(TIMING.renewal_interval_ms)
}

/// A point of the boot clock that only moves forward. It is read and moved without a lock.
#[derive(Debug, Default)]
pub(crate) struct Stamp(AtomicU64);

impl Stamp {
    pub(crate) fn at(time: BootTime) -> Self {
        Self(AtomicU64::new(time.as_millis()))
    }

    /// Move to `time`, unless this is already past it.
    pub(crate) fn advance(&self, time: BootTime) {
        self.0.fetch_max(time.as_millis(), Ordering::AcqRel);
    }

    pub(crate) fn get(&self) -> BootTime {
        BootTime::from_millis(self.0.load(Ordering::Acquire))
    }
}

/// What stops and starts the processors of a VM.
#[async_trait]
pub(crate) trait VmPower: Send + Sync {
    /// Have the VM run, or not. It is no error if it does that already.
    async fn set_running(&self, run: bool) -> FabricResult<()>;
}

#[async_trait]
impl VmPower for ChApiClient {
    async fn set_running(&self, run: bool) -> FabricResult<()> {
        let set = if run { self.vm_resume().await } else { self.vm_pause().await };
        let Err(refused) = set else { return Ok(()) };
        // The VMM refuses to stop a VM that is stopped, as a snapshot leaves it, and to start one that runs.
        let wanted = if run { "Running" } else { "Paused" };
        match self.vm_info().await {
            Ok(info) if info["state"] == wanted => Ok(()),
            Ok(_) | Err(_) => Err(refused),
        }
    }
}

/// A VM of `core.vmm`, by the control socket of its worker.
pub(crate) struct WorkerPower(pub(crate) PathBuf);

#[async_trait]
impl VmPower for WorkerPower {
    async fn set_running(&self, run: bool) -> FabricResult<()> {
        let socket = self.0.clone();
        let req = if run { CoreVmmWorkerReq::Resume } else { CoreVmmWorkerReq::Pause };
        let answer = tokio::task::spawn_blocking(move || call_worker(&socket, &req))
            .await
            .map_err(|e| FabricError::Transport(format!("join worker call: {e}")))??;
        match answer {
            CoreVmmWorkerResp::Ack => Ok(()),
            CoreVmmWorkerResp::Error(e) => Err(FabricError::Transport(e)),
            other => Err(FabricError::InvalidState(format!("unexpected answer: {other:?}"))),
        }
    }
}

/// Shows that a snapshot is being taken and has the VM stopped, which [`PrimaryLease::with_vm_stopped`] alone can say. What asks for it cannot run after the VM goes on.
pub(crate) struct VmStopped(());

#[cfg(test)]
impl VmStopped {
    /// For a test that has no VM.
    pub(crate) fn for_test() -> Self {
        Self(())
    }
}

/// The lease of one session at its primary.
pub(crate) struct PrimaryLease {
    pub vm_name: String,
    pub mig_id: String,
    pub shadow_host: HostId,
    pub writable_layer2: bool,
    /// When this host sent the newest renewal that each other voter acknowledged.
    acknowledged: BTreeMap<HostId, Stamp>,
    /// The last epoch that the shadow has. A voter promotes nobody before it hears of one, and until then the VM runs without the lease.
    committed_epoch: AtomicU64,
    fencing_token: AtomicU64,
    vm: Arc<dyn VmPower>,
    /// What the VM sends, which leaves only with an epoch that the shadow has.
    output: Arc<PacketHold>,
    /// Whether the VM was stopped here. Whoever stops or starts its processors holds this.
    stopped: Mutex<bool>,
    renewed: Notify,
    /// The session is over, and nothing renews the lease any more.
    over: StopSignal,
    /// A majority of the voters ended the session, so no shadow is ever promoted and the VM runs without the lease.
    released: AtomicBool,
    /// The shadow runs, so this VM never may again.
    superseded: StopSignal,
}

impl PrimaryLease {
    /// The lease of session `mig_id`, which each of `voters`, the hosts besides this one, has to be asked for.
    pub(crate) fn new(
        (vm_name, mig_id): (&str, &str),
        shadow_host: HostId,
        voters: impl IntoIterator<Item = HostId>,
        writable_layer2: bool,
        vm: Arc<dyn VmPower>,
        output: Arc<PacketHold>,
    ) -> Self {
        Self {
            vm_name: vm_name.to_owned(),
            mig_id: mig_id.to_owned(),
            shadow_host,
            writable_layer2,
            acknowledged: voters.into_iter().map(|voter| (voter, Stamp::default())).collect(),
            committed_epoch: AtomicU64::new(0),
            fencing_token: AtomicU64::new(1),
            vm,
            output,
            stopped: Mutex::new(false),
            renewed: Notify::new(),
            over: StopSignal::default(),
            released: AtomicBool::new(false),
            superseded: StopSignal::default(),
        }
    }

    pub(crate) fn committed_epoch(&self) -> u64 {
        self.committed_epoch.load(Ordering::Acquire)
    }

    pub(crate) fn fencing_token(&self) -> u64 {
        self.fencing_token.load(Ordering::Acquire)
    }

    /// The shadow has `epoch`. From [`FIRST_HELD_EPOCH`] on it can take over.
    pub(crate) fn commit(&self, epoch: u64, fencing_token: u64) {
        self.fencing_token.fetch_max(fencing_token, Ordering::AcqRel);
        if epoch >= FIRST_HELD_EPOCH {
            self.committed_epoch.fetch_max(epoch, Ordering::AcqRel);
            self.output.output().commit_epoch_ack(epoch);
        }
    }

    /// How many pieces of what the VM sent wait for an epoch.
    pub(crate) fn held_output(&self) -> u64 {
        self.output.output().held()
    }

    /// `voter` granted the renewal that this host sent at `sent`.
    pub(crate) fn acknowledge(&self, voter: HostId, sent: BootTime) {
        if let Some(stamp) = self.acknowledged.get(&voter) {
            stamp.advance(sent);
            self.renewed.notify_waiters();
        }
    }

    /// When this host sent the newest renewal that, with this host, a majority of the voters has acknowledged. Every majority that could promote the shadow has a voter that granted this one or a later one.
    fn anchor(&self) -> BootTime {
        let mut sent: Vec<BootTime> = self.acknowledged.values().map(Stamp::get).collect();
        sent.sort_unstable_by(|a, b| b.cmp(a));
        let others = majority(sent.len() + 1) - 1;
        sent[others - 1]
    }

    /// Whether this host has no lease at `now`, although the VM needs one.
    pub(crate) fn is_fenced(&self, now: BootTime) -> bool {
        if self.superseded.is_stopped() {
            return true;
        }
        !self.released.load(Ordering::Acquire)
            && self.committed_epoch() > 0
            && TIMING.primary_is_fenced(self.anchor(), now)
    }

    /// Wait until a majority has acknowledged a renewal.
    ///
    /// # Errors
    ///
    /// `Denied` when that takes longer than `limit`.
    pub(crate) async fn first_majority(&self, limit: Duration) -> FabricResult<()> {
        let granted = async {
            loop {
                let renewed = self.renewed.notified();
                tokio::pin!(renewed);
                renewed.as_mut().enable();
                if !TIMING.primary_is_fenced(self.anchor(), BootTime::now()) {
                    return;
                }
                renewed.await;
            }
        };
        tokio::time::timeout(limit, granted)
            .await
            .map_err(|_| FabricError::Denied(format!("no majority of the voters grants a lease of '{}'", self.vm_name)))
    }

    /// Take the snapshot of `epoch` with `snapshot`, which first stops the VM and then reads what has to fit its state, and start the VM again unless its lease has run out. A VM that is stopped already has nothing new, so this first waits until it runs.
    ///
    /// # Errors
    ///
    /// Those of `snapshot`, those of starting the VM, and `InvalidState` when the session ends first.
    pub(crate) async fn with_vm_stopped<T>(&self, epoch: u64, snapshot: impl AsyncFnOnce(VmStopped) -> FabricResult<T>) -> FabricResult<T> {
        let mut stopped = loop {
            if self.over.is_stopped() {
                return Err(FabricError::InvalidState("shadow session cancelled".into()));
            }
            let stopped = self.stopped.lock().await;
            if !*stopped && !self.is_fenced(BootTime::now()) {
                break stopped;
            }
            drop(stopped);
            tokio::select! {
                () = self.over.notified() => {}
                () = tokio::time::sleep(renewal_interval()) => {}
            }
        };
        // Held to be stopped until it is known to run, so that a caller which goes away in between leaves the rest to `keep_fenced`.
        *stopped = true;
        let mut taken = snapshot(VmStopped(())).await;
        if taken.is_ok() && epoch >= FIRST_HELD_EPOCH {
            let mark = self.output.output().seal(epoch);
            if let Err(e) = self.output.plug(mark).await {
                taken = Err(e);
            }
        }
        let run = !self.is_fenced(BootTime::now());
        let set = self.vm.set_running(run).await;
        match (taken, set) {
            (Ok(taken), Ok(())) => {
                *stopped = !run;
                Ok(taken)
            }
            // The snapshot stopped the VM, and `keep_fenced` starts it when it can.
            (Ok(_), Err(e)) => Err(e),
            (Err(e), set) => {
                // The snapshot may have failed before it stopped the VM. One that must not run is stopped by `keep_fenced`.
                *stopped = !run && set.is_ok();
                Err(e)
            }
        }
    }

    /// Stop the VM whenever its lease has run out and start it when the lease is back, until the session is over.
    ///
    /// The lease is looked at again after one renewal interval at the latest, because timers stand still while the host sleeps and the boot clock does not.
    pub(crate) async fn keep_fenced(&self) {
        while !self.over.is_stopped() {
            self.apply().await;
            let now = BootTime::now();
            let left = self.anchor().saturating_add_ms(TIMING.t_fence_primary_ms).saturating_sub_ms(now);
            let wait = match left {
                0 => TIMING.renewal_interval_ms,
                left => left.min(TIMING.renewal_interval_ms),
            };
            tokio::select! {
                () = self.over.notified() => {}
                () = self.superseded.notified(), if !self.superseded.is_stopped() => {}
                () = tokio::time::sleep(Duration::from_millis(wait)) => {}
            }
        }
        self.apply().await;
    }

    /// Have the VM run or not, as its lease says.
    async fn apply(&self) {
        let mut stopped = self.stopped.lock().await;
        let fenced = self.is_fenced(BootTime::now());
        if fenced == *stopped {
            return;
        }
        match self.vm.set_running(!fenced).await {
            Ok(()) => {
                *stopped = fenced;
                let does = if fenced { "is stopped, because it has lost its lease" } else { "runs again" };
                eprintln!("fabricd: '{}' {does}", self.vm_name);
            }
            // Tried again after one renewal interval.
            Err(e) => eprintln!("fabricd: set the processors of '{}' to {}: {e}", self.vm_name, !fenced),
        }
    }

    /// The voters ended the session. A VM that was stopped for the lease runs again before this returns, so it does not start later against someone who stops it next.
    pub(crate) async fn release(&self) {
        self.released.store(true, Ordering::Release);
        self.output.output().release();
        self.over.stop();
        self.apply().await;
    }

    /// Stop the renewals. A VM that is stopped stays so, because its shadow may take over.
    pub(crate) fn end(&self) {
        self.over.stop();
    }

    pub(crate) fn is_over(&self) -> bool {
        self.over.is_stopped()
    }

    /// The shadow runs now, so what this VM has sent since the last epoch of the shadow never leaves.
    pub(crate) fn supersede(&self) {
        self.output.output().drop_held();
        self.superseded.stop();
    }

    /// Wait for the end of the session, and tell whether the shadow has taken over.
    pub(crate) async fn finished(&self) -> bool {
        tokio::select! {
            biased;
            () = self.superseded.notified() => true,
            () = self.over.notified() => false,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex as StdMutex;

    use super::*;

    /// A VM that records when it was stopped (`false`) and started (`true`).
    #[derive(Default)]
    pub(crate) struct RecordedPower(pub(crate) StdMutex<Vec<bool>>);

    impl RecordedPower {
        pub(crate) fn seen(&self) -> Vec<bool> {
            self.0.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl VmPower for RecordedPower {
        async fn set_running(&self, run: bool) -> FabricResult<()> {
            self.0.lock().unwrap().push(run);
            Ok(())
        }
    }

    const VOTERS: [HostId; 4] = [HostId([2; 32]), HostId([3; 32]), HostId([4; 32]), HostId([5; 32])];

    fn lease(others: usize) -> (Arc<RecordedPower>, PrimaryLease) {
        let vm = Arc::new(RecordedPower::default());
        let lease = PrimaryLease::new(("app", "m"), VOTERS[0], VOTERS[..others].iter().copied(), false, vm.clone(), Arc::default());
        (vm, lease)
    }

    fn ms_ago(ms: u64) -> BootTime {
        BootTime::from_millis(BootTime::now().as_millis().saturating_sub(ms))
    }

    #[test]
    fn a_stamp_never_goes_back() {
        let stamp = Stamp::at(BootTime::from_millis(10));
        stamp.advance(BootTime::from_millis(7));
        assert_eq!(stamp.get(), BootTime::from_millis(10));
        stamp.advance(BootTime::from_millis(12));
        assert_eq!(stamp.get(), BootTime::from_millis(12));
    }

    #[test]
    fn the_lease_counts_from_the_renewal_that_a_majority_acknowledged() {
        // Of the voters besides the primary, so many make a majority with it.
        for (others, needed) in [(2, 1), (3, 2), (4, 2)] {
            let (_, lease) = lease(others);
            for (position, voter) in VOTERS[..others].iter().enumerate() {
                lease.acknowledge(*voter, BootTime::from_millis(100 * (position as u64 + 1)));
            }
            let expected = 100 * (others - needed + 1) as u64;
            assert_eq!(lease.anchor(), BootTime::from_millis(expected), "{others} other voters");
        }
    }

    #[test]
    fn an_acknowledgement_of_an_older_renewal_or_of_a_stranger_extends_nothing() {
        let (_, lease) = lease(2);
        lease.acknowledge(VOTERS[0], BootTime::from_millis(500));
        lease.acknowledge(VOTERS[0], BootTime::from_millis(400));
        lease.acknowledge(VOTERS[3], BootTime::from_millis(900));
        assert_eq!(lease.anchor(), BootTime::from_millis(500));
    }

    #[tokio::test]
    async fn a_primary_is_fenced_at_its_threshold_once_its_shadow_can_take_over() {
        let (_, lease) = lease(2);
        let sent = BootTime::from_millis(1_000);
        lease.acknowledge(VOTERS[1], sent);
        let deadline = sent.saturating_add_ms(TIMING.t_fence_primary_ms);
        assert!(!lease.is_fenced(deadline), "the shadow has nothing to start from yet");
        lease.commit(FIRST_HELD_EPOCH, 1);
        assert!(!lease.is_fenced(BootTime::from_millis(deadline.as_millis() - 1)));
        assert!(lease.is_fenced(deadline));
        lease.release().await;
        assert!(!lease.is_fenced(deadline));
        lease.supersede();
        assert!(lease.is_fenced(sent));
    }

    #[tokio::test]
    async fn the_vm_stops_without_a_lease_and_starts_only_for_a_new_majority() {
        let (vm, lease) = lease(4);
        let fresh = || lease.acknowledge(VOTERS[0], BootTime::now());
        lease.acknowledge(VOTERS[1], ms_ago(TIMING.t_fence_primary_ms));
        fresh();
        lease.commit(FIRST_HELD_EPOCH, 1);
        lease.apply().await;
        lease.apply().await;
        assert_eq!(vm.seen(), [false], "one voter besides the primary is no majority of five");
        fresh();
        lease.apply().await;
        assert_eq!(vm.seen(), [false]);
        lease.acknowledge(VOTERS[1], BootTime::now());
        lease.apply().await;
        assert_eq!(vm.seen(), [false, true]);
    }

    #[tokio::test]
    async fn a_snapshot_does_not_start_a_vm_that_lost_its_lease_meanwhile() {
        let (vm, lease) = lease(2);
        lease.acknowledge(VOTERS[0], BootTime::now());
        lease.with_vm_stopped(1, async |_| Ok(())).await.unwrap();
        assert_eq!(vm.seen(), [true]);
        lease
            .with_vm_stopped(1, async |_| {
                // The renewals stop, and the shadow gets its first epoch.
                lease.supersede();
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(vm.seen(), [true, false]);
        lease.apply().await;
        assert_eq!(vm.seen(), [true, false]);
        lease.end();
        assert!(lease.with_vm_stopped(1, async |_| Ok(())).await.is_err());
    }

    #[tokio::test]
    async fn output_is_held_from_the_snapshot_before_which_the_shadow_can_take_over() {
        let (_, lease) = lease(2);
        lease.acknowledge(VOTERS[0], BootTime::now());
        let passes = async || tokio::time::timeout(Duration::ZERO, lease.output.output().pass()).await.is_ok();
        lease.with_vm_stopped(1, async |_| Ok(())).await.unwrap();
        assert!(passes().await, "the full copy takes a while");
        lease.commit(1, 1);
        assert_eq!(lease.committed_epoch(), 0, "the shadow does not have what has left since");
        lease
            .with_vm_stopped(FIRST_HELD_EPOCH, async |_| {
                assert!(passes().await);
                Ok(())
            })
            .await
            .unwrap();
        assert!(!passes().await);
        let failed = lease.with_vm_stopped(3, async |_| FabricResult::<()>::Err(FabricError::Transport("no snapshot".into())));
        failed.await.unwrap_err();
        assert_eq!(lease.output.output().held(), 0);
        lease.release().await;
        assert!(passes().await);
    }

    #[tokio::test]
    async fn only_a_session_that_its_voters_ended_starts_a_stopped_vm() {
        for released in [true, false] {
            let (vm, lease) = lease(2);
            lease.commit(FIRST_HELD_EPOCH, 1);
            lease.apply().await;
            if released { lease.release().await } else { lease.end() }
            let expected: &[bool] = if released { &[false, true] } else { &[false] };
            assert_eq!(vm.seen(), expected);
            lease.keep_fenced().await;
            assert_eq!(vm.seen(), expected, "whoever stopped the VM since then is not undone");
            assert!(!lease.finished().await);
        }
    }

    #[tokio::test]
    async fn a_session_starts_only_with_a_majority() {
        let (_, lease) = lease(4);
        lease.acknowledge(VOTERS[0], BootTime::now());
        lease.first_majority(Duration::from_millis(1)).await.unwrap_err();
        lease.acknowledge(VOTERS[1], BootTime::now());
        lease.first_majority(Duration::from_secs(60)).await.unwrap();
    }
}

#[cfg(all(test, unix))]
mod vmm_tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    use super::*;

    /// A VMM that answers as cloud-hypervisor does. It never changes the state of its VM if `stuck`.
    async fn serve_vmm(listener: UnixListener, stuck: bool) {
        let mut runs = true;
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            let (status, body) = if request.contains("vm.info") {
                ("200 OK", if runs { r#"{"state":"Running"}"# } else { r#"{"state":"Paused"}"# })
            } else {
                let run = request.contains("vm.resume");
                if stuck || run == runs {
                    ("500 Internal Server Error", r#"["Invalid transition"]"#)
                } else {
                    runs = run;
                    ("200 OK", "{}")
                }
            };
            let answer = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_vm_that_is_as_it_should_be_is_no_error() {
        let dir = tempfile::tempdir().unwrap();
        let vmm = |name: &str, stuck| {
            let socket = dir.path().join(name);
            tokio::spawn(serve_vmm(UnixListener::bind(&socket).unwrap(), stuck));
            ChApiClient::new(socket)
        };
        let vm = vmm("vmm.sock", false);
        for run in [true, false, false, true, true] {
            vm.set_running(run).await.unwrap();
            assert_eq!(vm.vm_info().await.unwrap()["state"], if run { "Running" } else { "Paused" });
        }
        let stuck = vmm("stuck.sock", true);
        stuck.set_running(true).await.unwrap();
        stuck.set_running(false).await.unwrap_err();
    }
}
