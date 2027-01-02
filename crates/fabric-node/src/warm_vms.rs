//! The microVMs in which this host runs the commands of its peers. `remexec` decides when one starts, moves to another snapshot or stops, and this module does it.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, GuestExecId};
use fabric_schema::lease::Digest32;
use fabric_traits::{ExecSpec, FabricError, FabricResult};
use remexec::fleet::HostLoad;
use remexec::peer::{ExecOutput, RootfsSnapshot};
use remexec::warm::{WarmExec, WarmPool, WarmVmHost};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::daemon::{
    ExecBinaryOutcome, ExecBinaryPayload, ExecRunPayload, FabricDaemon, RemoteExecOutcome, hex_encode,
};
use crate::daemon_m19::clone_disk_cow_or_copy;
use crate::offload::{X86_WARM_KEY, exec_spec, warm_vm_name};
use crate::workspace::WorkspaceBundleManifest;

/// Name in the workspace of a binary that a peer sent, while it runs.
const BINARY_NAME: &str = ".fabric-binfmt-exec";

/// The snapshot of an image, which never has another one.
const OF_IMAGE: RootfsSnapshot = RootfsSnapshot { digest: Digest32([0; 32]), epoch: 0 };

/// Where the root filesystem of a warm microVM comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WarmRoot {
    /// The durable disk of the microVM that has this name on another host.
    Disk(String),
    /// An image with programs for `x86_64`.
    Image(PathBuf),
}

impl WarmRoot {
    fn vm_name(&self) -> String {
        warm_vm_name(match self {
            Self::Disk(vm_name) => vm_name,
            Self::Image(_) => X86_WARM_KEY,
        })
    }

    /// The session under which the pool keeps the microVM.
    fn session(&self) -> [u8; 16] {
        let mut hasher = blake3::Hasher::new_derive_key("fabricd warm microVM session v1");
        match self {
            Self::Disk(vm_name) => hasher.update(b"disk").update(vm_name.as_bytes()),
            Self::Image(_) => hasher.update(b"image"),
        };
        let mut session = [0; 16];
        hasher.finalize_xof().fill(&mut session);
        session
    }
}

/// A microVM to start.
#[derive(Debug)]
pub(crate) struct WarmBoot {
    pub(crate) name: String,
    pub(crate) disk: PathBuf,
    pub(crate) workspace: PathBuf,
}

/// Starts the microVMs of the pool.
#[async_trait]
pub(crate) trait StartWarmVm: std::fmt::Debug + Send + Sync {
    /// Start `boot` on `daemon`, wait until its guest agent answers, and return its id. After an error nothing of it is left but the files that `boot` names.
    async fn start(&self, daemon: &FabricDaemon, boot: &WarmBoot) -> FabricResult<String>;
}

/// Starts them with the kernel and the initrd of the host.
#[derive(Debug)]
pub(crate) struct WithHostKernel;

#[async_trait]
impl StartWarmVm for WithHostKernel {
    async fn start(&self, daemon: &FabricDaemon, boot: &WarmBoot) -> FabricResult<String> {
        const PINGS: u32 = 80;
        const PING_INTERVAL: Duration = Duration::from_millis(250);

        let caps = &daemon.host_caps;
        let (Some(kernel), Some(initrd)) = (&caps.default_kernel, &caps.default_initrd) else {
            return Err(FabricError::Unsupported("it has no kernel or no initrd".into()));
        };
        let vcpus = (caps.cpu_cores / 2).clamp(2, 16);
        let memory = (crate::workspace::probe_mem_free_bytes() / 4).clamp(1 << 30, 16 << 30);
        let info = daemon
            .vm_boot_interactive(
                kernel.clone(),
                Some(initrd.clone()),
                "quiet".to_string(),
                vcpus,
                memory,
                None,
                Some(boot.workspace.display().to_string()),
                Some(boot.name.clone()),
                false,
                Some(boot.name.clone()),
                Some(boot.disk.display().to_string()),
                false,
                false,
                false,
                None,
            )
            .await?;
        for _ in 0..PINGS {
            if daemon.vm_ping_local(&info.vm_id_hex).await.is_ok() {
                return Ok(info.vm_id_hex);
            }
            tokio::time::sleep(PING_INTERVAL).await;
        }
        daemon.stop_local_vm_internal(&info.vm_id_hex, false).await?;
        let waited = PING_INTERVAL * PINGS;
        Err(FabricError::Transport(format!("its guest agent did not answer within {waited:?}")))
    }
}

/// One microVM of the pool. A copy of it is the same microVM.
#[derive(Debug, Clone)]
pub(crate) struct WarmVm {
    root: WarmRoot,
    /// Held while the microVM changes, so that nobody sees one that is half there.
    running: Arc<AsyncMutex<Running>>,
}

#[derive(Debug)]
struct Running {
    vm_id_hex: String,
    /// What its commands see.
    rootfs: RootfsSnapshot,
}

/// The microVMs of this host, as the pool of `remexec` uses them.
#[derive(Debug)]
pub(crate) struct WarmVms(Arc<Host>);

#[derive(Debug)]
struct Host {
    daemon: FabricDaemon,
    starter: Arc<dyn StartWarmVm>,
    /// The pool names a microVM only by its session.
    roots: Mutex<BTreeMap<[u8; 16], WarmRoot>>,
}

/// A microVM that has started, and is stopped again unless the pool takes it.
struct Unclaimed {
    host: Arc<Host>,
    vm: WarmVm,
    claimed: bool,
    /// Another microVM of the same name cannot start before this one is gone.
    boot_lock: Option<OwnedMutexGuard<()>>,
}

impl Unclaimed {
    fn claim(mut self) -> WarmVm {
        self.claimed = true;
        self.vm.clone()
    }
}

impl Drop for Unclaimed {
    fn drop(&mut self) {
        if self.claimed {
            return;
        }
        let (host, vm, boot_lock) = (Arc::clone(&self.host), self.vm.clone(), self.boot_lock.take());
        // Without a runtime the daemon has ended, and has stopped its microVMs.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        runtime.spawn(async move {
            let vm_id_hex = &vm.running.lock().await.vm_id_hex;
            if let Err(e) = host.stop(&vm.root, vm_id_hex).await {
                eprintln!("fabricd: stop a warm microVM that nobody waits for: {e}");
            }
            drop(boot_lock);
        });
    }
}

fn has_ended(e: tokio::task::JoinError) -> FabricError {
    FabricError::Transport(format!("the change of a warm microVM ended early: {e}"))
}

impl WarmVms {
    pub(crate) fn new(daemon: FabricDaemon, starter: Arc<dyn StartWarmVm>) -> Self {
        Self(Arc::new(Host { daemon, starter, roots: Mutex::default() }))
    }

    /// The session of the microVM with `root`, for the pool.
    fn session_of(&self, root: &WarmRoot) -> [u8; 16] {
        let session = root.session();
        let mut roots = self.0.roots.lock().unwrap_or_else(PoisonError::into_inner);
        roots.insert(session, root.clone());
        session
    }

    /// The latest snapshot of `root` that the store has.
    async fn latest(&self, root: &WarmRoot) -> FabricResult<RootfsSnapshot> {
        let _boot = self.0.daemon.warm_peer_boot_lock.lock().await;
        self.0.source(root, None).await.map(|(_, rootfs)| rootfs)
    }
}

impl Host {
    /// A disk with `root` and the snapshot that is on it, which is `needed` or a later one. The disk keeps this content for as long as the caller holds `warm_peer_boot_lock`.
    async fn source(
        &self,
        root: &WarmRoot,
        needed: Option<RootfsSnapshot>,
    ) -> FabricResult<(PathBuf, RootfsSnapshot)> {
        let vm_name = match root {
            WarmRoot::Image(path) => return Ok((path.clone(), OF_IMAGE)),
            WarmRoot::Disk(vm_name) => vm_name,
        };
        let is_it = |name: &Option<String>| name.as_ref() == Some(vm_name);
        if self.daemon.vms.lock().await.values().any(|vm| is_it(&vm.info.vm_name)) {
            // The copy of the store would be written over the disk that this microVM has open.
            return Err(FabricError::Unsupported(format!("'{vm_name}' itself runs on this host")));
        }
        self.daemon.reconstruct_durable_disk(vm_name).await?;
        let Some(stored) = self.daemon.disk_store.get_root(vm_name)? else {
            return Err(FabricError::NotFound("the store has no root filesystem of it".into()));
        };
        let stored = RootfsSnapshot { digest: stored.digest()?, epoch: stored.epoch };
        // The session may have written since, and a command may see that.
        if needed.is_some_and(|needed| stored != needed && stored.epoch <= needed.epoch) {
            return Err(FabricError::NotFound(format!(
                "the store has epoch {} of its root filesystem and not {needed:?}",
                stored.epoch
            )));
        }
        Ok((self.disk_of(vm_name), stored))
    }

    fn disk_of(&self, vm_name: &str) -> PathBuf {
        self.daemon.config.state_dir.join("disks").join(format!("{vm_name}.ext4"))
    }

    /// Start a microVM with `needed` or a later snapshot of `root`. The caller holds `warm_peer_boot_lock`.
    async fn start(&self, root: &WarmRoot, needed: RootfsSnapshot) -> FabricResult<Running> {
        let (source, rootfs) = self.source(root, Some(needed)).await?;
        let name = root.vm_name();
        let boot = WarmBoot {
            disk: self.disk_of(&name),
            workspace: self.daemon.warm_workspace(&name),
            name,
        };
        let disk = boot.disk.clone();
        tokio::task::spawn_blocking(move || clone_disk_cow_or_copy(&source, &disk))
            .await
            .map_err(has_ended)??;
        fs::create_dir_all(&boot.workspace)
            .map_err(|e| FabricError::Transport(format!("make {}: {e}", boot.workspace.display())))?;
        match self.starter.start(&self.daemon, &boot).await {
            Ok(vm_id_hex) => Ok(Running { vm_id_hex, rootfs }),
            Err(e) => {
                remove(&boot.disk)?;
                Err(e)
            }
        }
    }

    /// Make `needed` or a later snapshot of `root` visible in `running`, which starts again when its guest cannot do that.
    async fn advance(
        &self,
        root: &WarmRoot,
        running: &mut Running,
        needed: RootfsSnapshot,
    ) -> FabricResult<u64> {
        let _boot = self.daemon.warm_peer_boot_lock.lock().await;
        let (source, rootfs) = self.source(root, Some(needed)).await?;
        match self.daemon.advance_warm_rootfs(&running.vm_id_hex, &source, rootfs).await {
            Ok(()) => running.rootfs = rootfs,
            // The kernel of the guest may be older than the barrier, and the guest may see either snapshot now.
            Err(e) => {
                eprintln!("fabricd: restart the microVM {}: {e}", root.vm_name());
                self.stop(root, &running.vm_id_hex).await?;
                *running = self.start(root, needed).await?;
            }
        }
        Ok(running.rootfs.epoch)
    }

    async fn stop(&self, root: &WarmRoot, vm_id_hex: &str) -> FabricResult<()> {
        match self.daemon.stop_local_vm_internal(vm_id_hex, false).await {
            Ok(()) | Err(FabricError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        self.daemon.rootfs_images.lock().await.remove(vm_id_hex);
        remove(&self.disk_of(&root.vm_name()))
    }
}

fn remove(disk: &Path) -> FabricResult<()> {
    match fs::remove_file(disk) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(FabricError::Transport(format!("remove {}: {e}", disk.display())))
        }
        _ => Ok(()),
    }
}

/// What changes a microVM runs in a task of its own, so that it also ends when nobody waits for it any more.
#[async_trait]
impl WarmVmHost for WarmVms {
    type Vm = WarmVm;

    async fn boot(&self, session: [u8; 16], rootfs: &RootfsSnapshot) -> FabricResult<WarmVm> {
        let (host, needed) = (Arc::clone(&self.0), *rootfs);
        let root = host.roots.lock().unwrap_or_else(PoisonError::into_inner).get(&session).cloned();
        let root = root.ok_or_else(|| {
            FabricError::NotFound(format!("no root filesystem for the session {}", hex_encode(&session)))
        })?;
        let started = tokio::spawn(async move {
            let boot_lock = Arc::clone(&host.daemon.warm_peer_boot_lock).lock_owned().await;
            let running = host.start(&root, needed).await?;
            let vm = WarmVm { root, running: Arc::new(AsyncMutex::new(running)) };
            Ok(Unclaimed { host, vm, claimed: false, boot_lock: Some(boot_lock) })
        });
        started.await.map_err(has_ended)?.map(Unclaimed::claim)
    }

    async fn is_running(&self, vm: &WarmVm) -> bool {
        let running = vm.running.lock().await;
        self.0.daemon.vms.lock().await.contains_key(&running.vm_id_hex)
    }

    /// A guest that cannot get the snapshot starts again with it, and any other command in it ends without a result.
    async fn advance(&self, vm: &WarmVm, rootfs: &RootfsSnapshot) -> FabricResult<u64> {
        let mut running = Arc::clone(&vm.running).lock_owned().await;
        let (sees, needed) = (running.rootfs, *rootfs);
        if sees == needed || sees.epoch > needed.epoch {
            return Ok(sees.epoch);
        }
        let (host, root) = (Arc::clone(&self.0), vm.root.clone());
        let advanced = tokio::spawn(async move { host.advance(&root, &mut running, needed).await });
        advanced.await.map_err(has_ended)?
    }

    /// Never fails with `Unsupported`, because the command may have run.
    async fn call(&self, vm: &WarmVm, request: GuestAgentReq) -> FabricResult<GuestAgentResp> {
        let vm_id_hex = vm.running.lock().await.vm_id_hex.clone();
        #[cfg(unix)]
        let answer = self.0.daemon.send_guest_agent_rpc(&vm_id_hex, &request).await;
        #[cfg(not(unix))]
        let answer = Err(FabricError::Unsupported(format!(
            "ask {vm_id_hex} for {request:?}: guest agents require Unix"
        )));
        answer.map_err(|e| match e {
            FabricError::Unsupported(why) => FabricError::Transport(why),
            e => e,
        })
    }

    async fn stop(&self, vm: &WarmVm) -> FabricResult<()> {
        let running = Arc::clone(&vm.running).lock_owned().await;
        let (host, root) = (Arc::clone(&self.0), vm.root.clone());
        let stopped = tokio::spawn(async move { host.stop(&root, &running.vm_id_hex).await });
        stopped.await.map_err(has_ended)?
    }
}

/// A command for a warm microVM that is ready for it.
struct WarmCommand<'a> {
    root: WarmRoot,
    rootfs: RootfsSnapshot,
    spec: ExecSpec,
    stdin: Vec<u8>,
    exec_id: Option<GuestExecId>,
    workspace: Option<&'a WorkspaceBundleManifest>,
    /// Program that the peer sent, for [`BINARY_NAME`] in the workspace.
    binary: Option<&'a [u8]>,
}

impl FabricDaemon {
    /// The directory of this host that the warm microVM `name` has as its workspace.
    pub(crate) fn warm_workspace(&self, name: &str) -> PathBuf {
        self.config.state_dir.join("workspaces").join(name)
    }

    /// The pool of warm microVMs, until the daemon shuts down.
    fn warm_pool(&self) -> FabricResult<Arc<WarmPool<WarmVms>>> {
        self.warm_pool
            .upgrade()
            .ok_or_else(|| FabricError::Unsupported("this host is shutting down".into()))
    }

    /// Take the load `host` of this host into account in the pool, and the pool in what this host reports.
    pub(crate) async fn maintain_warm_vms_once(&self, pool: &WarmPool<WarmVms>, host: &HostLoad) {
        if let Err(e) = pool.adjust(host).await {
            eprintln!("fabricd: stop the idle warm microVMs: {e}");
        }
        let idle = pool.idle().await;
        self.warm_slots_ready.store(idle, std::sync::atomic::Ordering::Relaxed);
    }

    /// Run a command of a peer in a warm microVM with the root filesystem of the microVM that it names, or in the process sandbox of this host if it names none. Fails with `Unsupported` only if the command has not started.
    pub(crate) async fn execute_in_rootfs_matched_warm_peer_vm(
        &self,
        request: &ExecRunPayload,
    ) -> FabricResult<RemoteExecOutcome> {
        let Some(vm_name) = &request.source_vm_name else {
            return self.run_exec_on_host(request).await;
        };
        let pool = self.warm_pool()?;
        let root = WarmRoot::Disk(vm_name.clone());
        let ready = async {
            let rootfs = match (request.rootfs_digest, request.rootfs_epoch) {
                (Some(digest), Some(epoch)) => RootfsSnapshot { digest, epoch },
                _ => pool.host().latest(&root).await?,
            };
            pool.prepare(pool.host().session_of(&root), &rootfs).await?;
            Ok(rootfs)
        };
        let rootfs = ready.await.map_err(|e: FabricError| {
            let node = &self.identity.node_name;
            FabricError::Unsupported(format!("{node} has no warm microVM for '{vm_name}': {e}"))
        })?;
        let command = WarmCommand {
            root,
            rootfs,
            spec: exec_spec(request),
            stdin: request.stdin.clone().unwrap_or_default(),
            exec_id: request.exec_id,
            workspace: request.workspace_manifest.as_ref(),
            binary: None,
        };
        let (output, changed) = self.run_in_warm_vm(&pool, command).await?;
        Ok(RemoteExecOutcome {
            exit_code: output.exit_code,
            stdout: output.stdout,
            stderr: output.stderr,
            executed_on_host_id: self.identity.host_id,
            executed_on_node: self.identity.node_name.clone(),
            updated_workspace: changed.filter(|_| request.workspace_manifest.is_some()),
            executed_in_peer_vm: Some(true),
            rootfs_digest_hex: Some(hex_encode(&rootfs.digest.0)),
        })
    }

    /// Run a binary for `x86_64` in the warm microVM for it, or in the process sandbox of a host that has no such microVM. A binary with process state or an id runs only in the microVM.
    pub(crate) async fn execute_in_warm_x86_peer_vm(
        &self,
        request: &ExecBinaryPayload,
    ) -> FabricResult<ExecBinaryOutcome> {
        self.execute_binary_with(self.x86_root(), request).await
    }

    /// The same with the microVM of `root`, or in the sandbox if there is none.
    pub(crate) async fn execute_binary_with(
        &self,
        root: FabricResult<WarmRoot>,
        request: &ExecBinaryPayload,
    ) -> FabricResult<ExecBinaryOutcome> {
        let ready = async {
            let root = root?;
            let pool = self.warm_pool()?;
            pool.prepare(pool.host().session_of(&root), &OF_IMAGE).await?;
            Ok((root, pool))
        };
        match ready.await {
            // The binary may have started there, so no error of it may start it again.
            Ok((root, pool)) => self.run_binary_in_warm_vm(&pool, root, request).await,
            Err(_) if !request.needs_process_support() => self.run_local_exec_binary(request).await,
            Err(e @ FabricError::Unsupported(_)) => Err(e),
            Err(e) => Err(FabricError::Unsupported(format!("no warm x86_64 microVM: {e}"))),
        }
    }

    fn x86_root(&self) -> FabricResult<WarmRoot> {
        let can_boot = cfg!(all(target_os = "linux", target_arch = "x86_64"))
            && Path::new("/dev/kvm").exists();
        let image = self.host_caps.default_rootfs.as_ref().filter(|_| can_boot);
        let image = image.ok_or_else(|| {
            FabricError::Unsupported("an x86_64 microVM needs KVM on x86_64 and an image".into())
        })?;
        Ok(WarmRoot::Image(PathBuf::from(image)))
    }

    /// Run the binary of `request` in the warm microVM with `root`.
    async fn run_binary_in_warm_vm(
        &self,
        pool: &WarmPool<WarmVms>,
        root: WarmRoot,
        request: &ExecBinaryPayload,
    ) -> FabricResult<ExecBinaryOutcome> {
        let mut argv = vec![format!("/workspace/{BINARY_NAME}")];
        argv.extend(request.argv.iter().skip(1).cloned());
        let command = WarmCommand {
            root,
            rootfs: OF_IMAGE,
            spec: crate::offload::spec_of(argv, request.env.clone(), None, request.process.as_ref()),
            stdin: request.stdin.clone(),
            exec_id: request.exec_id,
            workspace: request.workspace_manifest.as_ref(),
            binary: Some(&request.binary_bytes),
        };
        let (output, updated_workspace) = self.run_in_warm_vm(pool, command).await?;
        Ok(ExecBinaryOutcome {
            exit_code: output.exit_code,
            stdout: output.stdout,
            stderr: output.stderr,
            executed_on_node: self.identity.node_name.clone(),
            updated_workspace,
        })
    }

    /// Run `command`, and return its output and the workspace if it changed it. After an error other than `Unsupported` the command may have run.
    async fn run_in_warm_vm(
        &self,
        pool: &WarmPool<WarmVms>,
        command: WarmCommand<'_>,
    ) -> FabricResult<(ExecOutput, Option<WorkspaceBundleManifest>)> {
        let WarmCommand { root, rootfs, spec, stdin, exec_id, workspace, binary } = command;
        let name = root.vm_name();
        let dir = self.warm_workspace(&name);
        let lent = self.lend_workspace_to_warm_vm(&name, workspace, &spec).await?;
        let path = dir.join(BINARY_NAME);
        if let Some(binary) = binary {
            write_program(&path, binary)
                .map_err(|e| FabricError::Transport(format!("write {}: {e}", path.display())))?;
        }
        let session = pool.host().session_of(&root);
        let output = pool.exec(&WarmExec { session, rootfs, spec, stdin, exec_id }).await;
        if binary.is_some() {
            remove(&path)?;
        }
        let output = output?;
        let id = workspace.and_then(|manifest| manifest.workspace_id.clone());
        Ok((output, self.changed_workspace(&dir, id, &lent).await))
    }
}

fn write_program(path: &Path, program: &[u8]) -> std::io::Result<()> {
    fs::write(path, program)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
    use tokio::sync::{Notify, Semaphore};

    use crate::daemon::PeerFrameOp;
    use crate::dormant::StartVm;
    use crate::daemon::tests::{enrolled_pair_with, serve_fake_guest_to, track_fake_vm};
    use crate::offload::tests::{ID, flush, receive, run, without_boot_files};

    /// The id of the warm microVM that starts as number `count`, from 1.
    pub(crate) fn warm_vm_id(count: u8) -> [u8; 16] {
        [0xe0 + count; 16]
    }

    /// Starts microVMs that are only a guest agent.
    #[derive(Debug)]
    pub(crate) struct FakeWarmVms {
        dir: PathBuf,
        /// Gets what every one of them is asked.
        asked: UnboundedSender<GuestAgentReq>,
        /// The number of microVMs that can still start.
        pub(crate) left: Semaphore,
        count: std::sync::atomic::AtomicU8,
        /// A microVM starts only while this has a permit.
        gate: Semaphore,
        reached_gate: Notify,
    }

    #[async_trait]
    impl StartWarmVm for FakeWarmVms {
        async fn start(&self, daemon: &FabricDaemon, boot: &WarmBoot) -> FabricResult<String> {
            self.reached_gate.notify_one();
            let _open = self.gate.acquire().await.unwrap();
            let Ok(start) = self.left.try_acquire() else {
                return Err(FabricError::Unsupported("no microVM is left".into()));
            };
            start.forget();
            let count = self.count.fetch_add(1, Ordering::Relaxed) + 1;
            let vsock = self.dir.join(format!("warm-{count}.sock"));
            serve_fake_guest_to(&vsock, ID, 7, self.asked.clone());
            Ok(track_fake_vm(daemon, warm_vm_id(count), Some(&boot.name), vsock).await)
        }
    }

    impl StartVm for FakeWarmVms {}

    /// The daemons `a` and `b`, of which only `b` can start warm microVMs, up to `left` of them, and what these are asked.
    pub(crate) async fn pair_with_warm_vms(
        dir: &Path,
        left: usize,
    ) -> ([FabricDaemon; 2], Arc<FakeWarmVms>, UnboundedReceiver<GuestAgentReq>) {
        let (asked, requests) = unbounded_channel();
        let starter = Arc::new(FakeWarmVms {
            dir: dir.to_path_buf(),
            asked,
            left: Semaphore::new(left),
            count: std::sync::atomic::AtomicU8::new(0),
            gate: Semaphore::new(1),
            reached_gate: Notify::new(),
        });
        let starters: [Arc<dyn StartVm>; 2] = [Arc::new(WithHostKernel), starter.clone()];
        let pair = enrolled_pair_with(dir, [without_boot_files(), without_boot_files()], starters).await;
        (pair, starter, requests)
    }

    fn disk_of_warm_app(daemon: &FabricDaemon) -> PathBuf {
        daemon.config.state_dir.join("disks").join(format!("{}.ext4", warm_vm_name("app")))
    }

    /// The store has an older copy than the disk of a microVM that runs, and to put that copy in place would undo its writes.
    #[tokio::test]
    async fn a_host_does_not_write_over_the_disk_of_a_vm_that_it_runs_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut asked) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, b] = &pair;
        flush(b, b"flushed").await;
        let disk = b.config.state_dir.join("disks/app.ext4");
        fs::write(&disk, b"written since").unwrap();
        track_fake_vm(b, [1; 16], Some("app"), tmp.path().join("app.sock")).await;

        let answer = receive(b, a, PeerFrameOp::ExecRun, run(&["id"], None)).await;
        assert!(!matches!(answer, Ok((PeerFrameOp::ExecResult, _))), "{answer:?}");
        assert_eq!(fs::read(&disk).unwrap(), b"written since");
        assert!(asked.try_recv().is_err());
    }

    #[tokio::test]
    async fn an_idle_warm_vm_stops_when_the_host_needs_its_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut asked) = pair_with_warm_vms(tmp.path(), 2).await;
        let [a, b] = &pair;
        let pool = b.warm_pool.upgrade().unwrap();
        let calm = HostLoad {
            psi_mem_bp: 0,
            mem_free_bytes: 1 << 40,
            mem_total_bytes: 1 << 40,
            ..b.local_meta().load()
        };
        let stalled = HostLoad { psi_mem_bp: 10_000, ..calm.clone() };
        flush(b, b"disk").await;
        let send = || receive(b, a, PeerFrameOp::ExecRun, run(&["id"], None));

        b.maintain_warm_vms_once(&pool, &calm).await;
        assert_eq!(b.local_meta().warm_slots_ready, Some(0));
        send().await.unwrap();
        b.maintain_warm_vms_once(&pool, &calm).await;
        assert_eq!(b.local_meta().warm_slots_ready, Some(1));
        assert_eq!(b.vms.lock().await.len(), 1);
        assert!(disk_of_warm_app(b).exists());

        b.maintain_warm_vms_once(&pool, &stalled).await;
        assert_eq!(b.local_meta().warm_slots_ready, Some(0));
        assert!(b.vms.lock().await.is_empty());
        assert!(!disk_of_warm_app(b).exists());
        asked.try_recv().unwrap();
        let answer = send().await;
        assert!(!matches!(answer, Ok((PeerFrameOp::ExecResult, _))), "{answer:?}");
        assert!(asked.try_recv().is_err());

        b.maintain_warm_vms_once(&pool, &calm).await;
        send().await.unwrap();
    }

    /// The pool does not know a microVM whose start it did not wait for, so nobody else would stop it.
    #[tokio::test]
    async fn a_warm_vm_that_nobody_waits_for_any_more_does_not_stay() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, starter, _asked) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, b] = pair;
        flush(&b, b"disk").await;
        let closed = starter.gate.acquire().await.unwrap();
        let host = b.clone();
        let command = tokio::spawn(async move {
            receive(&host, &a, PeerFrameOp::ExecRun, run(&["id"], None)).await
        });
        starter.reached_gate.notified().await;
        command.abort();
        assert!(command.await.unwrap_err().is_cancelled());
        drop(closed);

        // Held from before the microVM starts until it has stopped again.
        let _boot = b.warm_peer_boot_lock.lock().await;
        assert_eq!(starter.count.load(Ordering::Relaxed), 1);
        assert!(b.vms.lock().await.is_empty());
        assert!(!disk_of_warm_app(&b).exists());
    }

    /// Nobody would close the disk that this host offers to a microVM that is gone.
    #[tokio::test]
    async fn a_warm_vm_that_ended_before_it_got_a_snapshot_leaves_none_open() {
        let tmp = tempfile::tempdir().unwrap();
        let ([_, b], _, _asked) = pair_with_warm_vms(tmp.path(), 2).await;
        let pool = b.warm_pool.upgrade().unwrap();
        let snapshot = |(digest, epoch)| RootfsSnapshot { digest, epoch };
        let first = snapshot(flush(&b, b"first").await);
        let session = pool.host().session_of(&WarmRoot::Disk("app".into()));
        let vm = pool.host().boot(session, &first).await.unwrap();
        b.vms.lock().await.remove(&hex_encode(&warm_vm_id(1))).unwrap();

        let second = snapshot(flush(&b, b"second").await);
        assert_eq!(pool.host().advance(&vm, &second).await.unwrap(), second.epoch);
        assert!(b.vms.lock().await.contains_key(&hex_encode(&warm_vm_id(2))));
        assert!(b.rootfs_images.lock().await.is_empty());
    }
}
