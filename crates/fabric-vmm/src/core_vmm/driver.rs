//! Tier B `core.vmm` `ExecutionRuntime` and `fabric-vmm-worker` process manager.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::arm64_state::CoreVmmHostProfile;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{FabricId, HostId, derive_wg_vip};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, CheckpointAbi, IsolationClass, LivenessAndIdleSource,
    MediaType, MobilityMode, RuntimeCapabilities, RuntimeId, StatePresenterKind,
    VcpuElasticityMode,
};
use fabric_traits::{
    CheckpointHandle, ExecutionRuntime, FabricError, FabricResult, RuntimeClaimSpec, RuntimeHandle,
    RuntimeInstanceStatus,
};
use tokio::sync::Mutex;

#[cfg(target_os = "linux")]
use crate::core_vmm::cpu_cgroup::CpuCgroups;
use crate::core_vmm::frame_hold::FrameHoldChange;
use crate::core_vmm::protocol::{CoreVmmBootSpec, CoreVmmWorkerReq, CoreVmmWorkerResp};
#[cfg(unix)]
use crate::core_vmm::requests::{HostFiles, listen_privately, read_frame, send_request};

pub const CORE_VMM_RUNTIME_ID: &str = RuntimeId::CORE_VMM;

/// How well `core.vmm` separates a VM from its host. The host can read the memory of the VM.
pub const ISOLATION_CLASS: IsolationClass = IsolationClass::HardwareVm;

/// Send one framed `minicbor` request to a running `fabric-vmm-worker` Unix socket.
///
/// The files that the request names are opened here and passed on, because the worker opens none.
#[cfg(unix)]
pub fn call_worker(sock: &Path, req: &CoreVmmWorkerReq) -> FabricResult<CoreVmmWorkerResp> {
    let mut s = UnixStream::connect(sock)
        .map_err(|e| FabricError::Transport(format!("connect worker {}: {e}", sock.display())))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(120)));
    let transport = |what: &str, e: std::io::Error| FabricError::Transport(format!("{what}: {e}"));
    let files = HostFiles::open(req).map_err(|e| transport("open a file for the worker", e))?;
    send_request(&mut s, req, &files).map_err(|e| transport("write worker req", e))?;
    let answer = read_frame(&mut s).map_err(|e| transport("read worker resp", e))?;
    files.remove_unused().map_err(|e| transport("remove an unused file", e))?;
    Ok(answer)
}

#[cfg(not(unix))]
pub fn call_worker(_sock: &Path, _req: &CoreVmmWorkerReq) -> FabricResult<CoreVmmWorkerResp> {
    Err(FabricError::Unsupported(
        "core.vmm worker requires a Unix host".into(),
    ))
}

/// Process manager spawning one unprivileged `fabric-vmm-worker` per VM (`M21-1`).
pub struct CoreVmmDriver {
    worker_bin: PathBuf,
    children: Mutex<BTreeMap<String, (Child, PathBuf)>>,
    /// Holds the workers to the processors that their VMs may use, once [`Self::prepare_cpu_limits`] has it.
    #[cfg(target_os = "linux")]
    cgroups: Option<CpuCgroups>,
}

impl CoreVmmDriver {
    pub fn new(worker_bin: impl Into<PathBuf>) -> Self {
        Self {
            worker_bin: worker_bin.into(),
            children: Mutex::new(BTreeMap::new()),
            #[cfg(target_os = "linux")]
            cgroups: None,
        }
    }

    /// Get ready to hold VMs to the time of the processors that they may use. On Linux this process moves to a control group below that of its service, so it is for a daemon to call, at its start.
    ///
    /// # Errors
    ///
    /// On Linux, when systemd does not leave the control group of the service to this process. VMs run without a limit then, and those that need one do not.
    pub fn prepare_cpu_limits(&mut self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            self.cgroups = Some(CpuCgroups::adopt()?);
        }
        Ok(())
    }

    /// Whether a VM can have all its vCPUs online and use the time of fewer.
    pub fn limits_cpu(&self) -> bool {
        #[cfg(target_os = "linux")]
        return self.cgroups.is_some();
        #[cfg(not(target_os = "linux"))]
        return cfg!(target_os = "macos");
    }

    /// Hold the worker of `vm_id` before its VM starts, if `spec` says so. On macOS the worker does this itself.
    #[cfg_attr(not(target_os = "linux"), allow(clippy::unused_async))]
    async fn hold_worker(&self, vm_id: &str, spec: &CoreVmmBootSpec) -> FabricResult<()> {
        if !spec.shares_time() {
            return Ok(());
        }
        if !self.limits_cpu() {
            return Err(FabricError::Unsupported("this host cannot hold a VM to the time of fewer vCPUs than it has online".into()));
        }
        #[cfg(target_os = "linux")]
        if let (Some(cgroups), Some((worker, _))) = (&self.cgroups, self.children.lock().await.get(vm_id)) {
            cgroups.hold(vm_id, worker.id(), spec.vcpus.max(1)).map_err(FabricError::Transport)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = vm_id;
        Ok(())
    }

    /// Let the running VM `vm_id`, which shares time, have that of `active` processors.
    pub async fn set_active_vcpus(&self, vm_id: &str, api_socket: &Path, active: u32) -> FabricResult<()> {
        #[cfg(target_os = "linux")]
        if let Some(cgroups) = &self.cgroups {
            return cgroups.set_active(vm_id, active).map_err(FabricError::Transport);
        }
        let _ = vm_id;
        Self::tell_worker(api_socket, CoreVmmWorkerReq::SetCpuBudget { active_vcpus: active }).await
    }

    /// Locate `fabric-vmm-worker` from env, sibling executable, user bin, or PATH.
    pub fn find_worker_binary() -> PathBuf {
        if let Ok(explicit) = std::env::var("FABRIC_VMM_WORKER_BIN") {
            let p = PathBuf::from(explicit);
            if p.is_file() {
                return p;
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join("fabric-vmm-worker");
                if sibling.is_file() {
                    return sibling;
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let local_bin = PathBuf::from(home).join(".local/bin/fabric-vmm-worker");
            if local_bin.is_file() {
                return local_bin;
            }
        }
        let sys_bin = PathBuf::from("/usr/local/bin/fabric-vmm-worker");
        if sys_bin.is_file() {
            return sys_bin;
        }
        PathBuf::from("fabric-vmm-worker")
    }

    /// The `core.vmm` profile of this host, which the worker reads (`fabric-vmm-worker --host-profile`).
    ///
    /// # Errors
    ///
    /// [`FabricError::Unsupported`] when the worker cannot read the profile, which is the case on a host without `core.vmm`; [`FabricError::InvalidState`] when what it wrote does not decode.
    pub fn host_profile(&self) -> FabricResult<CoreVmmHostProfile> {
        let out = Command::new(&self.worker_bin)
            .arg("--host-profile")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                FabricError::Unsupported(format!("run {} --host-profile: {e}", self.worker_bin.display()))
            })?;
        if !out.status.success() {
            return Err(FabricError::Unsupported(format!(
                "{} --host-profile: {}",
                self.worker_bin.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        minicbor::decode(&out.stdout)
            .map_err(|e| FabricError::InvalidState(format!("decode host profile: {e}")))
    }

    pub fn is_available(&self) -> bool {
        if !cfg!(target_arch = "aarch64") {
            return false;
        }
        #[cfg(target_os = "linux")]
        if !Path::new("/dev/kvm").exists() {
            return false;
        }
        self.worker_bin.is_file()
    }

    pub async fn is_worker_alive(&self, vm_id: &str) -> bool {
        let mut guard = self.children.lock().await;
        if let Some((child, _)) = guard.get_mut(vm_id) {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        }
    }

    /// Start the VM `vm_id` from the snapshot in `snap_dir`. Its processors run on if it is to resume. A copy of a VM that may run too gets a generation of its own.
    pub async fn restore(
        &self,
        vm_id: &str,
        api_socket: &Path,
        snap_dir: &Path,
        spec: CoreVmmBootSpec,
        (resume, generation): (bool, Option<[u8; 16]>),
    ) -> FabricResult<()> {
        let alive = self.is_worker_alive(vm_id).await;
        if !alive || !api_socket.exists() {
            self.spawn_worker(vm_id, api_socket).await?;
        }
        self.hold_worker(vm_id, &spec).await?;
        match call_worker(
            api_socket,
            &CoreVmmWorkerReq::Restore {
                snap_dir: snap_dir.display().to_string(),
                spec,
                resume,
                generation,
            },
        )? {
            CoreVmmWorkerResp::Ack => Ok(()),
            CoreVmmWorkerResp::Error(m) => Err(FabricError::Transport(m)),
            other => Err(FabricError::InvalidState(format!("unexpected resp: {other:?}"))),
        }
    }

    #[cfg(not(unix))]
    pub async fn spawn_worker(&self, _vm_id: &str, _api_socket: &Path) -> FabricResult<()> {
        Err(FabricError::Unsupported(format!(
            "{} requires a Unix host",
            self.worker_bin.display()
        )))
    }

    /// Start a worker for the VM `vm_id` that takes its requests on `api_socket`. The worker gets the socket as its standard input, and it exists when this returns.
    #[cfg(unix)]
    pub async fn spawn_worker(&self, vm_id: &str, api_socket: &Path) -> FabricResult<()> {
        let listener = listen_privately(api_socket).map_err(|e| {
            FabricError::Transport(format!("listen on {}: {e}", api_socket.display()))
        })?;
        let child = Command::new(&self.worker_bin)
            .stdin(std::os::fd::OwnedFd::from(listener))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                FabricError::Transport(format!("spawn {}: {e}", self.worker_bin.display()))
            })?;
        if let Some((mut old_child, old_sock)) = self
            .children
            .lock()
            .await
            .insert(vm_id.to_string(), (child, api_socket.to_path_buf()))
        {
            let _ = old_child.kill();
            let _ = old_child.wait();
            if old_sock != api_socket {
                let _ = std::fs::remove_file(&old_sock);
            }
        }
        Ok(())
    }

    /// Start a worker for the VM `vm_id` and boot the VM in it. The worker ends if the VM does not boot.
    pub async fn boot(
        &self,
        vm_id: &str,
        api_socket: &Path,
        spec: CoreVmmBootSpec,
    ) -> FabricResult<()> {
        self.spawn_worker(vm_id, api_socket).await?;
        let booted = self.boot_in_worker(vm_id, api_socket, spec).await;
        if booted.is_err() {
            if let Err(e) = self.stop(vm_id).await {
                eprintln!("end the worker of vm {vm_id}, which did not boot: {e}");
            }
        }
        booted
    }

    async fn boot_in_worker(&self, vm_id: &str, api_socket: &Path, spec: CoreVmmBootSpec) -> FabricResult<()> {
        self.hold_worker(vm_id, &spec).await?;
        match call_worker(api_socket, &CoreVmmWorkerReq::Boot { spec })? {
            CoreVmmWorkerResp::Ack => Ok(()),
            CoreVmmWorkerResp::Error(m) => Err(FabricError::Transport(m)),
            other => Err(FabricError::InvalidState(format!("unexpected resp: {other:?}"))),
        }
    }

    /// Show the running VM the file or directory `source` of this host as the entry `name` of its virtio-fs device [`BINDS_TAG`](fabric_schema::guest_rpc::BINDS_TAG).
    pub async fn attach_share(
        &self,
        api_socket: &Path,
        name: String,
        source: &Path,
        read_only: bool,
    ) -> FabricResult<()> {
        let source = source
            .to_str()
            .ok_or_else(|| FabricError::InvalidState(format!("{} is not UTF-8", source.display())))?
            .to_owned();
        Self::tell_worker(api_socket, CoreVmmWorkerReq::AttachShare { name, source, read_only }).await
    }

    /// Take the entry `name` of that device away from the VM.
    pub async fn detach_share(&self, api_socket: &Path, name: String) -> FabricResult<()> {
        Self::tell_worker(api_socket, CoreVmmWorkerReq::DetachShare { name }).await
    }

    /// Change what becomes of the frames that the guest of the running VM sends.
    pub async fn hold_frames(api_socket: &Path, change: FrameHoldChange) -> FabricResult<()> {
        Self::tell_worker(api_socket, CoreVmmWorkerReq::HoldFrames { change }).await
    }

    /// Send a request that the worker answers with `Ack`.
    async fn tell_worker(api_socket: &Path, request: CoreVmmWorkerReq) -> FabricResult<()> {
        let socket = api_socket.to_path_buf();
        let answer = tokio::task::spawn_blocking(move || call_worker(&socket, &request))
            .await
            .map_err(|e| FabricError::Transport(format!("call the worker: {e}")))??;
        match answer {
            CoreVmmWorkerResp::Ack => Ok(()),
            CoreVmmWorkerResp::Error(m) => Err(FabricError::Transport(m)),
            other => Err(FabricError::InvalidState(format!("unexpected resp: {other:?}"))),
        }
    }

    pub async fn stop(&self, vm_id: &str) -> FabricResult<()> {
        if let Some((mut child, sock)) = self.children.lock().await.remove(vm_id) {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = call_worker(&sock, &CoreVmmWorkerReq::Shutdown);
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) => break,
                        Ok(None) if std::time::Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        _ => {
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                    }
                }
                let _ = std::fs::remove_file(&sock);
            })
            .await;
            #[cfg(target_os = "linux")]
            if let Some(cgroups) = &self.cgroups {
                cgroups.remove(vm_id).map_err(FabricError::Transport)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct VmmSlotState {
    vcpus: u32,
    memory_bytes: u64,
    artifact_root: ArtifactRoot,
}

/// Tier B `core.vmm` `ExecutionRuntime` advertising unified cross-OS ARM64 live mobility.
#[derive(Debug)]
pub struct CoreVmmRuntime {
    host_id: HostId,
    fabric_id: FabricId,
    caps: RuntimeCapabilities,
    sessions: Mutex<BTreeMap<[u8; 16], VmmSlotState>>,
}

impl CoreVmmRuntime {
    pub fn new(host_id: HostId, fabric_id: FabricId) -> Self {
        let caps = RuntimeCapabilities {
            runtime_id: RuntimeId::new(CORE_VMM_RUNTIME_ID).expect("valid core.vmm"),
            supported_media_types: vec![
                MediaType(MediaType::RAW_CAS_DIR.into()),
                MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
                MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
            ],
            state_presenters: vec![StatePresenterKind::VmAttach, StatePresenterKind::CasDirect],
            liveness_and_idle_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            max_concurrent_claims: 64,
            extra: BTreeMap::new(),
        }
        .with_mobility_modes(&[
            MobilityMode::ColdCheckpoint,
            MobilityMode::LivePreCopy,
            MobilityMode::ShadowLiveRemus,
        ])
        .with_checkpoint_abi(CheckpointAbi::UnifiedArm64Vmm)
        .with_vcpu_elasticity_mode(VcpuElasticityMode::PsciHotplug)
        .with_isolation_class(ISOLATION_CLASS);
        Self {
            host_id,
            fabric_id,
            caps,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }
}

#[async_trait]
impl ExecutionRuntime for CoreVmmRuntime {
    fn capabilities(&self) -> &RuntimeCapabilities {
        &self.caps
    }

    async fn claim(&self, spec: RuntimeClaimSpec) -> FabricResult<RuntimeHandle> {
        if spec.runtime_id.as_str() != CORE_VMM_RUNTIME_ID {
            return Err(FabricError::Unsupported(format!(
                "CoreVmmRuntime handles {CORE_VMM_RUNTIME_ID}, not {}",
                spec.runtime_id.as_str()
            )));
        }
        let wg_vip: Ipv6Addr = derive_wg_vip(self.fabric_id, &spec.entity_id);
        self.sessions.lock().await.insert(
            spec.session_id,
            VmmSlotState {
                vcpus: spec.vcpus.max(1),
                memory_bytes: spec.memory_bytes.max(64 * 1024 * 1024),
                artifact_root: spec.artifact_root,
            },
        );
        Ok(RuntimeHandle {
            session_id: spec.session_id,
            runtime_id: spec.runtime_id,
            host_id: self.host_id,
            wg_vip,
        })
    }

    async fn resize(&self, handle: &RuntimeHandle, vcpus: u32, memory_bytes: u64) -> FabricResult<()> {
        let mut sessions = self.sessions.lock().await;
        let slot = sessions
            .get_mut(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("core.vmm session not claimed".into()))?;
        slot.vcpus = vcpus.max(1);
        slot.memory_bytes = memory_bytes.max(64 * 1024 * 1024);
        Ok(())
    }

    async fn instance_status(&self, handle: &RuntimeHandle) -> FabricResult<RuntimeInstanceStatus> {
        let sessions = self.sessions.lock().await;
        let slot = sessions
            .get(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("core.vmm session not claimed".into()))?;
        Ok(RuntimeInstanceStatus {
            session_id: handle.session_id,
            active_vcpus: slot.vcpus,
            memory_bytes: slot.memory_bytes,
        })
    }

    async fn checkpoint(&self, handle: &RuntimeHandle) -> FabricResult<CheckpointHandle> {
        let sessions = self.sessions.lock().await;
        let slot = sessions
            .get(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("core.vmm session not claimed".into()))?;
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/core.vmm/ckpt");
        h.update(&handle.session_id);
        h.update(&slot.artifact_root.root_hash);
        h.update(&slot.vcpus.to_le_bytes());
        h.update(&slot.memory_bytes.to_le_bytes());
        Ok(CheckpointHandle {
            checkpoint_id: handle.session_id,
            cas_root: Digest32(*h.finalize().as_bytes()),
            taken_at_boot: BootTime::now(),
        })
    }

    async fn quiesce(&self, handle: &RuntimeHandle) -> FabricResult<()> {
        self.sessions
            .lock()
            .await
            .remove(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("core.vmm session not claimed".into()))?;
        Ok(())
    }
}
