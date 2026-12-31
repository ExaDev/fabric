//! The VM slots of this host. Each is claimed and released through the [`ExecutionRuntime`] of its kind, and the live operations on a Cloud Hypervisor VM go through the driver that its runtime owns.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fabric_schema::identity::{EntityId, FabricId, HostId, derive_entity_id};
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, MediaType, RuntimeId, StatePresenterKind,
};
use fabric_traits::{ExecutionRuntime, FabricError, FabricResult, RuntimeClaimSpec, RuntimeHandle};
use fabric_vmm::cloud_hypervisor::{CloudHypervisorDriver, LiveKvmVmSpec};
use fabric_vmm::macos_runtimes::CoreVzRuntime;
use fabric_vmm::node_bound::MoveHold;
use fabric_vmm::workspace_changes::WorkspaceLog;
use fabric_vmm::{CoreKvmRuntime, KvmLevel, LocalSandboxVmmDriver};
use minicbor::{Decode, Encode};
use tokio::sync::Mutex;
use tokio::task::spawn_blocking;

use crate::daemon::hex_encode;
use crate::workspace_mount::{WorkspaceMount, detach_left_behind};

/// Slots that a sandbox runtime has ready when the daemon starts.
const READY_SLOTS: usize = 4;

const SLOT_CONTENT: &str = "application/vnd.fabric.vm-slot+cbor";

/// What runs in a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotKind {
    CloudHypervisor,
    AppleVirtualization,
    /// Nothing yet, or a VMM that the daemon runs by itself.
    Sandbox,
}

/// What the daemon puts into a slot after claiming it. It is the manifest of the claimed artifact, which so has one hash for one content.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub(crate) enum SlotContent {
    /// A guest that boots from files of this host.
    #[n(0)]
    Boot {
        #[n(0)]
        kernel: String,
        #[n(1)]
        initrd: Option<String>,
    },
    /// The memory and devices of a VM that another host sends.
    #[n(1)]
    Received {
        #[n(0)]
        vm_name: String,
    },
}

impl SlotContent {
    pub(crate) fn boot(kernel: &Path, initrd: Option<&str>) -> Self {
        Self::Boot {
            kernel: kernel.display().to_string(),
            initrd: initrd.map(str::to_owned),
        }
    }

    fn artifact(&self) -> FabricResult<ArtifactRoot> {
        let manifest = minicbor::to_vec(self)
            .map_err(|error| FabricError::InvalidState(format!("encode slot content: {error}")))?;
        Ok(ArtifactRoot {
            root_hash: *blake3::hash(&manifest).as_bytes(),
            media_type: MediaType(SLOT_CONTENT.into()),
            size_bytes: manifest.len() as u64,
            manifest_cbor: manifest,
            boot_payload: None,
            extra: BTreeMap::new(),
        })
    }
}

/// The directory in the state of the daemon where the workspaces of the guests are mounted.
const WORKSPACE_MOUNTS: &str = "workspace-mounts";

/// How the guest in a slot has its workspace.
#[derive(Debug)]
struct SharedWorkspace {
    /// What the guest changes there, as long as somebody wants to know and the workspace is mounted.
    log: Arc<WorkspaceLog>,
    /// The mount that the guest has in place of the directory, or why it has the directory itself.
    mount: Result<WorkspaceMount, String>,
}

impl SharedWorkspace {
    /// Take the mount down, after the last process that uses it has ended.
    async fn end(self) -> FabricResult<()> {
        let Ok(mount) = self.mount else { return Ok(()) };
        let ended = spawn_blocking(move || mount.end()).await;
        ended.map_err(std::io::Error::from).flatten().map_err(|e| FabricError::Transport(format!("unmount a workspace: {e}")))
    }
}

/// Claims VM slots and gives them back.
#[derive(Debug)]
pub(crate) struct VmSlots {
    host_id: HostId,
    kvm: Arc<CoreKvmRuntime<CloudHypervisorDriver>>,
    vz: CoreVzRuntime,
    sandbox: CoreKvmRuntime<LocalSandboxVmmDriver>,
    /// By the id of the VM in the slot.
    claimed: Mutex<BTreeMap<[u8; 16], (SlotKind, RuntimeHandle)>>,
    claims: AtomicU64,
    /// Those of [`SlotKind::CloudHypervisor`], by the id of the VM.
    workspaces: Mutex<BTreeMap<[u8; 16], SharedWorkspace>>,
    workspace_mounts: PathBuf,
}

impl VmSlots {
    pub(crate) fn open(
        state_dir: &Path,
        cloud_hypervisor: CloudHypervisorDriver,
        host_id: HostId,
        fabric_id: FabricId,
    ) -> FabricResult<Self> {
        let sandbox = LocalSandboxVmmDriver::open(state_dir, READY_SLOTS, 4096)?;
        let level = KvmLevel::Level2FullGuest;
        let workspace_mounts = state_dir.join(WORKSPACE_MOUNTS);
        // One that stays is in nobody's way, since no later VM has its id.
        if let Err(e) = detach_left_behind(&workspace_mounts) {
            eprintln!("fabricd: a workspace of an earlier fabricd is still mounted: {e}");
        }
        Ok(Self {
            host_id,
            kvm: Arc::new(CoreKvmRuntime::new(cloud_hypervisor, host_id, fabric_id, level)),
            vz: CoreVzRuntime::new(host_id, fabric_id),
            sandbox: CoreKvmRuntime::new(sandbox, host_id, fabric_id, level),
            claimed: Mutex::default(),
            claims: AtomicU64::new(0),
            workspaces: Mutex::default(),
            workspace_mounts,
        })
    }

    /// The VMs in the slots of [`SlotKind::CloudHypervisor`], by the ids that [`claim`](Self::claim) returned.
    pub(crate) fn cloud_hypervisor(&self) -> &CloudHypervisorDriver {
        self.kvm.driver()
    }

    /// The runtime of the slots of [`SlotKind::CloudHypervisor`].
    pub(crate) fn kvm(&self) -> &Arc<CoreKvmRuntime<CloudHypervisorDriver>> {
        &self.kvm
    }

    /// The session of the VM `vm_id` in a slot of [`SlotKind::CloudHypervisor`], or `None` when the VM has another kind of slot or none.
    pub(crate) async fn kvm_session(&self, vm_id: [u8; 16]) -> Option<[u8; 16]> {
        let claimed = self.claimed.lock().await;
        let (kind, handle) = claimed.get(&vm_id)?;
        (*kind == SlotKind::CloudHypervisor).then_some(handle.session_id)
    }

    /// The VM of `session_id` in a slot of [`SlotKind::CloudHypervisor`].
    pub(crate) async fn kvm_vm(&self, session_id: [u8; 16]) -> FabricResult<[u8; 16]> {
        self.claimed
            .lock()
            .await
            .iter()
            .find(|(_, (kind, handle))| *kind == SlotKind::CloudHypervisor && handle.session_id == session_id)
            .map(|(vm_id, _)| *vm_id)
            .ok_or_else(|| FabricError::NotFound("no slot holds the vm of this session".into()))
    }

    /// Hold the VM `vm_id` for a move to another host. There is nothing to hold for a kind of slot that no device can be passed through to.
    ///
    /// # Errors
    ///
    /// `HeldNodeBound` while the VM has a device passed through to it.
    pub(crate) async fn hold_for_move(&self, vm_id: [u8; 16]) -> FabricResult<Option<MoveHold>> {
        match self.kvm_session(vm_id).await {
            Some(session) => self.kvm.hold_for_move(session).await.map(Some),
            None => Ok(None),
        }
    }

    fn runtime(&self, kind: SlotKind) -> &dyn ExecutionRuntime {
        match kind {
            SlotKind::CloudHypervisor => &*self.kvm,
            SlotKind::AppleVirtualization => &self.vz,
            SlotKind::Sandbox => &self.sandbox,
        }
    }

    /// Claims a slot of `kind` for `content` and returns the id of its VM.
    pub(crate) async fn claim(
        &self,
        kind: SlotKind,
        content: &SlotContent,
        vcpus: u32,
        memory_bytes: u64,
    ) -> FabricResult<[u8; 16]> {
        let runtime = self.runtime(kind);
        let capabilities = runtime.capabilities();
        let session_id = self.new_session()?;
        let handle = runtime
            .claim(RuntimeClaimSpec {
                session_id,
                entity_id: self.entity(session_id)?,
                runtime_id: capabilities.runtime_id.clone(),
                artifact_root: content.artifact()?,
                presenter_kind: StatePresenterKind::VmAttach,
                liveness_source: capabilities.liveness_and_idle_source,
                attestation_profile: AttestationProfile::SignedArtifactOnly,
                vcpus,
                memory_bytes,
                extra: BTreeMap::new(),
            })
            .await?;
        let vm_id = match kind {
            SlotKind::CloudHypervisor => self.kvm.vm_id(&handle).await?,
            SlotKind::Sandbox => self.sandbox.vm_id(&handle).await?,
            SlotKind::AppleVirtualization => session_id,
        };
        self.claimed.lock().await.insert(vm_id, (kind, handle));
        Ok(vm_id)
    }

    /// Boots `spec` in the slot of `vm_id`, a slot of [`SlotKind::CloudHypervisor`]. A VM that does not boot gives its slot back, so a caller that gets an error has nothing to release.
    pub(crate) async fn boot(&self, vm_id: [u8; 16], spec: &LiveKvmVmSpec) -> FabricResult<()> {
        if let Err(error) = self.cloud_hypervisor().boot_live_vm(vm_id, spec).await {
            self.release(vm_id).await?;
            return Err(error);
        }
        Ok(())
    }

    /// Ends the VM `vm_id` and gives its slot back.
    ///
    /// # Errors
    ///
    /// `NotFound` when no slot holds the VM, as after an earlier release.
    pub(crate) async fn release(&self, vm_id: [u8; 16]) -> FabricResult<()> {
        let (kind, handle) = self
            .claimed
            .lock()
            .await
            .remove(&vm_id)
            .ok_or_else(|| FabricError::NotFound("no slot holds this vm".into()))?;
        let ended = self.runtime(kind).quiesce(&handle).await;
        let workspace = self.workspaces.lock().await.remove(&vm_id);
        match workspace {
            Some(workspace) => ended.and(workspace.end().await),
            None => ended,
        }
    }

    /// Have `virtiofsd` share the workspace `dir` with the VM `vm_id`, which is in a slot of [`SlotKind::CloudHypervisor`] and has not started. It gets a mount of it if this host can make one. Returns the socket for the VMM.
    pub(crate) async fn share_workspace(&self, vm_id: [u8; 16], dir: &Path) -> FabricResult<PathBuf> {
        let log = Arc::<WorkspaceLog>::default();
        let (point, source, notes) = (self.workspace_mounts.join(hex_encode(&vm_id)), dir.to_owned(), Arc::clone(&log));
        let mounting = spawn_blocking(move || WorkspaceMount::new(&source, point, notes)).await;
        let mount = mounting.map_err(std::io::Error::from).flatten().map_err(|e| e.to_string());
        if let Err(why) = &mount {
            eprintln!("fabricd: the workspace {} is shared without a mount, so its microVM can have no shadow: {why}", dir.display());
        }
        let shared = mount.as_ref().map_or(dir, WorkspaceMount::point).to_owned();
        let workspace = SharedWorkspace { log, mount };
        match self.cloud_hypervisor().spawn_virtiofsd(vm_id, "workspace", &shared).await {
            Ok(socket) => {
                self.workspaces.lock().await.insert(vm_id, workspace);
                Ok(socket)
            }
            Err(e) => {
                workspace.end().await?;
                Err(e)
            }
        }
    }

    /// The log of what the guest of `vm_id` changes in its workspace, or a new one if the VM is in no slot of [`SlotKind::CloudHypervisor`] or shares none.
    pub(crate) async fn workspace_log(&self, vm_id: [u8; 16]) -> Arc<WorkspaceLog> {
        self.workspaces.lock().await.get(&vm_id).map(|workspace| Arc::clone(&workspace.log)).unwrap_or_default()
    }

    /// Fail if the guest of `vm_id` can change its workspace without a note in the log of that.
    pub(crate) async fn check_notes_workspace(&self, vm_id: [u8; 16]) -> FabricResult<()> {
        match self.workspaces.lock().await.get(&vm_id) {
            Some(SharedWorkspace { mount: Err(why), .. }) => Err(FabricError::Unsupported(format!(
                "this host cannot tell what the guest changes in its workspace, because it could not mount that: {why}"
            ))),
            _ => Ok(()),
        }
    }

    /// An id that no other claim has, on this host or another, before or after a restart.
    fn new_session(&self) -> FabricResult<[u8; 16]> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| FabricError::InvalidState(format!("clock before 1970: {error}")))?;
        let mut hash = blake3::Hasher::new_derive_key("fabric vm slot session v1");
        hash.update(&self.host_id.0);
        hash.update(&now.as_nanos().to_le_bytes());
        hash.update(&self.claims.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        let mut session = [0; 16];
        hash.finalize_xof().fill(&mut session);
        Ok(session)
    }

    fn entity(&self, session_id: [u8; 16]) -> FabricResult<EntityId> {
        derive_entity_id(&self.host_id.0, &session_id)
            .map_err(|error| FabricError::InvalidState(format!("entity of a session: {error}")))
    }
}

impl SlotKind {
    /// The kind of slot for a VM that runs under `runtime_id`.
    pub(crate) fn of(runtime_id: &str, live: bool) -> Self {
        match runtime_id {
            RuntimeId::CORE_KVM if live => Self::CloudHypervisor,
            RuntimeId::CORE_VZ if live => Self::AppleVirtualization,
            _ => Self::Sandbox,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use fabric_traits::RuntimeInstanceStatus;

    use super::*;

    const KINDS: [SlotKind; 3] = [
        SlotKind::CloudHypervisor,
        SlotKind::AppleVirtualization,
        SlotKind::Sandbox,
    ];

    fn slots(dir: &Path) -> VmSlots {
        let driver = CloudHypervisorDriver::open(dir, PathBuf::from("no-such-vmm")).unwrap();
        VmSlots::open(dir, driver, HostId([1; 32]), FabricId([2; 5])).unwrap()
    }

    async fn status(slots: &VmSlots, vm: [u8; 16]) -> FabricResult<RuntimeInstanceStatus> {
        let (kind, handle) = slots.claimed.lock().await[&vm].clone();
        slots.runtime(kind).instance_status(&handle).await
    }

    #[tokio::test]
    async fn a_slot_is_a_session_of_the_runtime_of_its_kind() {
        let tmp = tempfile::tempdir().unwrap();
        let slots = slots(tmp.path());
        let content = SlotContent::boot(Path::new("/boot/kernel"), None);
        for kind in KINDS {
            let vm = slots.claim(kind, &content, 3, 1 << 30).await.unwrap();
            let status = status(&slots, vm).await.unwrap();
            assert_eq!((status.active_vcpus, status.memory_bytes), (3, 1 << 30));
            let (_, handle) = slots.claimed.lock().await[&vm].clone();

            slots.release(vm).await.unwrap();
            let gone = slots.runtime(kind).instance_status(&handle).await;
            assert!(matches!(gone, Err(FabricError::NotFound(_))), "{kind:?}");
            let again = slots.release(vm).await;
            assert!(matches!(again, Err(FabricError::NotFound(_))), "{kind:?}");
        }
    }

    #[tokio::test]
    async fn the_driver_knows_a_vm_by_the_id_of_its_slot() {
        let tmp = tempfile::tempdir().unwrap();
        let slots = slots(tmp.path());
        let content = SlotContent::Received {
            vm_name: "moved".into(),
        };
        let vm = slots
            .claim(SlotKind::CloudHypervisor, &content, 1, 1 << 30)
            .await
            .unwrap();
        let dir = slots.cloud_hypervisor().slot_dir(vm).await.unwrap();
        let stored = std::fs::read(dir.join("artifact_root.cbor")).unwrap();
        let artifact: ArtifactRoot = minicbor::decode(&stored).unwrap();
        assert_eq!(
            minicbor::decode::<SlotContent>(&artifact.manifest_cbor).unwrap(),
            content
        );
        assert_eq!(
            artifact.root_hash,
            *blake3::hash(&artifact.manifest_cbor).as_bytes()
        );

        slots.release(vm).await.unwrap();
        assert!(slots.cloud_hypervisor().slot_dir(vm).await.is_err());

        let vm = slots.claim(SlotKind::Sandbox, &content, 1, 1 << 30).await.unwrap();
        let (_, handle) = slots.claimed.lock().await[&vm].clone();
        assert_eq!(slots.sandbox.vm_id(&handle).await.unwrap(), vm);
    }

    #[tokio::test]
    async fn a_workspace_whose_changes_nobody_sees_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let slots = slots(tmp.path());
        let vm = [7; 16];
        slots.check_notes_workspace(vm).await.unwrap();
        let workspace = SharedWorkspace { log: Arc::default(), mount: Err("no such device".into()) };
        slots.workspaces.lock().await.insert(vm, workspace);
        let refused = slots.check_notes_workspace(vm).await;
        assert!(matches!(refused, Err(FabricError::Unsupported(why)) if why.contains("no such device")));
        // What this host notes itself is in the same log.
        assert!(Arc::ptr_eq(&slots.workspace_log(vm).await, &slots.workspace_log(vm).await));
    }

    #[tokio::test]
    async fn a_vm_that_does_not_boot_holds_no_slot() {
        let tmp = tempfile::tempdir().unwrap();
        let slots = slots(tmp.path());
        let kernel = PathBuf::from("/boot/kernel");
        let content = SlotContent::boot(&kernel, None);
        let vm = slots
            .claim(SlotKind::CloudHypervisor, &content, 1, 1 << 30)
            .await
            .unwrap();
        let spec = LiveKvmVmSpec {
            kernel_path: kernel,
            initrd_path: None,
            cmdline: String::new(),
            vcpus: 1,
            memory_bytes: 1 << 30,
            seccomp: true,
            enable_vsock: false,
            disks: Vec::new(),
            pmem_files: Vec::new(),
            virtiofs_sockets: Vec::new(),
            net_taps: Vec::new(),
        };
        let refused = slots.boot(vm, &spec).await;
        assert!(matches!(refused, Err(FabricError::Transport(_))));
        assert!(slots.claimed.lock().await.is_empty());
        assert!(slots.cloud_hypervisor().slot_dir(vm).await.is_err());
    }

    #[tokio::test]
    async fn no_two_slots_hold_the_same_vm() {
        let tmp = tempfile::tempdir().unwrap();
        let slots = slots(tmp.path());
        let content = SlotContent::boot(Path::new("/boot/kernel"), Some("/boot/initrd"));
        for kind in KINDS {
            // More than the slots that are ready, and many within one tick of the clock.
            let claims = (0..64).map(|_| slots.claim(kind, &content, 1, 1 << 30));
            let mut ids = Vec::new();
            for claim in claims {
                ids.push(claim.await.unwrap());
            }
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), 64, "{kind:?}");
        }
    }

    #[test]
    fn a_runtime_without_its_vmm_gets_a_sandbox() {
        assert_eq!(SlotKind::of("core.kvm", true), SlotKind::CloudHypervisor);
        assert_eq!(SlotKind::of("core.vz", true), SlotKind::AppleVirtualization);
        for runtime in ["core.kvm", "core.vz", "core.vmm"] {
            assert_eq!(SlotKind::of(runtime, false), SlotKind::Sandbox);
        }
    }
}
