#![forbid(unsafe_code)]
//! Tier B `core.kvm` progressive Levels 0–2 `ExecutionRuntime`, isolated internal
//! `kvm_internal::VmmDriver`, `CloudHypervisorConfig` builder, `LocalSandboxVmmDriver`,
//! and `SplitDaxPinTable` (`Spike S3`).

pub mod cloud_hypervisor;
pub mod confidential;
pub mod core_vmm;
pub mod departing_vm;
#[cfg(unix)]
pub mod descriptors;
pub mod guest_owner;
pub mod initramfs;
pub mod macos_runtimes;
pub mod node_bound;
mod pod_network;
#[cfg(unix)]
pub mod qemu;
pub mod remote_runner;
pub mod workspace_changes;
pub mod workspace_steps;
#[cfg_attr(not(target_os = "linux"), path = "written_pages_unsupported.rs")]
pub mod written_pages;

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{HostId, derive_wg_vip};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, CheckpointAbi, GuestIntegrationLevel, IsolationClass,
    LivenessAndIdleSource, MediaType, MobilityMode, RuntimeCapabilities, RuntimeId,
    StatePresenterKind, VcpuElasticityMode,
};
use fabric_traits::kvm_internal::VmmDriver;
use fabric_traits::{
    CheckpointHandle, ExecutionRuntime, FabricError, FabricResult, RuntimeClaimSpec, RuntimeHandle,
    RuntimeInstanceStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Mutex;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const VIRTIO_PMEM_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024;

/// Progressive `core.kvm` capability levels matching Architecture §3 & W7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KvmLevel {
    /// Level 0: guest-independent pre-kernel slot + `vm-attach` + `HostFlowAndProxy` (<10 ms wake).
    Level0Unikernel,
    /// Level 1: adds guest-independent `virtio-vsock` control transport.
    Level1Vsock,
    /// Level 2: full Linux workload + `posix-fuse` DAX + `remexec`/`sockbridge` `GuestSocketEbpf`.
    Level2FullGuest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaxBackingMode {
    VirtioPmem,
    VirtioFsDax { window_bytes: u64 },
    ErofsBuffered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaxPinRecord {
    pub digest: Digest32,
    pub byte_len: u64,
    pub backing: DaxBackingMode,
    pub active_map_count: u64,
    pub unlinked: bool,
    pub map_private_cow_pages: u64,
    pub host_page_size: u32,
}

/// Host `SplitDaxPinTable` enforcing Spike `S3` invariants (`active_map_count > 0`, `0 SIGBUS`,
/// cross-`host_page_size` migration rejection).
#[derive(Debug, Default)]
pub struct SplitDaxPinTable {
    entries: BTreeMap<Digest32, DaxPinRecord>,
}

impl SplitDaxPinTable {
    pub const fn select_backing(
        size_bytes: u64,
        dax_enabled: bool,
        dax_window_max: u64,
    ) -> DaxBackingMode {
        if !dax_enabled || dax_window_max == 0 {
            return DaxBackingMode::ErofsBuffered;
        }
        if size_bytes < VIRTIO_PMEM_THRESHOLD_BYTES {
            DaxBackingMode::VirtioPmem
        } else {
            DaxBackingMode::VirtioFsDax {
                window_bytes: dax_window_max,
            }
        }
    }

    pub fn validate_migration_page_size(src_page: u32, dst_page: u32) -> FabricResult<()> {
        if src_page != dst_page {
            return Err(FabricError::InvalidState(format!(
                "cross-host-page-size live migration rejected: src={src_page}, dst={dst_page}"
            )));
        }
        Ok(())
    }

    /// Map the extent `digest` once more, and return how. The different extents that are mapped with DAX together take at most `dax_window_max` bytes, and one that does not fit beside them is read through the page cache of the guest.
    pub fn map_extent(
        &mut self,
        digest: Digest32,
        byte_len: u64,
        host_page_size: u32,
        dax_enabled: bool,
        dax_window_max: u64,
    ) -> DaxBackingMode {
        let others = self.entries.values().filter(|other| {
            other.digest != digest && other.active_map_count > 0 && other.backing != DaxBackingMode::ErofsBuffered
        });
        let window = others.map(|other| other.byte_len).fold(byte_len, u64::saturating_add);
        let backing = Self::select_backing(byte_len, dax_enabled && window <= dax_window_max, dax_window_max);
        let rec = self.entries.entry(digest).or_insert(DaxPinRecord {
            digest,
            byte_len,
            backing,
            active_map_count: 0,
            unlinked: false,
            map_private_cow_pages: 0,
            host_page_size,
        });
        // Whoever maps it already keeps it mapped as it is.
        if rec.active_map_count == 0 {
            rec.backing = backing;
        }
        rec.active_map_count = rec.active_map_count.saturating_add(1);
        rec.backing
    }

    pub fn add_map_private_cow(&mut self, digest: Digest32, cow_pages: u64) -> FabricResult<()> {
        let rec = self
            .entries
            .get_mut(&digest)
            .ok_or_else(|| FabricError::NotFound("extent not mapped".into()))?;
        rec.map_private_cow_pages = rec.map_private_cow_pages.saturating_add(cow_pages);
        Ok(())
    }

    pub fn unlink(&mut self, digest: Digest32) -> bool {
        if let Some(rec) = self.entries.get_mut(&digest) {
            rec.unlinked = true;
            if rec.active_map_count == 0 {
                self.entries.remove(&digest);
                return true;
            }
        }
        false
    }

    pub fn try_truncate_or_punch(&mut self, digest: Digest32, new_len: u64) -> FabricResult<()> {
        let rec = self
            .entries
            .get_mut(&digest)
            .ok_or_else(|| FabricError::NotFound("extent not mapped".into()))?;
        if rec.active_map_count > 0 && new_len < rec.byte_len {
            return Err(FabricError::HeldNodeBound(format!(
                "active_map_count={} blocks truncate/PUNCH_HOLE",
                rec.active_map_count
            )));
        }
        rec.byte_len = new_len;
        Ok(())
    }

    pub fn try_evict_drop_caches(&mut self, digest: Digest32) -> bool {
        if let Some(rec) = self.entries.get(&digest) {
            if rec.active_map_count > 0 {
                return false;
            }
        }
        self.entries.remove(&digest).is_some()
    }

    pub fn munmap(&mut self, digest: Digest32) {
        let remove = if let Some(rec) = self.entries.get_mut(&digest) {
            rec.active_map_count = rec.active_map_count.saturating_sub(1);
            rec.unlinked && rec.active_map_count == 0
        } else {
            false
        };
        if remove {
            self.entries.remove(&digest);
        }
    }
}

/// Declarative Cloud Hypervisor VM launch configuration builder for `/dev/kvm` hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudHypervisorConfig {
    pub seccomp: bool,
    pub core_sched_pr_ctl: bool,
    pub host_page_size: u32,
}

impl Default for CloudHypervisorConfig {
    fn default() -> Self {
        Self {
            seccomp: true,
            core_sched_pr_ctl: true,
            host_page_size: 4096,
        }
    }
}

impl CloudHypervisorConfig {
    /// Emit exact `cloud-hypervisor` CLI flags for any `ArtifactRoot` + `BootPayloadSpec`.
    pub fn build_args(
        &self,
        artifact: &ArtifactRoot,
        vcpus: u32,
        mem_bytes: u64,
        level: KvmLevel,
    ) -> FabricResult<Vec<String>> {
        let mem_mib = (mem_bytes / (1024 * 1024)).max(16);
        let mut args = vec![
            format!("--cpus=boot={vcpus}"),
            format!("--memory=size={mem_mib}M,shared=on"),
        ];
        if !self.seccomp {
            args.push("--seccomp=false".into());
        }
        if let Some(boot) = &artifact.boot_payload {
            let cmd = if boot.cmdline.is_empty() {
                "quiet".to_string()
            } else {
                boot.cmdline.join(" ")
            };
            args.push(format!("--cmdline={cmd}"));
        }
        if matches!(level, KvmLevel::Level1Vsock | KvmLevel::Level2FullGuest) {
            args.push("--vsock=cid=3,socket=/run/fabric/vmm.vsock".into());
        }
        Ok(args)
    }
}

#[derive(Debug, Clone)]
struct SandboxVmState {
    vcpus: u32,
    mem_bytes: u64,
    workspace_dir: PathBuf,
    quiesced: bool,
    dax_packs: Vec<Digest32>,
    cow_root: Option<Digest32>,
    host_page_size: u32,
}

/// Pre-warmed Level 0 slot + local sandbox `VmmDriver` implementation runnable without `/dev/kvm`.
#[derive(Debug)]
pub struct LocalSandboxVmmDriver {
    state_dir: PathBuf,
    host_page_size: u32,
    warm_pool: Mutex<Vec<[u8; 16]>>,
    vms: Mutex<BTreeMap<[u8; 16], SandboxVmState>>,
    pub dax_table: Mutex<SplitDaxPinTable>,
}

impl LocalSandboxVmmDriver {
    /// Initialize sandbox driver and pre-populate `warm_slots` Level 0 pre-kernel VM IDs.
    pub fn open(state_dir: impl AsRef<Path>, warm_slots: usize, host_page_size: u32) -> FabricResult<Self> {
        let base = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(base.join("vmm/slots"))
            .map_err(|e| FabricError::Transport(format!("mkdir vmm/slots: {e}")))?;

        let mut pool = Vec::with_capacity(warm_slots);
        for i in 0..warm_slots {
            let mut slot = [0u8; 16];
            slot[0] = 0x50;
            slot[8..16].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            pool.push(slot);
        }

        Ok(Self {
            state_dir: base,
            host_page_size,
            warm_pool: Mutex::new(pool),
            vms: Mutex::new(BTreeMap::new()),
            dax_table: Mutex::new(SplitDaxPinTable::default()),
        })
    }

    /// Number of pre-warmed slots a claim can still take, so a claim that creates a VM instead of taking one is observable.
    pub async fn warm_slots_available(&self) -> usize {
        self.warm_pool.lock().await.len()
    }

    /// Inspect ELF magic (`\x7fELF`) for Level 0 declarative `BootPayloadSpec` images on disk.
    pub fn verify_elf_file(path: &Path) -> FabricResult<Digest32> {
        let bytes =
            fs::read(path).map_err(|e| FabricError::NotFound(format!("read kernel image: {e}")))?;
        let magic = bytes
            .get(0..4)
            .ok_or_else(|| FabricError::InvalidState("kernel shorter than 4 bytes".into()))?;
        if magic != ELF_MAGIC {
            return Err(FabricError::InvalidState(
                "unikernel/kernel payload missing \\x7fELF header".into(),
            ));
        }
        Ok(Digest32(*blake3::hash(&bytes).as_bytes()))
    }
}

#[async_trait]
impl VmmDriver for LocalSandboxVmmDriver {
    async fn claim_warm_vm(&self, vcpus: u32, mem_bytes: u64) -> FabricResult<[u8; 16]> {
        let vm_id = {
            let mut pool = self.warm_pool.lock().await;
            pool.pop().unwrap_or_else(|| {
                let mut id = [0u8; 16];
                id[0..8].copy_from_slice(&BootTime::now().as_millis().to_le_bytes());
                id[8] = 0x01;
                id[9..].copy_from_slice(&next_slot_number());
                id
            })
        };
        let workspace_dir = self.state_dir.join(format!("vmm/slots/{}", hex(&vm_id)));
        fs::create_dir_all(&workspace_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir vm slot: {e}")))?;

        let mut vms = self.vms.lock().await;
        vms.insert(
            vm_id,
            SandboxVmState {
                vcpus,
                mem_bytes,
                workspace_dir,
                quiesced: false,
                dax_packs: Vec::new(),
                cow_root: None,
                host_page_size: self.host_page_size,
            },
        );
        Ok(vm_id)
    }

    async fn attach_vm_payload(&self, vm_id: [u8; 16], artifact: &ArtifactRoot) -> FabricResult<()> {
        let vms = self.vms.lock().await;
        let vm = vms
            .get(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        let manifest_path = vm.workspace_dir.join("artifact_root.cbor");
        let encoded = minicbor::to_vec(artifact).map_err(|e| FabricError::Transport(e.to_string()))?;
        fs::write(&manifest_path, encoded)
            .map_err(|e| FabricError::Transport(format!("write artifact manifest: {e}")))?;
        Ok(())
    }

    async fn attach_dax_pack(&self, vm_id: [u8; 16], pack_root: Digest32) -> FabricResult<()> {
        let mut vms = self.vms.lock().await;
        let vm = vms
            .get_mut(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        let page_size = vm.host_page_size;
        vm.dax_packs.push(pack_root);
        let mut dax = self.dax_table.lock().await;
        dax.map_extent(pack_root, 4 * 1024 * 1024, page_size, true, 64 * 1024 * 1024);
        Ok(())
    }

    async fn map_private_cow(&self, vm_id: [u8; 16], cow_root: Digest32) -> FabricResult<()> {
        let mut vms = self.vms.lock().await;
        let vm = vms
            .get_mut(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        vm.cow_root = Some(cow_root);
        let page_size = vm.host_page_size;
        let mut dax = self.dax_table.lock().await;
        dax.map_extent(cow_root, 1024 * 1024, page_size, true, 64 * 1024 * 1024);
        dax.add_map_private_cow(cow_root, 1)?;
        Ok(())
    }

    async fn resize_virtio_mem(&self, vm_id: [u8; 16], plugged_bytes: u64) -> FabricResult<()> {
        let mut vms = self.vms.lock().await;
        let vm = vms
            .get_mut(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        vm.mem_bytes = plugged_bytes;
        Ok(())
    }

    async fn set_vcpu_acpi_psci(&self, vm_id: [u8; 16], enabled_vcpus: u32) -> FabricResult<()> {
        let mut vms = self.vms.lock().await;
        let vm = vms
            .get_mut(&vm_id)
            .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
        vm.vcpus = enabled_vcpus.max(1);
        Ok(())
    }

    async fn attach_display(&self, _vm_id: [u8; 16], _waypipe_socket: &str) -> FabricResult<()> {
        Ok(())
    }

    async fn rotate_non_cvm_clock_vsock(
        &self,
        _vm_id: [u8; 16],
        _boot_time: BootTime,
    ) -> FabricResult<()> {
        Ok(())
    }

    async fn multifd_precopy(&self, vm_id: [u8; 16], _dst_host: HostId) -> FabricResult<()> {
        let vms = self.vms.lock().await;
        if !vms.contains_key(&vm_id) {
            return Err(FabricError::NotFound("vm_id not found".into()));
        }
        Ok(())
    }

    async fn quiesce(&self, vm_id: [u8; 16]) -> FabricResult<()> {
        let (dax_packs, cow_root) = {
            let mut vms = self.vms.lock().await;
            let vm = vms
                .get_mut(&vm_id)
                .ok_or_else(|| FabricError::NotFound("vm_id not found".into()))?;
            vm.quiesced = true;
            (vm.dax_packs.clone(), vm.cow_root)
        };
        let mut dax = self.dax_table.lock().await;
        for d in dax_packs {
            dax.munmap(d);
        }
        if let Some(c) = cow_root {
            dax.munmap(c);
        }
        Ok(())
    }
}

/// A number that no other slot of this process has, for a slot id that also holds the time in milliseconds.
pub(crate) fn next_slot_number() -> [u8; 7] {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let [number @ .., _] = NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes();
    number
}

/// VM behind one claimed session, with the size last granted to it.
#[derive(Debug, Clone)]
struct KvmSlotState {
    vm_id: [u8; 16],
    vcpus: u32,
    memory_bytes: u64,
    /// PCI addresses of the devices that are passed through to the VM. Locked while one of them or the VM itself is on the move.
    held_devices: Arc<Mutex<BTreeSet<String>>>,
}

/// Tier B `core.kvm` `ExecutionRuntime` composing `VmmDriver` internally without leaking it to Tier A.
#[derive(Debug)]
pub struct CoreKvmRuntime<D: VmmDriver> {
    driver: D,
    host_id: HostId,
    fabric_id: fabric_schema::identity::FabricId,
    caps: RuntimeCapabilities,
    sessions: Mutex<BTreeMap<[u8; 16], KvmSlotState>>,
}

impl<D: VmmDriver> CoreKvmRuntime<D> {
    pub fn new(
        driver: D,
        host_id: HostId,
        fabric_id: fabric_schema::identity::FabricId,
        level: KvmLevel,
    ) -> Self {
        let liveness = match level {
            KvmLevel::Level0Unikernel | KvmLevel::Level1Vsock => {
                LivenessAndIdleSource::HostFlowAndProxy
            }
            KvmLevel::Level2FullGuest => LivenessAndIdleSource::GuestSocketEbpf,
        };
        let caps = RuntimeCapabilities {
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).expect("valid core.kvm"),
            supported_media_types: vec![
                MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
                MediaType(MediaType::RAW_CAS_DIR.into()),
                MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
            ],
            state_presenters: vec![
                StatePresenterKind::VmAttach,
                StatePresenterKind::PosixFuse,
                StatePresenterKind::CasDirect,
            ],
            liveness_and_idle_source: liveness,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            max_concurrent_claims: 128,
            extra: BTreeMap::new(),
        }
        .with_mobility_modes(&[
            MobilityMode::ColdCheckpoint,
            MobilityMode::LivePreCopy,
            MobilityMode::ShadowLiveRemus,
        ])
        .with_checkpoint_abi(CheckpointAbi::KvmDirtyRam)
        .with_vcpu_elasticity_mode(if cfg!(target_arch = "aarch64") {
            VcpuElasticityMode::PsciHotplug
        } else {
            VcpuElasticityMode::AcpiHotplug
        })
        .with_isolation_class(IsolationClass::HardwareVm)
        .with_guest_integration_level(match level {
            KvmLevel::Level0Unikernel => GuestIntegrationLevel::BlackBox,
            KvmLevel::Level1Vsock => GuestIntegrationLevel::CooperativeVsock,
            KvmLevel::Level2FullGuest => GuestIntegrationLevel::FullAgent,
        });
        Self {
            driver,
            host_id,
            fabric_id,
            caps,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn driver(&self) -> &D {
        &self.driver
    }

    /// The id by which [`driver`](Self::driver) knows the VM of a claimed session.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] when `handle` names no claimed session.
    pub async fn vm_id(&self, handle: &RuntimeHandle) -> FabricResult<[u8; 16]> {
        self.sessions
            .lock()
            .await
            .get(&handle.session_id)
            .map(|slot| slot.vm_id)
            .ok_or_else(|| FabricError::NotFound("session vm not claimed".into()))
    }
}

#[async_trait]
impl<D: VmmDriver + std::fmt::Debug> ExecutionRuntime for CoreKvmRuntime<D> {
    fn capabilities(&self) -> &RuntimeCapabilities {
        &self.caps
    }

    async fn claim(&self, spec: RuntimeClaimSpec) -> FabricResult<RuntimeHandle> {
        if spec.runtime_id.as_str() != RuntimeId::CORE_KVM {
            return Err(FabricError::Unsupported(format!(
                "CoreKvmRuntime handles {}, not {}",
                RuntimeId::CORE_KVM,
                spec.runtime_id.as_str()
            )));
        }
        let vcpus = spec.vcpus.max(1);
        let memory_bytes = spec.memory_bytes.max(16 * 1024 * 1024);
        let vm_id = self.driver.claim_warm_vm(vcpus, memory_bytes).await?;
        if let Err(error) = self
            .driver
            .attach_vm_payload(vm_id, &spec.artifact_root)
            .await
        {
            // No session names the VM yet, so nothing else would end it.
            self.driver.quiesce(vm_id).await?;
            return Err(error);
        }
        let wg_vip: Ipv6Addr = derive_wg_vip(self.fabric_id, &spec.entity_id);
        self.sessions.lock().await.insert(
            spec.session_id,
            KvmSlotState {
                vm_id,
                vcpus,
                memory_bytes,
                held_devices: Arc::default(),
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
        let vcpus = vcpus.max(1);
        // The lock is held across both driver calls, so a concurrent resize cannot leave the recorded size different from the VM's.
        let mut sessions = self.sessions.lock().await;
        let slot = sessions
            .get_mut(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("session vm not claimed".into()))?;
        self.driver.set_vcpu_acpi_psci(slot.vm_id, vcpus).await?;
        slot.vcpus = vcpus;
        self.driver.resize_virtio_mem(slot.vm_id, memory_bytes).await?;
        slot.memory_bytes = memory_bytes;
        Ok(())
    }

    async fn instance_status(&self, handle: &RuntimeHandle) -> FabricResult<RuntimeInstanceStatus> {
        let sessions = self.sessions.lock().await;
        let slot = sessions
            .get(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("core.kvm session not claimed".into()))?;
        Ok(RuntimeInstanceStatus {
            session_id: handle.session_id,
            active_vcpus: slot.vcpus,
            memory_bytes: slot.memory_bytes,
        })
    }

    async fn checkpoint(&self, handle: &RuntimeHandle) -> FabricResult<CheckpointHandle> {
        let vm_id = self
            .sessions
            .lock()
            .await
            .get(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("session vm not claimed".into()))?
            .vm_id;
        let digest = Digest32(*blake3::hash(&vm_id).as_bytes());
        Ok(CheckpointHandle {
            checkpoint_id: handle.session_id,
            cas_root: digest,
            taken_at_boot: BootTime::now(),
        })
    }

    async fn quiesce(&self, handle: &RuntimeHandle) -> FabricResult<()> {
        let KvmSlotState { vm_id, .. } = self
            .sessions
            .lock()
            .await
            .remove(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("session vm not claimed".into()))?;
        self.driver.quiesce(vm_id).await
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use fabric_schema::identity::{FabricId, derive_entity_id};
    use fabric_schema::runtime::BootPayloadSpec;

    fn claim_spec(kernel_digest: Digest32) -> RuntimeClaimSpec {
        let ent = derive_entity_id(b"host_pk", b"unikernel-1").unwrap();
        RuntimeClaimSpec {
            session_id: [0x22; 16],
            entity_id: ent,
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: kernel_digest.0,
                media_type: MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
                size_bytes: 1024,
                manifest_cbor: vec![0xa0],
                boot_payload: Some(BootPayloadSpec {
                    payload_kind: "unikraft".into(),
                    kernel_digest: kernel_digest.0,
                    initrd_digest: None,
                    cmdline: vec!["console=ttyS0".into()],
                    extra: BTreeMap::new(),
                }),
                extra: BTreeMap::new(),
            },
            presenter_kind: StatePresenterKind::VmAttach,
            liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            vcpus: 1,
            memory_bytes: 64 * 1024 * 1024,
            extra: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn level0_unikernel_claim_and_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let elf_path = dir.path().join("unikraft.elf");
        fs::write(&elf_path, b"\x7fELF\x02\x01\x01\x00unikraft-boot").unwrap();
        let kernel_digest = LocalSandboxVmmDriver::verify_elf_file(&elf_path).unwrap();

        let driver = LocalSandboxVmmDriver::open(dir.path(), 8, 4096).unwrap();
        let runtime = CoreKvmRuntime::new(
            driver,
            HostId([0x11; 32]),
            FabricId([0xfa, 0xb0, 0x01, 0x02, 0x03]),
            KvmLevel::Level0Unikernel,
        );
        assert_eq!(
            runtime.capabilities().liveness_and_idle_source,
            LivenessAndIdleSource::HostFlowAndProxy
        );

        let handle = runtime.claim(claim_spec(kernel_digest)).await.unwrap();
        assert_eq!(handle.runtime_id.as_str(), RuntimeId::CORE_KVM);

        runtime.resize(&handle, 2, 128 * 1024 * 1024).await.unwrap();
        let ckpt = runtime.checkpoint(&handle).await.unwrap();
        assert_ne!(ckpt.cas_root.0, [0u8; 32]);
        runtime.quiesce(&handle).await.unwrap();
    }

    #[tokio::test]
    async fn a_claim_whose_payload_is_refused_ends_its_vm() {
        let dir = tempfile::tempdir().unwrap();
        let driver = LocalSandboxVmmDriver::open(dir.path(), 1, 4096).unwrap();
        let vm_id = driver.warm_pool.lock().await[0];
        // A directory where the manifest goes makes the write fail on every platform.
        let manifest = format!("vmm/slots/{}/artifact_root.cbor", hex(&vm_id));
        fs::create_dir_all(dir.path().join(manifest)).unwrap();
        let runtime = CoreKvmRuntime::new(
            driver,
            HostId([0x11; 32]),
            FabricId([0xfa, 0xb0, 0x01, 0x02, 0x03]),
            KvmLevel::Level0Unikernel,
        );

        let refused = runtime.claim(claim_spec(Digest32([0x33; 32]))).await;
        assert!(matches!(refused, Err(FabricError::Transport(_))));
        assert!(runtime.driver().vms.lock().await[&vm_id].quiesced);
        assert!(runtime.sessions.lock().await.is_empty());
    }

    #[test]
    fn spike_s3_dax_pin_storm_and_page_size_gate() {
        let mut table = SplitDaxPinTable::default();
        let small = Digest32([0x01; 32]);
        let big = Digest32([0x02; 32]);
        assert_eq!(
            table.map_extent(small, 1024 * 1024, 4096, true, 16 * 1024 * 1024),
            DaxBackingMode::VirtioPmem
        );
        assert_eq!(
            table.map_extent(big, 8 * 1024 * 1024, 4096, true, 16 * 1024 * 1024),
            DaxBackingMode::VirtioFsDax {
                window_bytes: 16 * 1024 * 1024
            }
        );
        table.add_map_private_cow(big, 32).unwrap();

        for _ in 0..10_000 {
            assert!(!table.unlink(small));
            assert!(table.try_truncate_or_punch(big, 0).is_err());
            assert!(!table.try_evict_drop_caches(small));
            assert!(!table.try_evict_drop_caches(big));
        }
        table.munmap(small);
        assert!(!table.unlink(big));
        table.munmap(big);
        assert!(!table.try_evict_drop_caches(big)); // already removed on munmap after unlink!

        assert!(SplitDaxPinTable::validate_migration_page_size(4096, 4096).is_ok());
        assert!(SplitDaxPinTable::validate_migration_page_size(4096, 65536).is_err());
    }

    #[test]
    fn extents_are_mapped_with_dax_only_while_they_fit_the_window_together() {
        const MIB: u64 = 1024 * 1024;
        let dax = DaxBackingMode::VirtioFsDax { window_bytes: 16 * MIB };
        let mut table = SplitDaxPinTable::default();
        let map = |table: &mut SplitDaxPinTable, extent, mib| {
            table.map_extent(Digest32([extent; 32]), mib * MIB, 4096, true, 16 * MIB)
        };
        assert_eq!(map(&mut table, 1, 17), DaxBackingMode::ErofsBuffered);
        assert_eq!(map(&mut table, 2, 10), dax);
        assert_eq!(map(&mut table, 2, 10), dax, "the same extent takes no more");
        assert_eq!(map(&mut table, 3, 7), DaxBackingMode::ErofsBuffered);
        assert_eq!(map(&mut table, 4, 6), dax);
        for _ in 0..2 {
            table.munmap(Digest32([2; 32]));
        }
        assert_eq!(map(&mut table, 5, 10), dax, "an extent that is not mapped takes nothing");
    }
}
