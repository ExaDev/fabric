#![forbid(unsafe_code)]
//! Tier B macOS `ExecutionRuntime` adapters (`core.vz` & `core.hvf`), delegating strictly
//! to isolated `fabric-macos-ffi` without leaking FFI or `objc2` types to Tier A.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::path::Path;

use async_trait::async_trait;
use fabric_macos_ffi::hvf_driver::{AppleHypervisorDriver, HvfExecutionReport};
use fabric_macos_ffi::vz_driver::{AppleVirtualizationDriver, VzBootReport, VzVmConfig};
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

pub const CORE_VZ_RUNTIME_ID: &str = RuntimeId::CORE_VZ;
pub const CORE_HVF_RUNTIME_ID: &str = RuntimeId::CORE_HVF;

#[derive(Debug, Clone)]
struct VzSlotState {
    vcpus: u32,
    memory_bytes: u64,
    artifact_root: ArtifactRoot,
}

/// Tier B `core.vz` `ExecutionRuntime` backed by Apple `Virtualization.framework` (`objc2`).
#[derive(Debug)]
pub struct CoreVzRuntime {
    host_id: HostId,
    fabric_id: FabricId,
    caps: RuntimeCapabilities,
    sessions: Mutex<BTreeMap<[u8; 16], VzSlotState>>,
}

impl CoreVzRuntime {
    pub fn new(host_id: HostId, fabric_id: FabricId) -> Self {
        Self::for_arch(host_id, fabric_id, std::env::consts::ARCH)
    }

    /// Describe `core.vz` as it behaves on a host of architecture `arch`, spelt as in [`std::env::consts::ARCH`].
    ///
    /// Virtualization.framework saves VM state on Apple silicon only, and encrypts it with a key of that host. So `aarch64` advertises [`CheckpointAbi::OpaqueCasDag`] restricted to the same host, and every other architecture advertises [`CheckpointAbi::None`] and refuses [`ExecutionRuntime::checkpoint`].
    pub fn for_arch(host_id: HostId, fabric_id: FabricId, arch: &str) -> Self {
        let caps = RuntimeCapabilities {
            runtime_id: RuntimeId::new(CORE_VZ_RUNTIME_ID).expect("valid core.vz"),
            supported_media_types: vec![
                MediaType(MediaType::RAW_CAS_DIR.into()),
                MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
                MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
            ],
            state_presenters: vec![StatePresenterKind::VmAttach, StatePresenterKind::CasDirect],
            liveness_and_idle_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            max_concurrent_claims: 32,
            extra: BTreeMap::new(),
        }
        .with_mobility_modes(&[MobilityMode::ColdCheckpoint])
        .with_vcpu_elasticity_mode(VcpuElasticityMode::Fixed)
        .with_isolation_class(IsolationClass::HardwareVm);
        let caps = if arch == "aarch64" {
            caps.with_checkpoint_abi(CheckpointAbi::OpaqueCasDag)
                .with_same_host_restore_only(true)
        } else {
            caps.with_checkpoint_abi(CheckpointAbi::None)
        };
        Self {
            host_id,
            fabric_id,
            caps,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn is_supported(&self) -> bool {
        AppleVirtualizationDriver::is_supported()
    }

    pub fn is_nested_virtualization_supported(&self) -> bool {
        AppleVirtualizationDriver::is_nested_virtualization_supported()
    }

    pub async fn boot_live(
        &self,
        cfg: &VzVmConfig,
        save_state_path: Option<&Path>,
    ) -> FabricResult<VzBootReport> {
        let cfg_owned = cfg.clone();
        let save_owned = save_state_path.map(Path::to_path_buf);
        tokio::task::spawn_blocking(move || {
            AppleVirtualizationDriver::boot_and_collect_serial(&cfg_owned, save_owned.as_deref())
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join core.vz task: {e}")))?
        .map_err(FabricError::Transport)
    }
}

#[async_trait]
impl ExecutionRuntime for CoreVzRuntime {
    fn capabilities(&self) -> &RuntimeCapabilities {
        &self.caps
    }

    async fn claim(&self, spec: RuntimeClaimSpec) -> FabricResult<RuntimeHandle> {
        if spec.runtime_id.as_str() != CORE_VZ_RUNTIME_ID {
            return Err(FabricError::Unsupported(format!(
                "CoreVzRuntime handles {CORE_VZ_RUNTIME_ID}, not {}",
                spec.runtime_id.as_str()
            )));
        }
        let wg_vip: Ipv6Addr = derive_wg_vip(self.fabric_id, &spec.entity_id);
        self.sessions.lock().await.insert(
            spec.session_id,
            VzSlotState {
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
            .ok_or_else(|| FabricError::NotFound("core.vz session not claimed".into()))?;
        slot.vcpus = vcpus.max(1);
        slot.memory_bytes = memory_bytes.max(64 * 1024 * 1024);
        Ok(())
    }

    async fn instance_status(&self, handle: &RuntimeHandle) -> FabricResult<RuntimeInstanceStatus> {
        let sessions = self.sessions.lock().await;
        let slot = sessions
            .get(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("core.vz session not claimed".into()))?;
        Ok(RuntimeInstanceStatus {
            session_id: handle.session_id,
            active_vcpus: slot.vcpus,
            memory_bytes: slot.memory_bytes,
        })
    }

    async fn checkpoint(&self, handle: &RuntimeHandle) -> FabricResult<CheckpointHandle> {
        if self.caps.checkpoint_abi() == CheckpointAbi::None {
            return Err(FabricError::Unsupported(
                "core.vz saves VM state on Apple silicon only".into(),
            ));
        }
        let sessions = self.sessions.lock().await;
        let slot = sessions
            .get(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("core.vz session not claimed".into()))?;
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/core.vz/ckpt");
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
            .ok_or_else(|| FabricError::NotFound("core.vz session not claimed".into()))?;
        Ok(())
    }
}

/// Tier B `core.hvf` `ExecutionRuntime` backed by Apple `Hypervisor.framework` (Level 0 + dirty RAM).
#[derive(Debug)]
pub struct CoreHvfRuntime {
    host_id: HostId,
    fabric_id: FabricId,
    caps: RuntimeCapabilities,
    sessions: Mutex<BTreeMap<[u8; 16], VzSlotState>>,
}

impl CoreHvfRuntime {
    pub fn new(host_id: HostId, fabric_id: FabricId) -> Self {
        let caps = RuntimeCapabilities {
            runtime_id: RuntimeId::new(CORE_HVF_RUNTIME_ID).expect("valid core.hvf"),
            supported_media_types: vec![MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into())],
            state_presenters: vec![StatePresenterKind::VmAttach, StatePresenterKind::CasDirect],
            liveness_and_idle_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            max_concurrent_claims: 64,
            extra: BTreeMap::new(),
        }
        .with_isolation_class(IsolationClass::HardwareVm)
        .with_mobility_modes(&[MobilityMode::ColdCheckpoint])
        .with_checkpoint_abi(CheckpointAbi::OpaqueCasDag);
        Self {
            host_id,
            fabric_id,
            caps,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn run_dirty_ram_smoke(&self) -> FabricResult<HvfExecutionReport> {
        AppleHypervisorDriver::execute_arm64_dirty_ram_smoke().map_err(FabricError::Transport)
    }
}

#[async_trait]
impl ExecutionRuntime for CoreHvfRuntime {
    fn capabilities(&self) -> &RuntimeCapabilities {
        &self.caps
    }

    async fn claim(&self, spec: RuntimeClaimSpec) -> FabricResult<RuntimeHandle> {
        if spec.runtime_id.as_str() != CORE_HVF_RUNTIME_ID {
            return Err(FabricError::Unsupported(format!(
                "CoreHvfRuntime handles {CORE_HVF_RUNTIME_ID}, not {}",
                spec.runtime_id.as_str()
            )));
        }
        let wg_vip: Ipv6Addr = derive_wg_vip(self.fabric_id, &spec.entity_id);
        self.sessions.lock().await.insert(
            spec.session_id,
            VzSlotState {
                vcpus: spec.vcpus.max(1),
                memory_bytes: spec.memory_bytes.max(16 * 1024 * 1024),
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
            .ok_or_else(|| FabricError::NotFound("core.hvf session not claimed".into()))?;
        slot.vcpus = vcpus.max(1);
        slot.memory_bytes = memory_bytes.max(16 * 1024 * 1024);
        Ok(())
    }

    async fn instance_status(&self, handle: &RuntimeHandle) -> FabricResult<RuntimeInstanceStatus> {
        let sessions = self.sessions.lock().await;
        let slot = sessions
            .get(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("core.hvf session not claimed".into()))?;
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
            .ok_or_else(|| FabricError::NotFound("core.hvf session not claimed".into()))?;
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/core.hvf/ckpt");
        h.update(&handle.session_id);
        h.update(&slot.artifact_root.root_hash);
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
            .ok_or_else(|| FabricError::NotFound("core.hvf session not claimed".into()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fabric_schema::identity::derive_entity_id;

    fn vz_claim() -> RuntimeClaimSpec {
        RuntimeClaimSpec {
            session_id: [0x10; 16],
            entity_id: derive_entity_id(b"pk", b"s1").unwrap(),
            runtime_id: RuntimeId::new(CORE_VZ_RUNTIME_ID).unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: [0x11; 32],
                media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
                size_bytes: 1024,
                manifest_cbor: vec![0xa0],
                boot_payload: None,
                extra: BTreeMap::new(),
            },
            presenter_kind: StatePresenterKind::VmAttach,
            liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            vcpus: 2,
            memory_bytes: 128 * 1024 * 1024,
            extra: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn core_vz_checkpoints_only_on_apple_silicon_and_only_for_the_same_host() {
        let fid = FabricId([1, 2, 3, 4, 5]);
        let hid = HostId([0xaa; 32]);

        let arm = CoreVzRuntime::for_arch(hid, fid, "aarch64");
        assert_eq!(arm.capabilities().checkpoint_abi(), CheckpointAbi::OpaqueCasDag);
        assert_eq!(arm.capabilities().same_host_restore_only(), Ok(Some(true)));
        let handle = arm.claim(vz_claim()).await.unwrap();
        assert!(arm.checkpoint(&handle).await.is_ok());

        let intel = CoreVzRuntime::for_arch(hid, fid, "x86_64");
        assert_eq!(intel.capabilities().checkpoint_abi(), CheckpointAbi::None);
        assert_eq!(intel.capabilities().same_host_restore_only(), Ok(None));
        let handle = intel.claim(vz_claim()).await.unwrap();
        assert!(matches!(
            intel.checkpoint(&handle).await,
            Err(FabricError::Unsupported(_))
        ));
    }

    #[tokio::test]
    async fn core_vz_and_hvf_runtimes_implement_execution_runtime() {
        let fid = FabricId([1, 2, 3, 4, 5]);
        let hid = HostId([0xaa; 32]);
        let ent = derive_entity_id(b"pk", b"s1").unwrap();

        let vz = CoreVzRuntime::for_arch(hid, fid, "aarch64");
        assert_eq!(vz.capabilities().runtime_id.as_str(), CORE_VZ_RUNTIME_ID);
        let h_vz = vz
            .claim(vz_claim())
            .await
            .unwrap();
        let ck_vz = vz.checkpoint(&h_vz).await.unwrap();
        assert_ne!(ck_vz.cas_root.0, [0; 32]);
        vz.quiesce(&h_vz).await.unwrap();

        let hvf = CoreHvfRuntime::new(hid, fid);
        assert_eq!(hvf.capabilities().runtime_id.as_str(), CORE_HVF_RUNTIME_ID);
        let h_hvf = hvf
            .claim(RuntimeClaimSpec {
                session_id: [0x20; 16],
                entity_id: ent,
                runtime_id: RuntimeId::new(CORE_HVF_RUNTIME_ID).unwrap(),
                artifact_root: ArtifactRoot {
                    root_hash: [0x22; 32],
                    media_type: MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
                    size_bytes: 512,
                    manifest_cbor: vec![0xa0],
                    boot_payload: None,
                    extra: BTreeMap::new(),
                },
                presenter_kind: StatePresenterKind::VmAttach,
                liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
                attestation_profile: AttestationProfile::SignedArtifactOnly,
                vcpus: 1,
                memory_bytes: 64 * 1024 * 1024,
                extra: BTreeMap::new(),
            })
            .await
            .unwrap();
        let ck_hvf = hvf.checkpoint(&h_hvf).await.unwrap();
        assert_ne!(ck_hvf.cas_root.0, [0; 32]);
        hvf.quiesce(&h_hvf).await.unwrap();
    }
}
