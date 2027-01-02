//! Runtime-neutral execution descriptions (`RuntimeId`, `ArtifactRoot`,
//! `BootPayloadSpec`, `RuntimeCapabilities`).
//!
//! Strictly free of `VmmDriver`, OCI crate types, or FUSE/POSIX kernel structs
//! so Tier A scheduling/control crates never couple to OCI or KVM internals.

use crate::SchemaError;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Open runtime identifier (`core.kvm` or `ext.<org>/<name>`). Never a closed enum.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct RuntimeId(String);

impl RuntimeId {
    /// Unified pure-Rust ARM64 `rust-vmm` (`kvm` + `hvf`) microVM runtime identifier.
    pub const CORE_VMM: &'static str = "core.vmm";

    /// Core KVM microVM runtime identifier.
    pub const CORE_KVM: &'static str = "core.kvm";

    /// macOS `Virtualization.framework` microVM runtime identifier.
    pub const CORE_VZ: &'static str = "core.vz";

    /// Legacy macOS `Hypervisor.framework` Level 0 runtime identifier (superseded by `core.vmm`).
    pub const CORE_HVF: &'static str = "core.hvf";

    /// Validate and construct an open runtime identifier (`core.*` or `ext.<org>/<name>`).
    pub fn new(raw: impl Into<String>) -> Result<Self, SchemaError> {
        let s = raw.into();
        if s.starts_with("core.") && s.len() > "core.".len() {
            return Ok(Self(s));
        }
        if let Some(rest) = s.strip_prefix("ext.") {
            if let Some((org, name)) = rest.split_once('/') {
                if !org.is_empty() && !name.is_empty() {
                    return Ok(Self(s));
                }
            }
        }
        Err(SchemaError::InvalidRuntimeId(s))
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How state artifacts are exposed to an execution runtime.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode)]
pub enum StatePresenterKind {
    #[n(0)]
    CasDirect,
    #[n(1)]
    VmAttach,
    #[n(2)]
    PosixFuse,
    #[n(3)]
    Custom(#[n(0)] String),
}

/// How `fabric-sched` / `fabric-proxy` observe runtime liveness and idle transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum LivenessAndIdleSource {
    /// Driven externally from network flow + proxy socket/stream timers (e.g. Unikraft / Level 0).
    #[n(0)]
    HostFlowAndProxy,
    /// Driven by guest-side eBPF socket/exec hooks (`remexec`/`sockbridge`, e.g. `core.kvm` Level 2).
    #[n(1)]
    GuestSocketEbpf,
    /// Explicitly pushed over `/run/fabric/runtimes/*.sock` by an out-of-tree plugin.
    #[n(2)]
    RuntimeReported,
}

/// Attestation mechanism expected by `AttestationVerifier` for a runtime/workload.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
pub enum AttestationProfile {
    #[n(0)]
    HardwareTeeQuote {
        #[n(1)]
        tee_kind: String,
    },
    #[n(1)]
    SignedArtifactOnly,
    #[n(2)]
    SignedWorkerQuote,
}

/// How far a workload trusts the hosts that run it with its memory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
#[serde(rename_all = "kebab-case")]
pub enum ConfidentialPosture {
    /// Any host that the other rules admit.
    #[default]
    #[n(0)]
    Standard,
    /// An attested confidential VM, or a host of the owner of the workload.
    #[n(1)]
    Opportunistic,
    /// Only an attested confidential VM.
    #[n(2)]
    Required,
}

/// Open media type identifier (`application/vnd.*`) decoupling CAS artifacts from OCI.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct MediaType(pub String);

impl MediaType {
    pub const UNIKRAFT_KERNEL_ELF: &'static str = "application/vnd.unikraft.kernel+elf";
    pub const OCI_IMAGE_MANIFEST: &'static str = "application/vnd.oci.image.manifest.v1+json";
    pub const RAW_CAS_DIR: &'static str = "application/vnd.fabric.cas.tree+cbor";
}

/// Declarative boot payload for Level 0–2 kernels / unikernels (Unikraft, Linux, etc.)
/// so adding a new unikernel flavor requires zero repo/code changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct BootPayloadSpec {
    #[n(1)]
    pub payload_kind: String,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub kernel_digest: [u8; 32],
    #[cbor(n(3), with = "minicbor::bytes")]
    pub initrd_digest: Option<[u8; 32]>,
    #[n(4)]
    pub cmdline: Vec<String>,
    #[cbor(n(5), with = "crate::extension_bag")]
    pub extra: BTreeMap<String, Vec<u8>>,
}

/// Path inside a guest initramfs where the host writes the [`GuestRunSpec`] JSON document that
/// `fabric-guest-init` executes when the kernel command line carries `fabric.run=<path>`.
pub const GUEST_RUN_SPEC_PATH: &str = "/fabric/run.json";

/// Line prefixes `fabric-guest-init` writes to the guest console while running a [`GuestRunSpec`].
/// Each stream line is `<prefix><lowercase hex of up to 4096 payload bytes>`; the exit line carries
/// the decimal exit status (`128 + signal` when the process was killed by a signal).
pub const GUEST_RUN_STDOUT_PREFIX: &str = "FABRIC_STDOUT:";
pub const GUEST_RUN_STDERR_PREFIX: &str = "FABRIC_STDERR:";
pub const GUEST_RUN_EXIT_PREFIX: &str = "FABRIC_EXIT:";

/// Command a guest PID 1 runs to completion before powering the microVM off.
///
/// Serialised as JSON (not CBOR) because it is a human-inspectable file inside the initramfs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestRunSpec {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: String,
}

/// Content-addressed artifact descriptor handed cleanly between Tier A, Tier B, and Tier C.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct ArtifactRoot {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub root_hash: [u8; 32],
    #[n(2)]
    pub media_type: MediaType,
    #[n(3)]
    pub size_bytes: u64,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub manifest_cbor: Vec<u8>,
    #[n(5)]
    pub boot_payload: Option<BootPayloadSpec>,
    #[cbor(n(6), with = "crate::extension_bag")]
    pub extra: BTreeMap<String, Vec<u8>>,
}

/// Supported VM mobility / failover modes advertised via `RuntimeCapabilities::extra`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum MobilityMode {
    #[n(0)]
    ColdCheckpoint,
    #[n(1)]
    LivePreCopy,
    #[n(2)]
    ShadowLiveRemus,
}

/// Wire ABI for live memory/device checkpoint streams advertised via `RuntimeCapabilities::extra`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum CheckpointAbi {
    #[n(0)]
    None,
    #[n(1)]
    OpaqueCasDag,
    #[n(2)]
    KvmDirtyRam,
    #[n(3)]
    UnifiedArm64Vmm,
}

/// High-availability replication mode for a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum HaMode {
    #[n(0)]
    DefaultNonLockstep,
    #[n(1)]
    ShadowLive,
}

/// How a runtime changes the number of vCPUs that run in a live VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum VcpuElasticityMode {
    /// The boot-time vCPU count never changes.
    #[n(0)]
    Fixed,
    /// Arm guests bring vCPUs up and down through PSCI `CPU_ON` and `CPU_OFF`.
    #[n(1)]
    PsciHotplug,
    /// x86 guests add and remove vCPUs through ACPI.
    #[n(2)]
    AcpiHotplug,
    /// The VM keeps the origin's `max_vcpus`, and the guest confines itself to a cpuset of them after it moves to different silicon.
    #[n(3)]
    OriginMaxVcpusCpuset,
}

/// Boundary between a workload and its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum IsolationClass {
    /// A sandboxed process that shares the host kernel.
    #[n(0)]
    ProcessSandbox,
    /// A hardware-virtualised VM whose memory the host can read.
    #[n(1)]
    HardwareVm,
    /// A VM whose memory a TEE hides from the host.
    #[n(2)]
    ConfidentialVm,
}

/// How far the guest cooperates with the fabric, as Levels 0 to 2 of the architecture.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(index_only)]
pub enum GuestIntegrationLevel {
    /// Level 0: an unmodified guest with nothing injected.
    #[n(0)]
    BlackBox,
    /// Level 1: the guest speaks the `virtio-vsock` control port.
    #[n(1)]
    CooperativeVsock,
    /// Level 2: a Linux guest that runs the full guest agent.
    #[n(2)]
    FullAgent,
}

/// Clock and counters behind the resource usage a runtime reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum MeteringSource {
    /// Host wall-clock time multiplied by the allocated slot cap.
    #[n(0)]
    WallClockSlotCap,
    /// Hardware performance counters that the host reads.
    #[n(1)]
    HardwareCounter,
    /// An attested TEE clock, such as SEV-SNP `SecureTSC`.
    #[n(2)]
    TeeSecureClock,
}

pub const VCPU_ELASTICITY_MODE_EXTRA_KEY: &str = "vcpu_elasticity_mode";
pub const SAME_HOST_RESTORE_ONLY_EXTRA_KEY: &str = "same_host_restore_only";
pub const ISOLATION_CLASS_EXTRA_KEY: &str = "isolation_class";
pub const GUEST_INTEGRATION_LEVEL_EXTRA_KEY: &str = "guest_integration_level";
pub const METERING_SOURCE_EXTRA_KEY: &str = "metering_source";
pub const ATTESTATION_PROFILES_EXTRA_KEY: &str = "attestation_profiles";
pub const MOBILITY_MODES_EXTRA_KEY: &str = "mobility_modes";
pub const CHECKPOINT_ABI_EXTRA_KEY: &str = "checkpoint_abi";

/// Capabilities reported by any `ExecutionRuntime` (`core.kvm` or `ext.<org>/*` plugin).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct RuntimeCapabilities {
    #[n(1)]
    pub runtime_id: RuntimeId,
    #[n(2)]
    pub supported_media_types: Vec<MediaType>,
    #[n(3)]
    pub state_presenters: Vec<StatePresenterKind>,
    #[n(4)]
    pub liveness_and_idle_source: LivenessAndIdleSource,
    #[n(5)]
    pub attestation_profile: AttestationProfile,
    #[n(6)]
    pub max_concurrent_claims: u32,
    #[cbor(n(7), with = "crate::extension_bag")]
    pub extra: BTreeMap<String, Vec<u8>>,
}

impl RuntimeCapabilities {
    fn with_extra<T: Encode<()>>(mut self, key: &str, value: T) -> Self {
        let encoded = minicbor::to_vec(value).expect("writing CBOR to a Vec cannot fail");
        self.extra.insert(key.to_string(), encoded);
        self
    }

    fn typed_extra<T>(&self, key: &str) -> Result<Option<T>, SchemaError>
    where
        T: for<'b> Decode<'b, ()>,
    {
        self.extra
            .get(key)
            .map(|raw| {
                minicbor::decode(raw).map_err(|err| SchemaError::CborDecode(format!("{key}: {err}")))
            })
            .transpose()
    }

    /// Declare how the runtime changes the number of vCPUs of a live VM.
    pub fn with_vcpu_elasticity_mode(self, mode: VcpuElasticityMode) -> Self {
        self.with_extra(VCPU_ELASTICITY_MODE_EXTRA_KEY, mode)
    }

    /// Declared `vcpu_elasticity_mode`, or `None` when the runtime does not state it.
    ///
    /// # Errors
    ///
    /// [`SchemaError::CborDecode`] when the entry is present but malformed.
    pub fn vcpu_elasticity_mode(&self) -> Result<Option<VcpuElasticityMode>, SchemaError> {
        self.typed_extra(VCPU_ELASTICITY_MODE_EXTRA_KEY)
    }

    /// Declare whether a checkpoint restores only on the host that took it.
    pub fn with_same_host_restore_only(self, restricted: bool) -> Self {
        self.with_extra(SAME_HOST_RESTORE_ONLY_EXTRA_KEY, restricted)
    }

    /// Declared `same_host_restore_only`, or `None` when the runtime does not state it.
    ///
    /// # Errors
    ///
    /// [`SchemaError::CborDecode`] when the entry is present but malformed.
    pub fn same_host_restore_only(&self) -> Result<Option<bool>, SchemaError> {
        self.typed_extra(SAME_HOST_RESTORE_ONLY_EXTRA_KEY)
    }

    /// Declare the boundary between a workload and its host.
    pub fn with_isolation_class(self, class: IsolationClass) -> Self {
        self.with_extra(ISOLATION_CLASS_EXTRA_KEY, class)
    }

    /// Declared `isolation_class`, or `None` when the runtime does not state it.
    ///
    /// # Errors
    ///
    /// [`SchemaError::CborDecode`] when the entry is present but malformed.
    pub fn isolation_class(&self) -> Result<Option<IsolationClass>, SchemaError> {
        self.typed_extra(ISOLATION_CLASS_EXTRA_KEY)
    }

    /// Declare how far the guest cooperates with the fabric.
    pub fn with_guest_integration_level(self, level: GuestIntegrationLevel) -> Self {
        self.with_extra(GUEST_INTEGRATION_LEVEL_EXTRA_KEY, level)
    }

    /// Declared `guest_integration_level`, or `None` when the runtime does not state it.
    ///
    /// # Errors
    ///
    /// [`SchemaError::CborDecode`] when the entry is present but malformed.
    pub fn guest_integration_level(&self) -> Result<Option<GuestIntegrationLevel>, SchemaError> {
        self.typed_extra(GUEST_INTEGRATION_LEVEL_EXTRA_KEY)
    }

    /// Declare what the reported resource usage is measured with.
    pub fn with_metering_source(self, source: MeteringSource) -> Self {
        self.with_extra(METERING_SOURCE_EXTRA_KEY, source)
    }

    /// Declared `metering_source`, or `None` when the runtime does not state it.
    ///
    /// # Errors
    ///
    /// [`SchemaError::CborDecode`] when the entry is present but malformed.
    pub fn metering_source(&self) -> Result<Option<MeteringSource>, SchemaError> {
        self.typed_extra(METERING_SOURCE_EXTRA_KEY)
    }

    /// Declare attestation profiles the runtime supports beside its primary `attestation_profile`.
    pub fn with_attestation_profiles(self, profiles: &[AttestationProfile]) -> Self {
        self.with_extra(ATTESTATION_PROFILES_EXTRA_KEY, profiles)
    }

    /// Declared `attestation_profiles`, or `None` when the runtime does not state it.
    ///
    /// # Errors
    ///
    /// [`SchemaError::CborDecode`] when the entry is present but malformed.
    pub fn attestation_profiles(&self) -> Result<Option<Vec<AttestationProfile>>, SchemaError> {
        self.typed_extra(ATTESTATION_PROFILES_EXTRA_KEY)
    }

    /// Attach backward-compatible `mobility_modes` metadata inside `extra`.
    pub fn with_mobility_modes(self, modes: &[MobilityMode]) -> Self {
        self.with_extra(MOBILITY_MODES_EXTRA_KEY, modes)
    }

    /// Decode `mobility_modes` metadata from `extra`, defaulting to `[ColdCheckpoint]` if absent.
    pub fn mobility_modes(&self) -> Vec<MobilityMode> {
        self.extra
            .get(MOBILITY_MODES_EXTRA_KEY)
            .and_then(|raw| minicbor::decode::<Vec<MobilityMode>>(raw).ok())
            .unwrap_or_else(|| vec![MobilityMode::ColdCheckpoint])
    }

    /// Attach backward-compatible `checkpoint_abi` metadata inside `extra`.
    pub fn with_checkpoint_abi(self, abi: CheckpointAbi) -> Self {
        self.with_extra(CHECKPOINT_ABI_EXTRA_KEY, abi)
    }

    /// Decode `checkpoint_abi` metadata from `extra`, defaulting to `CheckpointAbi::None` if absent.
    pub fn checkpoint_abi(&self) -> CheckpointAbi {
        self.extra
            .get(CHECKPOINT_ABI_EXTRA_KEY)
            .and_then(|raw| minicbor::decode::<CheckpointAbi>(raw).ok())
            .unwrap_or(CheckpointAbi::None)
    }
}
