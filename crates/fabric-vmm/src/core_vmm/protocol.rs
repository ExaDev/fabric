//! Framed `minicbor` `AF_UNIX` protocol for the isolated per-VM `fabric-vmm-worker` process.

use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use fabric_schema::arm64_state::{CoreVmmHostProfile, CoreVmmSnapshot};
use fabric_schema::cpu_abi::PoolVmLimits;
use fabric_schema::runtime::VcpuElasticityMode;

use crate::core_vmm::frame_hold::FrameHoldChange;
use crate::workspace_changes::MarkedPath;

/// Boot specification for one unified `core.vmm` ARM64 microVM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CoreVmmBootSpec {
    #[n(0)]
    pub kernel_path: String,
    #[n(1)]
    pub initrd_path: Option<String>,
    #[n(2)]
    pub cmdline: String,
    #[n(3)]
    pub vcpus: u32,
    #[n(4)]
    pub memory_bytes: u64,
    #[n(5)]
    pub disk_path: Option<String>,
    #[n(6)]
    pub disk_readonly: bool,
    #[n(7)]
    pub workspace_dir: Option<String>,
    #[n(8)]
    pub vsock_socket: Option<String>,
    #[n(9)]
    pub net_socket: Option<String>,
    #[n(10)]
    pub serial_log: Option<String>,
    #[n(11)]
    pub guest_cid: u64,
    /// When false, boots a Level 0 black-box guest (no injected guest agent / vsock required).
    #[n(12)]
    pub enable_vsock: bool,
    /// Use canonical `24 MHz` `arm,armv7-timer-mem` MMIO timer for cross-OS Linux migration.
    #[n(13)]
    pub use_mmio_timer_24mhz: bool,
    /// Maximum elastic vCPU topology exposed in FDT/GICv3 for live hotplug (`M22-3`).
    #[n(14)]
    pub max_vcpus: Option<u32>,
    /// Maximum elastic memory ceiling (base + sparse `virtio-mem` region, `M22-3`).
    #[n(15)]
    pub max_memory_bytes: Option<u64>,
    /// What the hosts allow that the VM may move to later. Without it the VM takes what its first host allows. A restored VM keeps the limits of its boot.
    #[n(16)]
    pub pool_limits: Option<PoolVmLimits>,
    /// How the VM uses `vcpus` of `max_vcpus`. Without it the others are offline until the guest brings them up.
    #[n(17)]
    pub elasticity: Option<VcpuElasticityMode>,
    /// The capacity of a sparse virtio-blk disk for swap, whose pages the daemon behind `vsock_socket` keeps. It can be more than the guest uses.
    #[n(18)]
    pub swap_bytes: Option<u64>,
    /// A file that no one changes while the VM runs, which the guest reads through a virtio-pmem device in the page cache of the host.
    #[n(19)]
    pub dax_image_path: Option<String>,
    /// How many bytes of files the guest may have mapped so. A confidential guest has none.
    #[n(20)]
    pub dax_window_max: u64,
}

impl CoreVmmBootSpec {
    /// Whether all vCPUs of the VM are online, and the host holds them to the time of `vcpus` processors.
    pub fn shares_time(&self) -> bool {
        self.elasticity == Some(VcpuElasticityMode::OriginMaxVcpusCpuset)
    }

    /// Whether the VM has a network device. A black-box guest can be reached by nothing else.
    #[cfg(unix)]
    pub(super) fn has_network(&self) -> bool {
        self.net_socket.is_some() || !self.enable_vsock
    }
}

/// Control request sent over `AF_UNIX` to `fabric-vmm-worker`.
#[derive(Debug, Clone, Encode, Decode)]
pub enum CoreVmmWorkerReq {
    #[n(0)]
    Ping,
    /// The profile of the running VM, or without one that of the host alone.
    #[n(1)]
    HostProfile,
    #[n(2)]
    Boot {
        #[n(0)]
        spec: CoreVmmBootSpec,
    },
    #[n(3)]
    Pause,
    #[n(4)]
    Resume,
    #[n(5)]
    EnableDirtyLog,
    #[n(6)]
    TakeDirtyRamPages,
    #[n(7)]
    Snapshot {
        #[n(0)]
        out_dir: String,
    },
    #[n(8)]
    Restore {
        #[n(0)]
        snap_dir: String,
        #[n(1)]
        spec: CoreVmmBootSpec,
        #[n(2)]
        resume: bool,
        /// The generation of a VM that is a copy of the one that was saved, which may run too. The kernel of its guest draws new random numbers for it. One that moves keeps its generation.
        #[n(3)]
        generation: Option<[u8; 16]>,
    },
    #[n(9)]
    TestLevel0Paging {
        #[n(0)]
        offset_bytes: u64,
    },
    /// Say whether a shadow of the VM is kept, which needs all of its memory here and what changes in its workspace.
    #[n(10)]
    SetShadowLiveActive {
        #[n(0)]
        active: bool,
    },
    #[n(11)]
    Shutdown,
    /// Write the RAM of the running VM, without the pages that its guest says it does not use if [`Self::EnableDirtyLog`] came before. [`CoreVmmWorkerResp::RamDumped`] answers it.
    #[n(12)]
    DumpRamLive {
        #[n(0)]
        out_path: String,
    },
    #[n(13)]
    TakeDirtyRamDelta {
        #[n(0)]
        out_path: String,
    },
    #[n(14)]
    SnapshotDelta {
        #[n(0)]
        out_dir: String,
        #[n(1)]
        resume_after: bool,
        #[n(2)]
        full_ram: bool,
    },
    #[n(15)]
    ResizeMemory {
        #[n(0)]
        target_memory_bytes: u64,
    },
    #[n(16)]
    SetBalloon {
        #[n(0)]
        inflate_bytes: u64,
    },
    #[n(17)]
    MemoryStatus,
    /// Give the running VM the host file or directory `source` as the entry `name` of its virtio-fs device `BINDS_TAG`.
    #[n(18)]
    AttachShare {
        #[n(0)]
        name: String,
        #[n(1)]
        source: String,
        #[n(2)]
        read_only: bool,
    },
    /// Take the entry `name` of that device away from the VM.
    #[n(19)]
    DetachShare {
        #[n(0)]
        name: String,
    },
    /// Change what becomes of the frames that the guest sends.
    #[n(20)]
    HoldFrames {
        #[n(0)]
        change: FrameHoldChange,
    },
    /// Let the vCPUs of the running VM have the time of `active_vcpus` processors, on a host without control groups. Only for a VM with [`CoreVmmBootSpec::shares_time`].
    #[n(21)]
    SetCpuBudget {
        #[n(0)]
        active_vcpus: u32,
    },
    /// What the guest changed in its workspace since the last such request, or everything after [`Self::SetShadowLiveActive`]. The worker forgets it with this. [`CoreVmmWorkerResp::WorkspaceChanges`] answers it.
    #[n(22)]
    TakeWorkspaceChanges,
}

/// Control response returned by `fabric-vmm-worker`.
#[derive(Debug, Clone, Encode, Decode)]
pub enum CoreVmmWorkerResp {
    #[n(0)]
    Ack,
    #[n(1)]
    HostProfile(#[n(0)] Box<CoreVmmHostProfile>),
    #[n(2)]
    DirtyPages(#[n(0)] Vec<u64>),
    #[n(3)]
    SnapshotDone {
        #[n(0)]
        state_bytes: u64,
        #[n(1)]
        ram_bytes: u64,
        #[n(2)]
        snapshot: Box<CoreVmmSnapshot>,
    },
    #[n(4)]
    PagingReport {
        #[n(0)]
        evicted: u64,
        #[n(1)]
        fault_ins: u64,
        #[n(2)]
        roundtrip_ok: bool,
        #[n(3)]
        detail: String,
    },
    #[n(5)]
    Error(#[n(0)] String),
    #[n(6)]
    DirtyDeltaDone {
        #[n(0)]
        page_count: u64,
        #[n(1)]
        bytes: u64,
    },
    #[n(7)]
    MemoryStatus {
        #[n(0)]
        base_bytes: u64,
        #[n(1)]
        plugged_bytes: u64,
        #[n(2)]
        requested_bytes: u64,
        #[n(3)]
        max_bytes: u64,
        #[n(4)]
        balloon_bytes: u64,
    },
    #[n(8)]
    RamDumped {
        /// How much RAM was left out because the guest does not use it.
        #[n(0)]
        free_page_bytes: u64,
    },
    #[n(9)]
    WorkspaceChanges(#[n(0)] Vec<MarkedPath>),
}
