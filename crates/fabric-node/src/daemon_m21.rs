//! Milestone M21 daemon methods:
//! - Unified pure-Rust `core.vmm` (`kvm` + macOS `hvf`) ARM64 microVM lifecycle
//! - Parallel direct LAN/Thunderbolt underlay probing for `< 2 ms` `shadow_live` admission
//! - Cross-OS (`macOS ARM64 <-> Linux ARM64`) live pre-copy RAM migration (`M21-4`)
//! - Cross-OS 1-to-1 Active/Shadow Remus-style crash survival (`M21-5`)
//! - Level 0 black-box `virtio-net` L2/TCP SSH bridge (`CoreVmmNetBridge`)
//! - Live Level 0 host-level remote RAM paging RPC (`M21-3`)

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fabric_schema::arm64_state::{
    CORE_VMM_HOTPLUG_PAGE_BIT, CoreVmmHostProfile, GuestTimerSource, validate_core_vmm_migration_pair,
};
use fabric_schema::clock::BootTime;
use fabric_schema::cpu_abi::{Arm64HostCpu, GuestOrigin, PoolVmLimits, choose_vcpu_elasticity};
use fabric_schema::guest_rpc::GuestAgentReq;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{GuestIntegrationLevel, HaMode, IsolationClass, VcpuElasticityMode};
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::core_vmm::driver::{ISOLATION_CLASS, call_worker};
use fabric_vmm::core_vmm::protocol::{CoreVmmBootSpec, CoreVmmWorkerReq, CoreVmmWorkerResp};
use fabric_vmm::core_vmm::virtio::{NAMELESS_BYTES_MAX, SAVED_PATHS_BYTES_MAX};
use fabric_vmm::workspace_steps::WorkspaceStep;
use minicbor::{Decode, Encode};
use overwire::derive_vm_vip;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

#[cfg(unix)]
type FleetListener = UnixListener;
#[cfg(not(unix))]
type FleetListener = ();
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};

use crate::node_bound::size_of_disk;
use crate::daemon::{
    DaemonControlResp, DaemonVmInfo, FabricDaemon, MAX_DAEMON_FRAME_LEN, PeerEntry, PeerFrameEnvelope, PeerFrameOp,
    RemoteVmRoute, TrackedDaemonVm, compute_local_ws_hash, hex_encode, read_framed_bytes,
    sign_peer_frame, write_framed_bytes,
};
use crate::daemon_m20::{
    DiskBlockEntry, MIG_DISK_BLOCK_BYTES, RAM_PAGE_BYTES, RamPageEntry, ShadowEpochAckResp, ShadowSessionState,
    apply_disk_blocks_1mb, apply_ram_pages_to_file, clone_base_disk_if_missing,
    hash_disk_blocks_1mb, read_dirty_disk_blocks_1mb, write_atomic_local,
};
use crate::l2_tcp_bridge::{Ended, bridge_l2_tcp_stream};
use crate::daemon_swap::{HANDOVER_BATCH, HandoverExtent, SwapHandover};
use crate::epoch_disk::EpochDisk;
use crate::gpu_rpc::GpuLease;
use crate::host_scheduler::GuestRoom;
use crate::offload::GUEST_ATTESTATION;
#[cfg(unix)]
use crate::output_hold::HeldStream;
use crate::epoch_workspace::{EpochWorkspace, STEP_BYTES_PER_BATCH, apply_steps};
use crate::shadow_epoch::{DISK_BLOCKS_PER_BATCH, EpochPart, Unacknowledged};
use crate::shadow_lease::{PrimaryLease, TIMING, VmStopped, WorkerPower};
use crate::shadow_live::{
    ShadowLivePolicy, ShadowLiveStatus,
    evaluate_shadow_live_admission,
};
use crate::shadow_pacing::{EpochPacer, EpochSent};
use crate::shadow_votes::ShadowVoters;
use crate::sizing::MAX_FLEET_SWAP_BYTES;
use crate::stop_signal::StopSignal;
use crate::swap_tier::SWAP_EXTENT_BYTES;
use crate::usage_receipts::parse_vm_id;
use crate::workspace::{WorkspaceBundleManifest, owner_store};

const CORE_VMM_PAGES_PER_BATCH: usize = 512; // 2 MiB per RPC frame (< 16 MiB limit)
/// What the last frame of an epoch has besides the parts that are counted below: the state of the processors and devices, and what surrounds each part.
const REST_OF_EPOCH_FRAME: usize = 1024 * 1024;
const _: () = assert!(
    CORE_VMM_PAGES_PER_BATCH * RAM_PAGE_BYTES
        + DISK_BLOCKS_PER_BATCH * MIG_DISK_BLOCK_BYTES
        + HANDOVER_BATCH * SWAP_EXTENT_BYTES as usize
        + STEP_BYTES_PER_BATCH
        + NAMELESS_BYTES_MAX
        + SAVED_PATHS_BYTES_MAX
        + REST_OF_EPOCH_FRAME
        <= MAX_DAEMON_FRAME_LEN
);
/// How long after the last request of its source a non-shadow core.vmm migration staging entry is reaped.
const CORE_VMM_STAGING_STALE_MS: u64 = 120_000;

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CoreVmmMigBeginReq {
    #[n(0)]
    pub mig_id: String,
    #[n(1)]
    pub vm_name: String,
    #[n(2)]
    pub vcpus: u32,
    #[n(3)]
    pub memory_bytes: u64,
    #[n(4)]
    pub disk_size: u64,
    #[n(5)]
    pub workspace_id: Option<String>,
    #[n(6)]
    pub persistent: bool,
    #[n(7)]
    pub unmodified: bool,
    #[n(8)]
    pub enable_gpu: bool,
    #[n(9)]
    pub cmdline: String,
    #[n(10)]
    pub for_shadow: bool,
    #[n(11)]
    pub shadow_peer_node: Option<String>,
    /// The `core.vmm` profile of the running guest that is sent, which the destination checks against its own before it takes anything.
    #[n(12)]
    pub source_profile: CoreVmmHostProfile,
    /// Where the guest booted. Without it the target refuses the guest.
    #[n(14)]
    pub origin: Option<GuestOrigin>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CoreVmmMigBeginResp {
    #[n(0)]
    pub dst_vm_id_hex: String,
    #[n(1)]
    pub existing_disk_hashes: Vec<Digest32>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct VirtioMemChunk {
    #[n(0)]
    pub offset: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub data: Vec<u8>,
    #[n(2)]
    pub truncate_to: Option<u64>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CoreVmmMigRamPagesReq {
    #[n(0)]
    pub mig_id: String,
    #[n(1)]
    pub round: u32,
    #[n(2)]
    pub pages: Vec<RamPageEntry>,
    #[n(3)]
    pub disk_blocks: Option<Vec<DiskBlockEntry>>,
    #[n(4)]
    pub virtio_mem_chunk: Option<VirtioMemChunk>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CoreVmmMigCutoverReq {
    #[n(0)]
    pub mig_id: String,
    #[n(1)]
    pub final_ram_pages: Vec<RamPageEntry>,
    #[n(2)]
    pub dirty_disk_blocks: Vec<DiskBlockEntry>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub state_cbor: Vec<u8>,
    #[n(4)]
    pub workspace_manifest: Option<WorkspaceBundleManifest>,
    #[n(5)]
    pub checkpoint_digest: Digest32,
    /// The GPU session that the VM takes along.
    #[n(6)]
    pub gpu: Option<GpuLease>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CoreVmmMigCutoverResp {
    #[n(0)]
    pub new_vm_id_hex: String,
    #[n(1)]
    pub restore_ms: u64,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CoreVmmShadowEpochPushReq {
    #[n(0)]
    pub vm_name: String,
    #[n(1)]
    pub mig_id: String,
    #[n(2)]
    pub epoch: u64,
    #[n(3)]
    pub ram_pages: Vec<RamPageEntry>,
    #[n(4)]
    pub disk_blocks: Vec<DiskBlockEntry>,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub state_cbor: Option<Vec<u8>>,
    #[n(7)]
    pub is_final: bool,
    #[n(8)]
    pub writable_layer2: bool,
    #[n(9)]
    pub lan_storage_domains: u32,
    #[n(10)]
    pub t_max_shadow_ms: u64,
    #[n(11)]
    pub rtt_us: u64,
    #[n(12)]
    pub primary_node: String,
    #[n(13)]
    pub fencing_token: u64,
    #[n(14)]
    pub witness_nodes: Vec<String>,
    #[n(15)]
    pub swap_extents: Vec<HandoverExtent>,
    #[n(16)]
    pub workspace_steps: Vec<WorkspaceStep>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CoreVmmNetBridgeReq {
    #[n(0)]
    pub vm_name_or_id: String,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CoreVmmTestPagingReq {
    #[n(0)]
    pub vm_name_or_id: String,
    #[n(1)]
    pub offset_bytes: u64,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CoreVmmTestPagingResp {
    #[n(0)]
    pub evicted: u64,
    #[n(1)]
    pub fault_ins: u64,
    #[n(2)]
    pub roundtrip_ok: bool,
    #[n(3)]
    pub detail: String,
}

pub(crate) struct CoreVmmMigStaging {
    /// The host that sends the VM, and the only one that may add to what is staged.
    pub source_host: HostId,
    pub dst_vm_id: [u8; 16],
    pub(crate) room: GuestRoom,
    pub dst_vm_id_hex: String,
    pub vm_name: String,
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub disk_size: u64,
    pub workspace_id: Option<String>,
    pub persistent: bool,
    pub unmodified: bool,
    pub enable_gpu: bool,
    pub cmdline: String,
    pub snap_dir: PathBuf,
    pub api_socket: PathBuf,
    pub disk_path: Option<PathBuf>,
    pub workspace_dir: PathBuf,
    pub vsock_socket: PathBuf,
    pub net_socket: PathBuf,
    pub fleet_socket: Option<PathBuf>,
    #[cfg(unix)]
    pub fleet_listener: Option<UnixListener>,
    #[cfg(not(unix))]
    pub fleet_listener: Option<()>,
    pub serial_log: PathBuf,
    /// When the source last sent something for this, on the boot clock.
    pub last_request_boot_ms: u64,
    pub for_shadow: bool,
    pub origin: GuestOrigin,
}

/// What `sender` has staged as `mig_id`, which its request keeps from being reaped.
pub(crate) fn staged_by<'a>(
    staging: &'a mut std::collections::BTreeMap<String, CoreVmmMigStaging>,
    mig_id: &str,
    sender: HostId,
) -> Option<&'a mut CoreVmmMigStaging> {
    let staged = staging.get_mut(mig_id).filter(|staged| staged.source_host == sender)?;
    staged.last_request_boot_ms = BootTime::now().as_millis();
    Some(staged)
}

/// A `core.vmm` VM that goes on on this host from a snapshot.
pub(crate) struct NewCoreVmm {
    /// The host that sends the snapshot.
    pub(crate) source_host: HostId,
    pub(crate) dst_vm_id: [u8; 16],
    pub(crate) room: GuestRoom,
    pub(crate) vm_name: String,
    pub(crate) vcpus: u32,
    pub(crate) memory_bytes: u64,
    /// The size of the disk that comes block by block to the one of its name here, or 0 for a VM that has none or gets it otherwise.
    pub(crate) disk_size: u64,
    pub(crate) workspace_id: Option<String>,
    pub(crate) persistent: bool,
    pub(crate) unmodified: bool,
    pub(crate) enable_gpu: bool,
    pub(crate) cmdline: String,
    pub(crate) for_shadow: bool,
    pub(crate) origin: GuestOrigin,
}

/// The id of a VM that goes on on this host because of `reason`.
pub(crate) fn new_core_vmm_id(reason: &str) -> [u8; 16] {
    let hash = blake3::hash(format!("core.vmm/dst/{reason}/{}", BootTime::now().as_millis()).as_bytes());
    let mut id = [0; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    id
}

fn short_unix_sock(slot_dir: &Path, stem: &str, id_hex: &str, suffix: &str) -> PathBuf {
    let cand = slot_dir.join(format!("{stem}.{suffix}"));
    if cand.as_os_str().len() <= 85 {
        cand
    } else {
        let short = &id_hex[..id_hex.len().min(12)];
        PathBuf::from(format!("/tmp/fcv-{short}-{stem}.{suffix}"))
    }
}

fn is_zero_page(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    chunks.iter().all(|c| u64::from_ne_bytes(*c) == 0) && rem.iter().all(|&b| b == 0)
}

const READ_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// The pages of a raw copy of memory, without those that are zero if `skip_zero`.
fn read_raw_ram_pages(path: &Path, skip_zero: bool) -> FabricResult<Vec<RamPageEntry>> {
    let mut f = fs::File::open(path)
        .map_err(|e| FabricError::Transport(format!("open raw ram {}: {e}", path.display())))?;
    let mut buf = vec![0u8; READ_CHUNK_BYTES];
    let mut out = Vec::new();
    let mut base_idx = 0u64;
    loop {
        let mut filled = 0usize;
        while filled < READ_CHUNK_BYTES {
            match f.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => return Err(FabricError::Transport(format!("read raw ram: {e}"))),
            }
        }
        if filled == 0 {
            break;
        }
        if !skip_zero || !is_zero_page(&buf[..filled]) {
            let mut off = 0usize;
            while off < filled {
                let end = (off + RAM_PAGE_BYTES).min(filled);
                let page = &buf[off..end];
                if !skip_zero || !is_zero_page(page) {
                    out.push(RamPageEntry {
                        page_index: base_idx + (off / RAM_PAGE_BYTES) as u64,
                        data: page.to_vec(),
                    });
                }
                off = end;
            }
        }
        base_idx += (filled / RAM_PAGE_BYTES) as u64;
        if filled < READ_CHUNK_BYTES {
            break;
        }
    }
    Ok(out)
}

fn read_dirty_delta_file(path: &Path) -> FabricResult<Vec<RamPageEntry>> {
    let mut f = fs::File::open(path)
        .map_err(|e| FabricError::Transport(format!("open delta {}: {e}", path.display())))?;
    let mut cnt_b = [0u8; 4];
    f.read_exact(&mut cnt_b)
        .map_err(|e| FabricError::Transport(format!("read delta count: {e}")))?;
    let cnt = u32::from_le_bytes(cnt_b) as usize;
    let mut out = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        let mut idx_b = [0u8; 8];
        f.read_exact(&mut idx_b)
            .map_err(|e| FabricError::Transport(format!("read delta idx: {e}")))?;
        let mut page = vec![0u8; RAM_PAGE_BYTES];
        f.read_exact(&mut page)
            .map_err(|e| FabricError::Transport(format!("read delta page: {e}")))?;
        out.push(RamPageEntry {
            page_index: u64::from_le_bytes(idx_b),
            data: page,
        });
    }
    Ok(out)
}

fn ensure_ram_file_len(path: &Path, memory_bytes: u64) -> FabricResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FabricError::Transport(format!("mkdir {}: {e}", parent.display())))?;
    }
    let f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|e| FabricError::Transport(format!("open ram file {}: {e}", path.display())))?;
    if f.metadata().map(|m| m.len()).unwrap_or(0) < memory_bytes {
        f.set_len(memory_bytes)
            .map_err(|e| FabricError::Transport(format!("set_len ram file: {e}")))?;
    }
    let mut check = f;
    let _ = check.seek(SeekFrom::Start(0));
    Ok(())
}

/// Partition `pages` into base RAM (`memory.raw`) and sparse `virtio-mem` hotplug RAM
/// (`virtio-mem.bin`, tagged with `CORE_VMM_HOTPLUG_PAGE_BIT`).
pub(crate) fn apply_core_vmm_ram_pages(
    snap_dir: &Path,
    memory_bytes: u64,
    pages: &[RamPageEntry],
) -> FabricResult<()> {
    let mut base_pages = Vec::new();
    let mut hp_pages = Vec::new();
    for p in pages {
        if (p.page_index & CORE_VMM_HOTPLUG_PAGE_BIT) != 0 {
            hp_pages.push(p);
        } else {
            base_pages.push(p.clone());
        }
    }
    if !base_pages.is_empty() {
        apply_ram_pages_to_file(&snap_dir.join("memory.raw"), memory_bytes, &base_pages)?;
    }
    if !hp_pages.is_empty() {
        let vm_path = snap_dir.join("virtio-mem.bin");
        if let Some(parent) = vm_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| FabricError::Transport(format!("mkdir virtio-mem dir: {e}")))?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&vm_path)
            .map_err(|e| FabricError::Transport(format!("open virtio-mem.bin: {e}")))?;
        use std::io::Write;
        for p in hp_pages {
            let off = (p.page_index & !CORE_VMM_HOTPLUG_PAGE_BIT)
                .saturating_mul(RAM_PAGE_BYTES as u64);
            f.seek(SeekFrom::Start(off))
                .map_err(|e| FabricError::Transport(format!("seek virtio-mem.bin: {e}")))?;
            f.write_all(&p.data)
                .map_err(|e| FabricError::Transport(format!("write virtio-mem.bin: {e}")))?;
        }
    }
    Ok(())
}

fn read_hotplug_pages(path: &Path, skip_zero: bool) -> FabricResult<Vec<RamPageEntry>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let mut pages = read_raw_ram_pages(path, skip_zero)?;
    for p in &mut pages {
        p.page_index |= CORE_VMM_HOTPLUG_PAGE_BIT;
    }
    Ok(pages)
}

impl FabricDaemon {
    #[allow(clippy::too_many_arguments)]
    fn build_core_vmm_boot_spec(
        &self,
        kernel_path: &Path,
        initrd_path: Option<&Path>,
        cmdline: &str,
        vcpus: u32,
        memory_bytes: u64,
        max_vcpus: Option<u32>,
        max_memory_bytes: Option<u64>,
        disk_path: Option<&Path>,
        workspace_dir: &Path,
        vsock_socket: &Path,
        net_socket: &Path,
        serial_log: &Path,
        unmodified: bool,
        pool_limits: Option<PoolVmLimits>,
        elasticity: VcpuElasticityMode,
    ) -> CoreVmmBootSpec {
        CoreVmmBootSpec {
            kernel_path: kernel_path.display().to_string(),
            initrd_path: (!unmodified)
                .then(|| initrd_path.map(|p| p.display().to_string()))
                .flatten(),
            cmdline: cmdline.to_string(),
            vcpus,
            memory_bytes,
            disk_path: disk_path.map(|p| p.display().to_string()),
            disk_readonly: false,
            workspace_dir: (!unmodified).then(|| workspace_dir.display().to_string()),
            vsock_socket: (!unmodified).then(|| vsock_socket.display().to_string()),
            net_socket: Some(net_socket.display().to_string()),
            serial_log: Some(serial_log.display().to_string()),
            guest_cid: 3,
            enable_vsock: !unmodified,
            use_mmio_timer_24mhz: true,
            max_vcpus,
            max_memory_bytes,
            // The same for each VM, whatever share of it `fabric.swap_mb` lets the guest use, so that a guest that is restored finds the disk that it knows.
            swap_bytes: (!unmodified).then_some(MAX_FLEET_SWAP_BYTES),
            dax_image_path: None,
            dax_window_max: 0,
            pool_limits,
            elasticity: Some(elasticity),
        }
    }

    /// What this host and every peer of its fabric that runs `core.vmm` allow for one VM, or `None` if none of them runs it. A VM moves to no other host, so the others do not limit it.
    async fn core_vmm_pool_limits(&self) -> Option<PoolVmLimits> {
        let peers = self.core_vmm_peers().await;
        let here = self.host_caps.core_vmm_profile.as_ref().and_then(|profile| profile.host_cpu.as_ref());
        PoolVmLimits::of(peers.iter().chain(here))
    }

    /// The processors of every peer of this fabric that runs `core.vmm`.
    async fn core_vmm_peers(&self) -> Vec<Arm64HostCpu> {
        self.member_entries().await.iter().filter_map(|peer| peer.meta.core_vmm.as_ref()?.host_cpu.clone()).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn vm_boot_core_vmm(
        &self,
        kpath: PathBuf,
        eff_initrd: Option<String>,
        mut full_cmdline: String,
        eff_vcpus: u32,
        eff_mem: u64,
        vm_name: Option<String>,
        rootfs_image: Option<String>,
        persistent: bool,
        unmodified: bool,
        persistent_ws_dir: Option<String>,
    ) -> FabricResult<(
        [u8; 16],
        String,
        PathBuf,
        PathBuf,
        Option<PathBuf>,
        Option<PathBuf>,
        Option<FleetListener>,
        PathBuf,
        Option<PathBuf>,
        Option<PathBuf>,
        String,
        String,
        GuestOrigin,
    )> {
        if !cfg!(target_arch = "aarch64") {
            return Err(FabricError::Unsupported(
                "core.vmm requires aarch64 host (macOS ARM64 or Linux ARM64)".into(),
            ));
        }
        let id = *blake3::hash(
            format!(
                "core.vmm/{}/{}/{}",
                self.identity.node_name,
                vm_name.as_deref().unwrap_or("anon"),
                BootTime::now().as_millis()
            )
            .as_bytes(),
        )
        .as_bytes()[..16]
            .as_chunks::<16>()
            .0
            .first()
            .expect("16 bytes");
        let id_hex = hex_encode(&id);
        let slot_dir = self.config.state_dir.join("core-vmm").join(&id_hex);
        fs::create_dir_all(&slot_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir {}: {e}", slot_dir.display())))?;

        let (attached_disk, eph_disk) = self.prepare_rootfs_disk(
            &id_hex,
            vm_name.as_deref(),
            rootfs_image.as_deref(),
            persistent,
        )?;
        if attached_disk.is_some() {
            if unmodified {
                if !full_cmdline.contains("root=") {
                    full_cmdline = format!("root=/dev/vda rw {full_cmdline}").trim().to_string();
                }
            } else if !full_cmdline.contains("fabric.rootfs=") {
                full_cmdline.push_str(" fabric.rootfs=/dev/vda");
            }
        }
        if !full_cmdline.contains("console=") {
            full_cmdline = format!("console=ttyAMA0 earlycon=pl011,0x09000000 {full_cmdline}")
                .trim()
                .to_string();
        }
        let ws_dir = persistent_ws_dir
            .map(PathBuf::from)
            .unwrap_or_else(|| self.config.state_dir.join("workspaces").join(&id_hex));
        fs::create_dir_all(&ws_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir ws {}: {e}", ws_dir.display())))?;

        let api_socket = short_unix_sock(&slot_dir, "api", &id_hex, "sock");
        let vsock_socket = short_unix_sock(&slot_dir, "vsock", &id_hex, "sock");
        let net_socket = short_unix_sock(&slot_dir, "net", &id_hex, "sock");
        let serial_log = slot_dir.join("serial.log");

        #[cfg(unix)]
        let (fleet_path, fleet_listener) = if unmodified {
            (None, None)
        } else {
            let (fp, fl) = Self::bind_guest_fleet_listener(&vsock_socket)?;
            (Some(fp), Some(fl))
        };
        #[cfg(not(unix))]
        let (fleet_path, fleet_listener): (Option<PathBuf>, Option<()>) = (None, None);

        let (max_vcpus, max_memory_bytes) = if persistent && !unmodified {
            let local_meta = self.local_meta();
            let local_sample = crate::sizing::HostHeadroomSample {
                node_name: local_meta.node_name,
                arch: local_meta.arch,
                cpu_cores: local_meta.cpu_cores.unwrap_or(eff_vcpus),
                mem_total_bytes: local_meta.mem_total_bytes.unwrap_or(eff_mem),
                mem_free_bytes: local_meta.mem_free_bytes.unwrap_or(eff_mem),
                psi_mem_bp: local_meta.psi_mem_some_avg10_bp.unwrap_or(0),
                is_local: true,
            };
            let peer_samples = self.member_samples().await;
            let (cv, cm) = crate::sizing::compute_max_cluster_topology(&local_sample, &peer_samples);
            (Some(cv.max(eff_vcpus)), Some(cm.max(eff_mem)))
        } else {
            (None, None)
        };
        let here = self.host_caps.core_vmm_profile.as_ref().and_then(|profile| profile.host_cpu.as_ref());
        let here = here.ok_or_else(|| FabricError::Unsupported("the hypervisor of this host does not tell which processors it has".into()))?;
        let peers = self.core_vmm_peers().await;
        let level = if unmodified { GuestIntegrationLevel::BlackBox } else { GuestIntegrationLevel::FullAgent };
        let limits_time = self.core_vmm_driver.limits_cpu();
        let elasticity =
            choose_vcpu_elasticity(level, eff_vcpus, max_vcpus.unwrap_or(eff_vcpus), here, &peers, limits_time);
        let origin =
            GuestOrigin { silicon: here.silicon.clone(), elasticity, level, attestation: GUEST_ATTESTATION };
        let spec = self.build_core_vmm_boot_spec(
            &kpath,
            eff_initrd.as_deref().map(Path::new),
            &full_cmdline,
            eff_vcpus,
            eff_mem,
            max_vcpus,
            max_memory_bytes,
            attached_disk.as_deref(),
            &ws_dir,
            &vsock_socket,
            &net_socket,
            &serial_log,
            unmodified,
            self.core_vmm_pool_limits().await,
            elasticity,
        );
        if let Err(e) = self.core_vmm_driver.boot(&id_hex, &api_socket, spec).await {
            if let Some(ref fp) = fleet_path {
                let _ = fs::remove_file(fp);
            }
            if let Some(ref p) = eph_disk {
                let _ = fs::remove_file(p);
            }
            let _ = fs::remove_file(&api_socket);
            let _ = fs::remove_file(&vsock_socket);
            let _ = fs::remove_file(&net_socket);
            return Err(e);
        }
        let st_label = if unmodified {
            "Running (CoreVMM-Level0)".to_string()
        } else {
            "Running (CoreVMM-Interactive)".to_string()
        };
        Ok((
            id,
            id_hex,
            api_socket,
            net_socket,
            (!unmodified).then_some(vsock_socket),
            fleet_path,
            fleet_listener,
            ws_dir,
            attached_disk,
            eph_disk,
            st_label,
            full_cmdline,
            origin,
        ))
    }

    /// Serve an operation that `sender` signed. What an earlier operation staged or began can only be continued by the host that sent that one.
    pub(crate) async fn handle_m21_peer_op(
        &self,
        sender: HostId,
        op: PeerFrameOp,
        payload: &[u8],
    ) -> Option<FabricResult<(PeerFrameOp, Vec<u8>)>> {
        match op {
            PeerFrameOp::CoreVmmMigBegin => Some(
                async {
                    let req: CoreVmmMigBeginReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode CoreVmmMigBegin: {e}")))?;
                    let resp = self.handle_core_vmm_mig_begin(sender, req).await?;
                    let out = minicbor::to_vec(&resp)
                        .map_err(|e| FabricError::InvalidState(format!("encode CoreVmmMigBeginResp: {e}")))?;
                    Ok((PeerFrameOp::CoreVmmMigBegin, out))
                }
                .await,
            ),
            PeerFrameOp::CoreVmmMigRamPages => Some(
                async {
                    let req: CoreVmmMigRamPagesReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode CoreVmmMigRamPages: {e}")))?;
                    self.handle_core_vmm_mig_ram_pages(sender, req).await?;
                    Ok((PeerFrameOp::Ack, Vec::new()))
                }
                .await,
            ),
            PeerFrameOp::CoreVmmMigCutover => Some(
                async {
                    let req: CoreVmmMigCutoverReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode CoreVmmMigCutover: {e}")))?;
                    let resp = self.handle_core_vmm_mig_cutover(sender, req).await?;
                    let out = minicbor::to_vec(&resp)
                        .map_err(|e| FabricError::InvalidState(format!("encode CoreVmmMigCutoverResp: {e}")))?;
                    Ok((PeerFrameOp::CoreVmmMigCutover, out))
                }
                .await,
            ),
            PeerFrameOp::CoreVmmShadowEpochPush => Some(
                async {
                    let req: CoreVmmShadowEpochPushReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode CoreVmmShadowEpochPush: {e}")))?;
                    let resp = self.handle_core_vmm_shadow_epoch_push(sender, req).await?;
                    let out = minicbor::to_vec(&resp)
                        .map_err(|e| FabricError::InvalidState(format!("encode ShadowEpochAckResp: {e}")))?;
                    Ok((PeerFrameOp::CoreVmmShadowEpochPush, out))
                }
                .await,
            ),
            PeerFrameOp::CoreVmmTestPaging => Some(
                async {
                    let req: CoreVmmTestPagingReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode CoreVmmTestPaging: {e}")))?;
                    let (evicted, fault_ins, roundtrip_ok, detail) = self
                        .test_local_core_vmm_paging(&req.vm_name_or_id, req.offset_bytes)
                        .await?;
                    let out = minicbor::to_vec(&CoreVmmTestPagingResp {
                        evicted,
                        fault_ins,
                        roundtrip_ok,
                        detail,
                    })
                    .map_err(|e| FabricError::InvalidState(format!("encode CoreVmmTestPagingResp: {e}")))?;
                    Ok((PeerFrameOp::CoreVmmTestPaging, out))
                }
                .await,
            ),
            _ => None,
        }
    }

    pub(crate) fn remove_core_vmm_slot_dir(&self, vm_id_hex: &str) {
        let slot_dir = self.core_vmm_slot_dir(vm_id_hex);
        if slot_dir.exists() {
            let _ = fs::remove_dir_all(&slot_dir);
        }
    }

    pub(crate) async fn cleanup_core_vmm_staging_entry(&self, cst: CoreVmmMigStaging) {
        let _ = self.core_vmm_driver.stop(&cst.dst_vm_id_hex).await;
        let _ = fs::remove_file(&cst.api_socket);
        let _ = fs::remove_file(&cst.vsock_socket);
        let _ = fs::remove_file(&cst.net_socket);
        if let Some(ref fsock) = cst.fleet_socket {
            let _ = fs::remove_file(fsock);
        }
        if let Err(e) = self.release_swap(&cst.dst_vm_id_hex).await {
            eprintln!("fabricd: discard swap of staged vm '{}': {e}", cst.dst_vm_id_hex);
        }
        self.remove_core_vmm_slot_dir(&cst.dst_vm_id_hex);
    }

    pub(crate) async fn reap_stale_core_vmm_staging(&self) {
        self.reap_stale_core_vmm_staging_at(BootTime::now().as_millis()).await;
    }

    /// Reaps staging entries as of `now_ms` on the boot clock: shadow entries with no active shadow
    /// session, and non-shadow entries whose source sent nothing for [`CORE_VMM_STAGING_STALE_MS`].
    pub(crate) async fn reap_stale_core_vmm_staging_at(&self, now_ms: u64) {
        let active_shadow_mig_ids: std::collections::BTreeSet<String> = self
            .shadow_sessions
            .lock()
            .await
            .values()
            .filter(|st| st.role == "shadow" && !st.promoted && !st.cancelled.load(Ordering::SeqCst))
            .map(|st| st.mig_id.clone())
            .collect();
        let stale: Vec<CoreVmmMigStaging> = {
            let mut map = self.core_vmm_mig_staging.lock().await;
            let keys: Vec<String> = map
                .iter()
                .filter(|(mig_id, cst)| {
                    if cst.for_shadow {
                        !active_shadow_mig_ids.contains(*mig_id)
                    } else {
                        now_ms.saturating_sub(cst.last_request_boot_ms) >= CORE_VMM_STAGING_STALE_MS
                    }
                })
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        for cst in stale {
            eprintln!(
                "fabricd: reaping stale core.vmm staging '{}' (vm='{}', for_shadow={})",
                cst.dst_vm_id_hex, cst.vm_name, cst.for_shadow
            );
            self.cleanup_core_vmm_staging_entry(cst).await;
        }
    }

    async fn handle_core_vmm_mig_begin(
        &self,
        sender: HostId,
        req: CoreVmmMigBeginReq,
    ) -> FabricResult<CoreVmmMigBeginResp> {
        // Before anything of this host changes: a pair that the profiles rule out leaves the shadow sessions and the staging entries as they are.
        self.check_core_vmm_pair(&req.source_profile)?;
        self.reap_stale_core_vmm_staging().await;
        self.check_may_stage(sender, &req.mig_id, &req.vm_name).await?;
        if self
            .vms
            .lock()
            .await
            .values()
            .any(|v| v.info.vm_name.as_deref() == Some(req.vm_name.as_str()))
        {
            return Err(FabricError::InvalidState(format!(
                "vm '{}' already running locally",
                req.vm_name
            )));
        }
        if req.for_shadow {
            let has_non_shadow = self
                .core_vmm_mig_staging
                .lock()
                .await
                .values()
                .any(|s| s.vm_name == req.vm_name && !s.for_shadow);
            let is_existing_shadow = self
                .shadow_sessions
                .lock()
                .await
                .get(&req.vm_name)
                .is_some_and(|st| st.role == "shadow" && !st.promoted);
            if has_non_shadow && !is_existing_shadow {
                return Err(FabricError::InvalidState(format!(
                    "non-shadow migration staging active for '{}'",
                    req.vm_name
                )));
            }
        }
        let moving = self.moving_from(sender, req.origin.as_ref())?;
        if moving.origin.elasticity == VcpuElasticityMode::OriginMaxVcpusCpuset && !self.core_vmm_driver.limits_cpu() {
            return Err(FabricError::Denied("this host cannot hold a guest to the time of fewer vCPUs than it has online".into()));
        }
        self.drop_shadow(&req.vm_name, |_| true).await;
        let (vcpus, memory_bytes) = (req.vcpus.max(1), req.memory_bytes.max(64 * 1024 * 1024));
        let room = self.admit_running_guest(Some(&req.vm_name), vcpus, memory_bytes, Some(&moving)).await?;
        let staged = self
            .stage_core_vmm(NewCoreVmm {
                source_host: sender,
                dst_vm_id: new_core_vmm_id(&req.mig_id),
                room,
                vm_name: req.vm_name.clone(),
                vcpus,
                memory_bytes,
                disk_size: req.disk_size,
                workspace_id: req.workspace_id,
                persistent: req.persistent,
                unmodified: req.unmodified,
                enable_gpu: req.enable_gpu,
                cmdline: req.cmdline,
                for_shadow: req.for_shadow,
                origin: moving.origin,
            })
            .await?;
        let dst_vm_id_hex = staged.dst_vm_id_hex.clone();
        if let Err(e) = ensure_ram_file_len(&staged.snap_dir.join("memory.raw"), memory_bytes) {
            self.cleanup_core_vmm_staging_entry(staged).await;
            return Err(e);
        }
        let existing_disk_hashes = staged
            .disk_path
            .as_deref()
            .and_then(|p| hash_disk_blocks_1mb(p).ok())
            .map(|(_, h)| h)
            .unwrap_or_default();
        self.core_vmm_mig_staging.lock().await.insert(req.mig_id.clone(), staged);
        if req.for_shadow {
            let primary = (req.shadow_peer_node.as_deref().unwrap_or_default(), sender);
            self.begin_shadow(&req.vm_name, &req.mig_id, primary).await?;
        }
        Ok(CoreVmmMigBeginResp {
            dst_vm_id_hex,
            existing_disk_hashes,
        })
    }

    /// The directory of the `core.vmm` VM `vm_id_hex` of this host.
    pub(crate) fn core_vmm_slot_dir(&self, vm_id_hex: &str) -> PathBuf {
        self.config.state_dir.join("core-vmm").join(vm_id_hex)
    }

    /// Get everything ready that `new` needs to go on here from a snapshot, which is still to come. Nothing of it is left after an error.
    pub(crate) async fn stage_core_vmm(&self, new: NewCoreVmm) -> FabricResult<CoreVmmMigStaging> {
        let dst_vm_id_hex = hex_encode(&new.dst_vm_id);
        let staged = self.stage_core_vmm_in(self.core_vmm_slot_dir(&dst_vm_id_hex), new).await;
        if staged.is_err() {
            self.remove_core_vmm_slot_dir(&dst_vm_id_hex);
        }
        staged
    }

    async fn stage_core_vmm_in(&self, slot_dir: PathBuf, new: NewCoreVmm) -> FabricResult<CoreVmmMigStaging> {
        let dst_vm_id_hex = hex_encode(&new.dst_vm_id);
        let snap_dir = slot_dir.join("mig-snap");
        fs::create_dir_all(&snap_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir mig-snap: {e}")))?;
        let workspace_dir = self.config.state_dir.join("workspaces").join(if new.persistent {
            &new.vm_name
        } else {
            &dst_vm_id_hex
        });
        fs::create_dir_all(&workspace_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir ws_dir: {e}")))?;

        let api_socket = short_unix_sock(&slot_dir, "api", &dst_vm_id_hex, "sock");
        let vsock_socket = short_unix_sock(&slot_dir, "vsock", &dst_vm_id_hex, "sock");
        let net_socket = short_unix_sock(&slot_dir, "net", &dst_vm_id_hex, "sock");
        let serial_log = slot_dir.join("serial.log");

        #[cfg(unix)]
        let (fleet_socket, fleet_listener) = if new.unmodified {
            (None, None)
        } else {
            let (fp, fl) = Self::bind_guest_fleet_listener(&vsock_socket)?;
            (Some(fp), Some(fl))
        };
        #[cfg(not(unix))]
        let (fleet_socket, fleet_listener): (Option<PathBuf>, Option<()>) = (None, None);

        let disk_path = if new.disk_size > 0 {
            let p = self
                .config
                .state_dir
                .join("disks")
                .join(format!("{}.ext4", new.vm_name));
            clone_base_disk_if_missing(self.host_caps.default_rootfs.as_deref(), &p, new.disk_size)?;
            Some(p)
        } else {
            None
        };
        self.core_vmm_driver.spawn_worker(&dst_vm_id_hex, &api_socket).await?;
        Ok(CoreVmmMigStaging {
            source_host: new.source_host,
            dst_vm_id: new.dst_vm_id,
            room: new.room,
            dst_vm_id_hex,
            vm_name: new.vm_name,
            vcpus: new.vcpus,
            memory_bytes: new.memory_bytes,
            disk_size: new.disk_size,
            workspace_id: new.workspace_id,
            persistent: new.persistent,
            unmodified: new.unmodified,
            enable_gpu: new.enable_gpu,
            cmdline: new.cmdline,
            snap_dir,
            api_socket,
            disk_path,
            workspace_dir,
            vsock_socket,
            net_socket,
            fleet_socket,
            fleet_listener,
            serial_log,
            last_request_boot_ms: BootTime::now().as_millis(),
            for_shadow: new.for_shadow,
            origin: new.origin,
        })
    }

    async fn handle_core_vmm_mig_ram_pages(
        &self,
        sender: HostId,
        req: CoreVmmMigRamPagesReq,
    ) -> FabricResult<()> {
        let (snap_dir, mem_bytes, disk_path_opt, disk_size) = {
            let mut guard = self.core_vmm_mig_staging.lock().await;
            let Some(st) = staged_by(&mut guard, &req.mig_id, sender) else {
                drop(guard);
                let promoted = self
                    .shadow_sessions
                    .lock()
                    .await
                    .values()
                    .any(|s| s.mig_id == req.mig_id && s.promoted);
                if promoted {
                    return Err(FabricError::Denied("shadow already promoted".into()));
                }
                return Err(FabricError::NotFound("unknown core.vmm migration id".into()));
            };
            (
                st.snap_dir.clone(),
                st.memory_bytes,
                st.disk_path.clone(),
                st.disk_size,
            )
        };
        let pages = req.pages;
        let disk_blocks = req.disk_blocks.unwrap_or_default();
        let vm_chunk = req.virtio_mem_chunk;
        tokio::task::spawn_blocking(move || -> FabricResult<()> {
            if !pages.is_empty() {
                apply_core_vmm_ram_pages(&snap_dir, mem_bytes, &pages)?;
            }
            if !disk_blocks.is_empty() {
                if let Some(ref dp) = disk_path_opt {
                    apply_disk_blocks_1mb(dp, disk_size, &disk_blocks)?;
                }
            }
            if let Some(ch) = vm_chunk {
                let vm_mem_path = snap_dir.join("virtio-mem.bin");
                if ch.truncate_to == Some(0) && ch.data.is_empty() {
                    let _ = fs::remove_file(&vm_mem_path);
                } else {
                    if let Some(parent) = vm_mem_path.parent() {
                        fs::create_dir_all(parent).map_err(|e| {
                            FabricError::Transport(format!("mkdir virtio-mem dir: {e}"))
                        })?;
                    }
                    let mut f = OpenOptions::new()
                        .create(true)
                        .read(true)
                        .write(true)
                        .truncate(false)
                        .open(&vm_mem_path)
                        .map_err(|e| {
                            FabricError::Transport(format!("open virtio-mem.bin: {e}"))
                        })?;
                    if !ch.data.is_empty() {
                        f.seek(SeekFrom::Start(ch.offset)).map_err(|e| {
                            FabricError::Transport(format!("seek virtio-mem.bin: {e}"))
                        })?;
                        use std::io::Write;
                        f.write_all(&ch.data).map_err(|e| {
                            FabricError::Transport(format!("write virtio-mem.bin: {e}"))
                        })?;
                    }
                    if let Some(total) = ch.truncate_to {
                        f.set_len(total).map_err(|e| {
                            FabricError::Transport(format!("set_len virtio-mem.bin: {e}"))
                        })?;
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join apply core.vmm pages: {e}")))??;
        Ok(())
    }

    pub(crate) async fn finalize_restored_core_vmm(
        &self,
        st: CoreVmmMigStaging,
        gpu: Option<GpuLease>,
        resume: bool,
    ) -> FabricResult<(DaemonVmInfo, u64)> {
        // Before anything of the VM runs here, since its source runs until this host has the lease.
        let _lease = if st.persistent {
            match self.take_vm_lease(&st.vm_name).await {
                Ok(lease) => Some(lease),
                Err(e) => {
                    self.cleanup_core_vmm_staging_entry(st).await;
                    return Err(e);
                }
            }
        } else {
            None
        };
        let restore_ms = match self.restore_core_vmm(&st, resume, None).await {
            Ok(restore_ms) => restore_ms,
            Err(e) => {
                self.cleanup_core_vmm_staging_entry(st).await;
                return Err(e);
            }
        };
        let info = self.track_restored_core_vmm(st, gpu, None).await?;
        self.publish_vip_and_lease(
            info.vm_name.as_deref().unwrap_or(&info.vm_id_hex),
            &info.vm_id_hex,
            info.vcpus,
            info.memory_bytes,
            info.workspace_id.clone(),
            info.persistent == Some(true),
            info.enable_gpu == Some(true),
            None,
        )
        .await;
        Ok((info, restore_ms))
    }

    /// Start the VM of `st` from its snapshot, which is removed. One that is a copy gets a `generation`. Returns how many milliseconds it took.
    pub(crate) async fn restore_core_vmm(
        &self,
        st: &CoreVmmMigStaging,
        resume: bool,
        generation: Option<[u8; 16]>,
    ) -> FabricResult<u64> {
        let t0 = Instant::now();
        let spec = self.build_core_vmm_boot_spec(
            // The memory of the guest has its kernel, so this host needs none.
            Path::new(""),
            None,
            &st.cmdline,
            st.vcpus,
            st.memory_bytes,
            None,
            None,
            st.disk_path.as_deref(),
            &st.workspace_dir,
            &st.vsock_socket,
            &st.net_socket,
            &st.serial_log,
            st.unmodified,
            None,
            st.origin.elasticity,
        );
        self.core_vmm_driver
            .restore(&st.dst_vm_id_hex, &st.api_socket, &st.snap_dir, spec, (resume, generation))
            .await?;
        let _ = fs::remove_dir_all(&st.snap_dir);
        Ok(t0.elapsed().as_millis().min(u128::from(u64::MAX)) as u64)
    }

    /// Count the VM of `st`, which was started from its snapshot, among those of this host, and serve its guest. `ephemeral_rootfs` is its disk if that goes with it.
    ///
    /// # Errors
    ///
    /// If one of its name runs here already. Nothing of it is left then.
    pub(crate) async fn track_restored_core_vmm(
        &self,
        st: CoreVmmMigStaging,
        gpu: Option<GpuLease>,
        ephemeral_rootfs: Option<PathBuf>,
    ) -> FabricResult<DaemonVmInfo> {
        let fleet_shutdown = Arc::new(StopSignal::default());
        let last_local_ws_hash = compute_local_ws_hash(&st.workspace_dir, owner_store(false)).ok();
        let (vip6, _) = derive_vm_vip(self.identity.fabric_id, &st.vm_name);
        let state_label = if st.unmodified {
            "Running (CoreVMM-Level0)".to_string()
        } else {
            "Running (CoreVMM-Interactive)".to_string()
        };
        let info = DaemonVmInfo {
            vm_id_hex: st.dst_vm_id_hex.clone(),
            runtime_id: "core.vmm".to_string(),
            state: state_label,
            vcpus: st.vcpus,
            memory_bytes: st.memory_bytes,
            started_at_boot_ms: BootTime::now().as_millis(),
            last_snapshot_root: None,
            owner_node: Some(self.identity.node_name.clone()),
            workspace_id: st.workspace_id.clone(),
            vm_name: Some(st.vm_name.clone()),
            rootfs_image: st.disk_path.as_ref().map(|p| p.display().to_string()),
            persistent: Some(st.persistent),
            unmodified: Some(st.unmodified),
            enable_gpu: Some(st.enable_gpu),
            wg_vip: Some(vip6.to_string()),
            standby_shadow: None,
            durable_disk_root_hex: None,
            guest_ip: Some("10.200.0.42".to_string()),
        };
        {
            let mut vms = self.vms.lock().await;
            if vms
                .values()
                .any(|v| v.info.vm_name.as_deref() == Some(st.vm_name.as_str()))
            {
                drop(vms);
                let vm_name_dup = st.vm_name.clone();
                self.cleanup_core_vmm_staging_entry(st).await;
                return Err(FabricError::InvalidState(format!(
                    "vm '{}' already running locally",
                    vm_name_dup
                )));
            }
            vms.insert(
                st.dst_vm_id_hex.clone(),
                TrackedDaemonVm {
                    vm_id: st.dst_vm_id,
                    room: st.room,
                    info: info.clone(),
                    live_ch: false,
                    live_core_vmm_sock: Some(st.api_socket),
                    core_vmm_net_socket: Some(st.net_socket),
                    core_vmm_cmdline: Some(st.cmdline),
                    guest_origin: Some(st.origin),
                    vz_outcome: None,
                    live_vz: None,
                    vsock_socket: (!st.unmodified).then_some(st.vsock_socket),
                    fleet_socket: st.fleet_socket,
                    fleet_shutdown: Some(Arc::clone(&fleet_shutdown)),
                    workspace_dir: Some(st.workspace_dir.clone()),
                    ephemeral_rootfs,
                    interactive: !st.unmodified,
                    last_synced_ws_root: Arc::new(AsyncMutex::new(None)),
                    last_local_ws_hash: Arc::new(AsyncMutex::new(last_local_ws_hash)),
                    workspace_log: Arc::default(),
                    binds: crate::daemon::VmBinds::default(),
                },
            );
        }
        // Before the guest can reach this host, so that its first call finds its session.
        self.gpu_sessions.take_over(&st.dst_vm_id_hex, gpu);
        #[cfg(unix)]
        if let Some(listener) = st.fleet_listener {
            self.spawn_guest_fleet_proxy(
                st.dst_vm_id_hex.clone(),
                listener,
                Arc::clone(&fleet_shutdown),
            );
        }
        if !st.unmodified {
            self.watch_workspace(&st.dst_vm_id_hex).await;
        }
        Ok(info)
    }

    /// End the `shadow_live` session of `vm_name`, if this host is its primary, so that the VM can stop, move or run on without its shadow.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the voters agrees. The session then goes on.
    pub(crate) async fn disarm_active_shadow_session(&self, vm_name: &str, reason: &str) -> FabricResult<()> {
        let active = self
            .shadow_sessions
            .lock()
            .await
            .get(vm_name)
            .filter(|st| st.role == "active")
            // The voters have already ended a session that stepped down.
            .map(|st| (st.voters(), st.degraded_reason.is_none()));
        let Some((voters, has_lease)) = active else {
            return Ok(());
        };
        if has_lease {
            self.end_shadow_lease(&voters, reason).await?;
        }
        self.drop_active_shadow_session(vm_name, &voters.mig_id).await;
        Ok(())
    }

    /// Stop replicating `vm_name` in session `mig_id`, whatever its voters think.
    pub(crate) async fn drop_active_shadow_session(&self, vm_name: &str, mig_id: &str) {
        let removed = {
            let mut sessions = self.shadow_sessions.lock().await;
            let is_it = sessions.get(vm_name).is_some_and(|st| st.role == "active" && st.mig_id == mig_id);
            if is_it { sessions.remove(vm_name) } else { None }
        };
        let Some(st) = removed else {
            return;
        };
        st.end();
        // Wait for any in-flight SnapshotDelta RPC on api.sock to exit before returning.
        let _drain = st.epoch_in_flight.lock().await;
        drop(_drain);
        let api_sock = {
            let guard = self.vms.lock().await;
            guard
                .values()
                .find(|v| v.info.vm_name.as_deref() == Some(vm_name) || v.info.vm_id_hex == vm_name)
                .and_then(|v| v.live_core_vmm_sock.clone())
        };
        if let Some(sock) = api_sock {
            let _ = call_worker(&sock, &CoreVmmWorkerReq::SetShadowLiveActive { active: false });
        }
        if let Some(v) = self
            .vms
            .lock()
            .await
            .values_mut()
            .find(|v| v.info.vm_name.as_deref() == Some(vm_name))
        {
            v.info.standby_shadow = None;
            v.workspace_log.stop();
        }
    }

    /// Reap stale staging at `now_ms` on the boot clock. With `auto_shadow` set to `1` or
    /// case-insensitive `true`, also try to enable `shadow_live` for eligible persistent local VMs.
    pub(crate) async fn maintain_core_vmm_once(&self, auto_shadow: Option<&str>, now_ms: u64) {
        self.reap_stale_core_vmm_staging_at(now_ms).await;
        let auto_shadow_enabled = auto_shadow.is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
        if !auto_shadow_enabled {
            return;
        }
        struct Candidate {
            vm_name: String,
            standby_hint: Option<String>,
            vcpus: u32,
            memory_bytes: u64,
            origin: Option<GuestOrigin>,
        }
        let candidates: Vec<Candidate> = self
            .vms
            .lock()
            .await
            .values()
            .filter(|v| v.live_core_vmm_sock.is_some() && v.info.persistent == Some(true))
            .filter(|v| !self.usage.is_throttled(v.vm_id))
            .filter(|v| v.binds.held.is_empty())
            .filter_map(|v| {
                Some(Candidate {
                    vm_name: v.info.vm_name.clone()?,
                    standby_hint: v.info.standby_shadow.clone(),
                    vcpus: v.info.vcpus,
                    memory_bytes: v.info.memory_bytes,
                    origin: v.guest_origin.clone(),
                })
            })
            .collect();
        if candidates.is_empty() {
            return;
        }

        for Candidate { vm_name, standby_hint, vcpus, memory_bytes, origin } in candidates {
            if self.is_vm_migrating(&vm_name) {
                continue;
            }
            let already_active = self
                .shadow_sessions
                .lock()
                .await
                .get(&vm_name)
                .is_some_and(|st| {
                    st.role == "active"
                        && st.ha_mode == HaMode::ShadowLive
                        && st.degraded_reason.is_none()
                });
            if already_active {
                continue;
            }
            {
                let mut last_map = self.auto_shadow_last_attempt.lock().await;
                let now = Instant::now();
                if let Some(&next_allowed) = last_map.get(&vm_name) {
                    if now < next_allowed {
                        continue;
                    }
                }
                last_map.insert(vm_name.clone(), now + Duration::from_secs(30));
            }

            let preferred = match standby_hint {
                Some(h) => Some(h),
                None => self
                    .cluster_leases
                    .lock()
                    .await
                    .get(&vm_name)
                    .and_then(|(l, _)| l.standby_shadow_node.clone()),
            };

            let all_peers = self.member_entries().await;
            let mut direct_under_2ms = 0usize;
            let mut vmm_peers: Vec<(String, u64)> = Vec::new();
            let links = match self.paths.measure(&all_peers).await {
                Ok(links) => links,
                Err(e) => {
                    eprintln!("fabricd: cannot measure the links to the peers: {e}");
                    continue;
                }
            };
            for (p, link) in all_peers.iter().zip(links) {
                let Ok(link) = link else { continue };
                direct_under_2ms += 1;
                let has_core_vmm = p.meta.arch == std::env::consts::ARCH
                    && p.meta
                        .runtimes
                        .as_deref()
                        .is_some_and(|rts| rts.iter().any(|r| r == "core.vmm"));
                if has_core_vmm && self.check_running_target(&p.meta, vcpus, memory_bytes, origin.as_ref()).is_ok() {
                    vmm_peers.push((p.meta.node_name.clone(), link.rtt_us));
                }
            }
            let total_domains = 1 + direct_under_2ms;
            if total_domains < 3 || vmm_peers.is_empty() {
                continue;
            }
            vmm_peers.sort_by_key(|(name, rtt)| (*rtt, name.clone()));
            let chosen = preferred
                .as_deref()
                .and_then(|pref| vmm_peers.iter().find(|(n, _)| n == pref))
                .unwrap_or(&vmm_peers[0])
                .clone();

            if self.is_vm_migrating(&vm_name) {
                continue;
            }
            match self
                .vm_shadow_enable_core_vmm(&vm_name, &chosen.0, 250, true, false)
                .await
            {
                Ok(status) => eprintln!(
                    "fabricd: auto-enabled shadow_live for '{vm_name}' -> '{}' (rtt={}us)",
                    chosen.0, status.rtt_us
                ),
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("already running locally")
                        || msg.contains("owned by active primary")
                    {
                        self.auto_shadow_last_attempt
                            .lock()
                            .await
                            .insert(vm_name.clone(), Instant::now() + Duration::from_secs(120));
                    }
                    eprintln!(
                        "fabricd: auto shadow_live deferred for '{vm_name}' -> '{}': {msg}",
                        chosen.0
                    );
                }
            }
        }
    }

    async fn handle_core_vmm_mig_cutover(
        &self,
        sender: HostId,
        req: CoreVmmMigCutoverReq,
    ) -> FabricResult<CoreVmmMigCutoverResp> {
        let moving = {
            let staging = self.core_vmm_mig_staging.lock().await;
            staging.get(&req.mig_id).filter(|staged| staged.source_host == sender && !staged.for_shadow).map(|staged| staged.vm_name.clone())
        };
        let _lease = moving.as_deref().map(|vm_name| self.vm_leases.busy(vm_name));
        let landed = self.land_core_vmm(sender, req).await;
        if let (Some(vm_name), Err(_)) = (moving, &landed) {
            self.hand_vm_lease_back(&vm_name, sender).await;
        }
        landed
    }

    /// Bring the last changes of a migration into what is staged for it and run the VM.
    async fn land_core_vmm(&self, sender: HostId, req: CoreVmmMigCutoverReq) -> FabricResult<CoreVmmMigCutoverResp> {
        let unknown = || FabricError::NotFound("this host sends no such core.vmm migration".into());
        let staged_workspace = self
            .core_vmm_mig_staging
            .lock()
            .await
            .get(&req.mig_id)
            .filter(|staged| staged.source_host == sender)
            .ok_or_else(unknown)
            .and_then(|staged| match staged.for_shadow {
                true => Err(FabricError::Denied("a shadow starts only by the vote of a majority".into())),
                false => Ok(staged),
            })
            .map(|st| (!st.unmodified).then(|| st.workspace_dir.clone()))?;
        // Before the staging is taken, so that a failure leaves it to be reaped while the VM runs on at its source.
        if let (Some(dir), Some(ws)) = (staged_workspace, &req.workspace_manifest) {
            let mut hydrated = std::pin::pin!(self.hydrate_workspace_dir(&dir, owner_store(false), ws));
            loop {
                // The source waits for this host now, however long the workspace takes.
                let mut staging = self.core_vmm_mig_staging.lock().await;
                staged_by(&mut staging, &req.mig_id, sender);
                drop(staging);
                let part = Duration::from_millis(CORE_VMM_STAGING_STALE_MS / 4);
                if let Ok(done) = tokio::time::timeout(part, &mut hydrated).await {
                    done?;
                    break;
                }
            }
        }
        let st = self.core_vmm_mig_staging.lock().await.remove(&req.mig_id).ok_or_else(unknown)?;
        let persist_rec = st.persistent.then(|| {
            self.host_caps.default_kernel.clone().map(|kernel_path| {
                crate::daemon::PersistentVmRecord {
                    vm_name: st.vm_name.clone(),
                    kernel_path,
                    initrd_path: if st.unmodified {
                        None
                    } else {
                        self.host_caps.default_initrd.clone()
                    },
                    rootfs_image: Some("auto".to_string()),
                    cmdline: st.cmdline.clone(),
                    vcpus: st.vcpus,
                    memory_bytes: st.memory_bytes,
                    workspace_dir: Some(st.workspace_dir.display().to_string()),
                    workspace_id: st.workspace_id.clone(),
                    enable_rosetta: false,
                    unmodified: st.unmodified,
                    enable_gpu: st.enable_gpu,
                    consumer: None,
                }
            })
        }).flatten();
        let snap_dir_c = st.snap_dir.clone();
        let mem_bytes = st.memory_bytes;
        let final_pages = req.final_ram_pages;
        let disk_path_opt = st.disk_path.clone();
        let disk_size = st.disk_size;
        let disk_blocks = req.dirty_disk_blocks;
        tokio::task::spawn_blocking(move || -> FabricResult<()> {
            apply_core_vmm_ram_pages(&snap_dir_c, mem_bytes, &final_pages)?;
            if let Some(ref dp) = disk_path_opt {
                apply_disk_blocks_1mb(dp, disk_size, &disk_blocks)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join cutover apply: {e}")))??;

        write_atomic_local(&st.snap_dir.join("core-vmm-state.cbor"), &req.state_cbor)?;
        let vm_name = st.vm_name.clone();
        let (mut info, restore_ms) = self.finalize_restored_core_vmm(st, req.gpu, true).await?;
        if let Some(rec) = persist_rec {
            let _ = self.upsert_persistent_vm_record(rec);
        }
        self.auto_shadow_last_attempt.lock().await.remove(&vm_name);
        info.last_snapshot_root = Some(req.checkpoint_digest);
        if let Some(v) = self.vms.lock().await.get_mut(&info.vm_id_hex) {
            v.info.last_snapshot_root = info.last_snapshot_root;
        }
        Ok(CoreVmmMigCutoverResp {
            new_vm_id_hex: info.vm_id_hex,
            restore_ms,
        })
    }

    /// The profile of the guest that the worker on `api_sock` runs: this host, and what the guest was given of a processor where it booted.
    pub(crate) fn running_core_vmm_profile(api_sock: &Path) -> FabricResult<CoreVmmHostProfile> {
        match call_worker(api_sock, &CoreVmmWorkerReq::HostProfile)? {
            CoreVmmWorkerResp::HostProfile(profile) => Ok(*profile),
            CoreVmmWorkerResp::Error(m) => Err(FabricError::Transport(m)),
            other => Err(FabricError::InvalidState(format!("unexpected profile: {other:?}"))),
        }
    }

    /// The `core.vmm` profile of this host.
    ///
    /// # Errors
    ///
    /// [`FabricError::Unsupported`] when this host has no `core.vmm`.
    pub(crate) fn core_vmm_profile(&self) -> FabricResult<&CoreVmmHostProfile> {
        self.host_caps
            .core_vmm_profile
            .as_ref()
            .ok_or_else(|| FabricError::Unsupported("this host has no core.vmm profile".into()))
    }

    /// Whether the running guest with the profile `source` may move onto this host. Every guest counts as one that reads `CNTFRQ_EL0`, because none of them reports that its kernel has moved its time off the counter.
    ///
    /// # Errors
    ///
    /// [`FabricError::Unsupported`] when this host has no `core.vmm`, and [`FabricError::Denied`] when the profiles rule the pair out.
    pub(crate) fn check_core_vmm_pair(&self, source: &CoreVmmHostProfile) -> FabricResult<()> {
        validate_core_vmm_migration_pair(
            source,
            self.core_vmm_profile()?,
            GuestTimerSource::ArchitecturalCounter,
        )
        .map_err(FabricError::Denied)
    }

    /// Execute cross-OS live pre-copy RAM migration across unified ARM64 `core.vmm` (`M21-4`).
    pub(crate) async fn vm_migrate_live_core_vmm(
        &self,
        src_vm_id_hex: &str,
        dst_peer: &PeerEntry,
    ) -> FabricResult<DaemonControlResp> {
        let mut swap = SwapHandover::new(dst_peer, src_vm_id_hex);
        let moved = self.vm_migrate_live_core_vmm_with_swap(src_vm_id_hex, dst_peer, &mut swap).await;
        if moved.is_err() {
            self.abort_swap_handover(swap).await;
        }
        moved
    }

    async fn vm_migrate_live_core_vmm_with_swap(
        &self,
        src_vm_id_hex: &str,
        dst_peer: &PeerEntry,
        swap: &mut SwapHandover,
    ) -> FabricResult<DaemonControlResp> {
        let (api_sock, src_info, disk_path_opt, cmdline, origin) = {
            let guard = self.vms.lock().await;
            let tracked = guard
                .get(src_vm_id_hex)
                .ok_or_else(|| FabricError::NotFound(format!("vm {src_vm_id_hex} not found")))?;
            let api = tracked
                .live_core_vmm_sock
                .clone()
                .ok_or_else(|| FabricError::Unsupported("source VM is not core.vmm".into()))?;
            (
                api,
                tracked.info.clone(),
                tracked.info.rootfs_image.as_ref().map(PathBuf::from),
                tracked.core_vmm_cmdline.clone().unwrap_or_default(),
                tracked.guest_origin.clone(),
            )
        };
        self.check_running_target(&dst_peer.meta, src_info.vcpus, src_info.memory_bytes, origin.as_ref())?;
        let source_profile = Self::running_core_vmm_profile(&api_sock)?;
        let vm_name = src_info
            .vm_name
            .clone()
            .unwrap_or_else(|| src_vm_id_hex.to_string());
        let _mig_guard = self.claim_processors(parse_vm_id(src_vm_id_hex)?).await?;
        self.disarm_active_shadow_session(&vm_name, "planned-migration").await?;
        let unmodified = src_info.unmodified.unwrap_or(false);
        let disk_size = disk_path_opt.as_deref().map_or(Ok(0), size_of_disk)?;
        let mig_id = format!("cvmm-{vm_name}-{}", BootTime::now().as_millis());
        let begin_req = CoreVmmMigBeginReq {
            mig_id: mig_id.clone(),
            vm_name: vm_name.clone(),
            vcpus: src_info.vcpus,
            memory_bytes: src_info.memory_bytes,
            disk_size,
            workspace_id: src_info.workspace_id.clone(),
            persistent: src_info.persistent.unwrap_or(false),
            unmodified,
            enable_gpu: src_info.enable_gpu.unwrap_or(false),
            cmdline,
            for_shadow: false,
            shadow_peer_node: None,
            source_profile,
            origin,
        };
        let begin_env = self
            .call_peer_entry(
                dst_peer,
                PeerFrameOp::CoreVmmMigBegin,
                minicbor::to_vec(&begin_req)
                    .map_err(|e| FabricError::InvalidState(format!("encode CoreVmmMigBegin: {e}")))?,
            )
            .await?;
        let begin_resp: CoreVmmMigBeginResp = minicbor::decode(&begin_env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode CoreVmmMigBeginResp: {e}")))?;
        swap.staged(&mig_id, &begin_resp.dst_vm_id_hex);

        let slot_dir = self.config.state_dir.join("core-vmm").join(src_vm_id_hex);
        let _ = fs::create_dir_all(&slot_dir);
        let _ = call_worker(&api_sock, &CoreVmmWorkerReq::EnableDirtyLog)?;

        let mut precopy_rounds = 1u32;
        let (mut dirty_pages_transferred, mut known_pages) = (0u64, 0u64);

        // Round 1: the live RAM without pausing vCPUs, except what the guest does not use.
        let r1_path = slot_dir.join("precopy-r1.raw");
        let free_page_bytes = match call_worker(
            &api_sock,
            &CoreVmmWorkerReq::DumpRamLive {
                out_path: r1_path.display().to_string(),
            },
        )? {
            CoreVmmWorkerResp::RamDumped { free_page_bytes } => free_page_bytes,
            CoreVmmWorkerResp::Error(m) => return Err(FabricError::Transport(m)),
            other => return Err(FabricError::InvalidState(format!("unexpected DumpRamLive: {other:?}"))),
        };
        let r1_path_c = r1_path.clone();
        let r1_hp_path = r1_path.with_file_name("virtio-mem.bin");
        let r1_hp_c = r1_hp_path.clone();
        let r1_pages = tokio::task::spawn_blocking(move || -> FabricResult<Vec<RamPageEntry>> {
            let mut pages = read_raw_ram_pages(&r1_path_c, true)?;
            pages.extend(read_hotplug_pages(&r1_hp_c, true)?);
            Ok(pages)
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join r1 scan: {e}")))??;
        let _ = fs::remove_file(&r1_path);
        let _ = fs::remove_file(&r1_hp_path);
        for chunk in r1_pages.chunks(CORE_VMM_PAGES_PER_BATCH) {
            let left = self.place_known_pages(dst_peer, &mig_id, chunk.to_vec()).await?;
            known_pages += (chunk.len() - left.len()) as u64;
            dirty_pages_transferred += left.len() as u64;
            self.send_core_vmm_pages(dst_peer, &mig_id, 1, left).await?;
        }

        // Rounds 2..=4: live dirty-page deltas without pausing vCPUs.
        let delta_path = slot_dir.join("precopy-delta.bin");
        for round in 2..=4u32 {
            match call_worker(
                &api_sock,
                &CoreVmmWorkerReq::TakeDirtyRamDelta {
                    out_path: delta_path.display().to_string(),
                },
            )? {
                CoreVmmWorkerResp::DirtyDeltaDone { .. } => {}
                CoreVmmWorkerResp::Error(m) => return Err(FabricError::Transport(m)),
                other => return Err(FabricError::InvalidState(format!("unexpected delta: {other:?}"))),
            }
            let dp_c = delta_path.clone();
            let pages = tokio::task::spawn_blocking(move || read_dirty_delta_file(&dp_c))
                .await
                .map_err(|e| FabricError::Transport(format!("join delta read: {e}")))??;
            let _ = fs::remove_file(&delta_path);
            precopy_rounds = round;
            let total_dirty = pages.len();
            for chunk in pages.chunks(CORE_VMM_PAGES_PER_BATCH) {
                let left = self.place_known_pages(dst_peer, &mig_id, chunk.to_vec()).await?;
                known_pages += (chunk.len() - left.len()) as u64;
                dirty_pages_transferred += left.len() as u64;
                self.send_core_vmm_pages(dst_peer, &mig_id, round, left).await?;
            }
            if total_dirty <= 128 {
                break;
            }
        }

        self.precopy_swap(swap).await?;

        if !unmodified {
            #[cfg(unix)]
            {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    self.send_guest_agent_rpc(src_vm_id_hex, &GuestAgentReq::FsQuiesce),
                )
                .await;
            }
        }

        let t_pause = Instant::now();
        let snap_dir = slot_dir.join("mig-final");
        let cut_res: FabricResult<(CoreVmmMigCutoverResp, Option<WorkspaceBundleManifest>, u64)> = async {
            // One that fails may have stopped the VM before.
            match call_worker(
                &api_sock,
                &CoreVmmWorkerReq::SnapshotDelta {
                    out_dir: snap_dir.display().to_string(),
                    resume_after: false,
                    full_ram: false,
                },
            )? {
                CoreVmmWorkerResp::SnapshotDone { .. } => {}
                CoreVmmWorkerResp::Error(m) => return Err(FabricError::Transport(m)),
                other => return Err(FabricError::InvalidState(format!("unexpected snap: {other:?}"))),
            }
            let pause_ms = t_pause.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            self.finish_swap_handover(swap).await?;
            let dp_final = snap_dir.join("dirty-pages.bin");
            let final_pages = tokio::task::spawn_blocking(move || read_dirty_delta_file(&dp_final))
                .await
                .map_err(|e| FabricError::Transport(format!("join final delta: {e}")))??;
            let mut prev_disk_hashes = begin_resp.existing_disk_hashes;
            let dirty_disk_blocks = if let Some(ref dp) = disk_path_opt {
                let dp_c = dp.clone();
                tokio::task::spawn_blocking(move || read_dirty_disk_blocks_1mb(&dp_c, &mut prev_disk_hashes))
                    .await
                    .map_err(|e| FabricError::Transport(format!("join disk diff: {e}")))??
            } else {
                Vec::new()
            };
            let state_cbor = fs::read(snap_dir.join("core-vmm-state.cbor"))
                .map_err(|e| FabricError::Transport(format!("read core-vmm-state.cbor: {e}")))?;
            let manifest = if unmodified {
                None
            } else {
                self.pack_workspace_to_move(src_vm_id_hex).await?
            };
            if let Some(ref m) = manifest {
                for entry in &m.files {
                    // Only saves the peer the fetch: it asks the cluster for what it lacks.
                    let _ = self.replicate_object_to_peer(dst_peer, entry.digest).await;
                }
            }
            let checkpoint_digest = Digest32(*blake3::hash(&state_cbor).as_bytes());
            let mut send_final = final_pages;
            if send_final.len() > CORE_VMM_PAGES_PER_BATCH {
                let tail = send_final.split_off(CORE_VMM_PAGES_PER_BATCH);
                // The guest waits, and has only just written these, so the target is not asked for them first.
                for chunk in tail.chunks(CORE_VMM_PAGES_PER_BATCH) {
                    self.send_core_vmm_pages(dst_peer, &mig_id, precopy_rounds.saturating_add(1), chunk.to_vec()).await?;
                    dirty_pages_transferred += chunk.len() as u64;
                }
            }
            dirty_pages_transferred =
                dirty_pages_transferred.saturating_add(send_final.len() as u64);
            for chunk in dirty_disk_blocks.chunks(4) {
                let frame = CoreVmmMigRamPagesReq {
                    mig_id: mig_id.clone(),
                    round: precopy_rounds.saturating_add(2),
                    pages: Vec::new(),
                    disk_blocks: Some(chunk.to_vec()),
                    virtio_mem_chunk: None,
                };
                self.call_peer_entry(
                    dst_peer,
                    PeerFrameOp::CoreVmmMigRamPages,
                    minicbor::to_vec(&frame)
                        .map_err(|e| FabricError::InvalidState(format!("encode disk blocks: {e}")))?,
                )
                .await?;
            }
            let cut_req = CoreVmmMigCutoverReq {
                mig_id,
                final_ram_pages: send_final,
                dirty_disk_blocks: Vec::new(),
                state_cbor,
                workspace_manifest: manifest.clone(),
                checkpoint_digest,
                gpu: self.gpu_sessions.lease_of(src_vm_id_hex),
            };
            self.pass_vm_lease_on(&vm_name, dst_peer.meta.host_id).await?;
            let cut_env = self
                .call_peer_entry(
                    dst_peer,
                    PeerFrameOp::CoreVmmMigCutover,
                    minicbor::to_vec(&cut_req)
                        .map_err(|e| FabricError::InvalidState(format!("encode cutover: {e}")))?,
                )
                .await?;
            let cut_resp: CoreVmmMigCutoverResp = minicbor::decode(&cut_env.payload)
                .map_err(|e| FabricError::InvalidState(format!("decode cutover resp: {e}")))?;
            Ok((cut_resp, manifest, pause_ms))
        }
        .await;

        let (cut_resp, manifest, pause_ms) = match cut_res {
            Ok(v) => v,
            Err(e) => {
                // After a sleep of this host it runs once its lease is settled, and otherwise once a majority says that it did not arrive.
                if self.regain_vm_lease(&vm_name).await && !self.sleep.is_fenced(src_vm_id_hex) {
                    let _ = call_worker(&api_sock, &CoreVmmWorkerReq::Resume);
                    self.vm_leases.runs(&vm_name);
                }
                return Err(e);
            }
        };
        let _ = fs::remove_dir_all(&snap_dir);

        let mut moved_info = src_info;
        moved_info.vm_id_hex = cut_resp.new_vm_id_hex.clone();
        moved_info.owner_node = Some(dst_peer.meta.node_name.clone());
        let moved_persistent = moved_info.persistent == Some(true);
        self.remote_vms.lock().await.insert(
            cut_resp.new_vm_id_hex.clone(),
            RemoteVmRoute {
                owner_node: dst_peer.meta.node_name.clone(),
                connect_addr: dst_peer.connect_addr.clone(),
                info: moved_info,
            },
        );
        self.vips
            .moved(&vm_name, dst_peer.meta.host_id, &dst_peer.meta.node_name)
            .await;
        if moved_persistent {
            self.remove_persistent_vm_record(&vm_name);
        }
        let _ = self.stop_local_vm_after_migration(src_vm_id_hex).await;
        Ok(DaemonControlResp::VmMigrated {
            old_vm_id_hex: src_vm_id_hex.to_string(),
            new_vm_id_hex: cut_resp.new_vm_id_hex,
            source_node: self.identity.node_name.clone(),
            target_node: dst_peer.meta.node_name.clone(),
            workspace_root_hex: manifest
                .as_ref()
                .map(|m| hex_encode(&m.root_digest.0))
                .unwrap_or_default(),
            files_migrated: manifest.as_ref().map_or(0, |m| m.files.len() as u32),
            live_precopy: Some(true),
            precopy_rounds: Some(precopy_rounds),
            dirty_pages_transferred: Some(dirty_pages_transferred),
            pause_ms: Some(pause_ms),
            restore_ms: Some(cut_resp.restore_ms),
            free_page_bytes: Some(free_page_bytes),
            known_page_bytes: Some(known_pages * RAM_PAGE_BYTES as u64),
        })
    }

    async fn send_core_vmm_pages(
        &self,
        dst_peer: &PeerEntry,
        mig_id: &str,
        round: u32,
        pages: Vec<RamPageEntry>,
    ) -> FabricResult<()> {
        if pages.is_empty() {
            return Ok(());
        }
        let frame = CoreVmmMigRamPagesReq { mig_id: mig_id.to_owned(), round, pages, disk_blocks: None, virtio_mem_chunk: None };
        let frame = minicbor::to_vec(&frame)
            .map_err(|e| FabricError::InvalidState(format!("encode CoreVmmMigRamPages: {e}")))?;
        self.call_peer_entry(dst_peer, PeerFrameOp::CoreVmmMigRamPages, frame).await?;
        Ok(())
    }

    async fn handle_core_vmm_shadow_epoch_push(
        &self,
        sender: HostId,
        req: CoreVmmShadowEpochPushReq,
    ) -> FabricResult<ShadowEpochAckResp> {
        // Held until the epoch is in place, so that a promotion finds all of it or nothing.
        let in_flight = self.epoch_in_flight(&req.vm_name).await?;
        let _in_flight = in_flight.lock().await;
        let part = EpochPart {
            ram_pages: req.ram_pages,
            disk_blocks: req.disk_blocks,
            swap_extents: req.swap_extents,
            workspace_steps: req.workspace_steps,
        };
        let (mig_id, whole) = {
            let mut guard = self.shadow_sessions.lock().await;
            let st = guard.get_mut(&req.vm_name).ok_or_else(|| {
                FabricError::NotFound(format!("no shadow session for '{}'", req.vm_name))
            })?;
            st.check_primary(sender)?;
            if st.mig_id != req.mig_id {
                return Err(FabricError::Denied("stale shadow mig_id".into()));
            }
            if st.promoted {
                return Err(FabricError::Denied("shadow already promoted".into()));
            }
            st.primary_node = req.primary_node.clone();
            st.fencing_token = req.fencing_token;
            st.witness_nodes = req.witness_nodes.clone();
            st.writable_layer2 = req.writable_layer2;
            st.lan_storage_domains = req.lan_storage_domains;
            st.t_max_shadow_ms = req.t_max_shadow_ms;
            st.rtt_us = req.rtt_us;
            st.witness_quorum_ok = req.witness_nodes.len() + 2 >= 3;
            let Some(whole) = st.add_to_epoch(req.epoch, part, req.is_final) else {
                let ack = ShadowEpochAckResp { epoch: req.epoch, committed: false, swap_extents: 0, workspace_steps: 0 };
                return Ok(ack);
            };
            (st.mig_id.clone(), whole)
        };
        let EpochPart { ram_pages, disk_blocks, swap_extents, workspace_steps } = whole;
        let ack = ShadowEpochAckResp {
            epoch: req.epoch,
            committed: true,
            swap_extents: swap_extents.len() as u64,
            workspace_steps: workspace_steps.len() as u64,
        };
        let (dst_vm_id_hex, snap_dir, mem_bytes, disk_path_opt, disk_size, ws_dir) = {
            let guard = self.core_vmm_mig_staging.lock().await;
            let st = guard
                .get(&mig_id)
                .ok_or_else(|| FabricError::NotFound("core.vmm shadow staging missing".into()))?;
            (
                st.dst_vm_id_hex.clone(),
                st.snap_dir.clone(),
                st.memory_bytes,
                st.disk_path.clone(),
                st.disk_size,
                st.workspace_dir.clone(),
            )
        };
        let snap_dir_c = snap_dir.clone();
        tokio::task::spawn_blocking(move || -> FabricResult<()> {
            if !ram_pages.is_empty() {
                apply_core_vmm_ram_pages(&snap_dir_c, mem_bytes, &ram_pages)?;
            }
            if !disk_blocks.is_empty() {
                if let Some(ref dp) = disk_path_opt {
                    apply_disk_blocks_1mb(dp, disk_size, &disk_blocks)?;
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join shadow apply: {e}")))??;
        self.apply_swap(&dst_vm_id_hex, swap_extents).await?;
        if let Some(state_cbor) = req.state_cbor {
            write_atomic_local(&snap_dir.join("core-vmm-state.cbor"), &state_cbor)?;
        }
        apply_steps(ws_dir, owner_store(false), workspace_steps).await?;
        if let Some(st) = self.shadow_sessions.lock().await.get_mut(&req.vm_name) {
            st.commit_epoch(req.epoch);
        }
        Ok(ack)
    }

    /// Enable opt-in cross-OS `ha_mode = shadow_live` on a running `core.vmm` ARM64 VM (`M21-5`).
    pub(crate) async fn vm_shadow_enable_core_vmm(
        &self,
        vm_name: &str,
        shadow_peer_name: &str,
        epoch_ms: u64,
        writable_layer2: bool,
        bmc_pdu_fence: bool,
    ) -> FabricResult<ShadowLiveStatus> {
        let (src_vm_id_hex, api_sock, src_info, disk_path_opt, cmdline, origin) = {
            let guard = self.vms.lock().await;
            let tracked = guard
                .values()
                .find(|v| v.info.vm_name.as_deref() == Some(vm_name) || v.info.vm_id_hex == vm_name)
                .ok_or_else(|| FabricError::NotFound(format!("local VM '{vm_name}' not found")))?;
            let api = tracked
                .live_core_vmm_sock
                .clone()
                .ok_or_else(|| FabricError::Unsupported("VM is not core.vmm".into()))?;
            (
                tracked.info.vm_id_hex.clone(),
                api,
                tracked.info.clone(),
                tracked.info.rootfs_image.as_ref().map(PathBuf::from),
                tracked.core_vmm_cmdline.clone().unwrap_or_default(),
                tracked.guest_origin.clone(),
            )
        };
        let canonical_name = src_info
            .vm_name
            .clone()
            .unwrap_or_else(|| src_vm_id_hex.clone());
        // An existing shadow stays armed when there is no link for its successor.
        let shadow_peer = self.resolve_target_peer(shadow_peer_name).await?;
        self.check_running_target(&shadow_peer.meta, src_info.vcpus, src_info.memory_bytes, origin.as_ref())?;
        let links = self.shadow_links(&shadow_peer).await?;
        if self.is_vm_migrating(&canonical_name) {
            return Err(FabricError::InvalidState(format!(
                "vm '{canonical_name}' is migrating; deferring shadow_live"
            )));
        }
        self.usage.refuse_throttled(parse_vm_id(&src_vm_id_hex)?)?;
        // An epoch starts the processors of the guest again.
        self.sleep.refuse_fenced(&src_vm_id_hex)?;
        let (devices, node_bound_lease) = self.node_bound_lease(&src_vm_id_hex).await?;
        let lan_domains = (2 + links.witnesses.len()) as u32;
        let policy = ShadowLivePolicy {
            confidential: ISOLATION_CLASS == IsolationClass::ConfidentialVm,
            underlay_tier: links.shadow.tier,
            rtt_us: links.shadow.rtt_us,
            bmc_pdu_fence,
            lan_witness_domains: lan_domains,
            max_witness_rtt_us: links.max_rtt_us,
            t_max_shadow_ms: TIMING.t_max_shadow_ms,
            lan_storage_domains: links.storage_domains,
            writable_layer2,
            node_bound_lease,
        };
        let admission = evaluate_shadow_live_admission(&policy);
        if !admission.admitted {
            return Err(FabricError::Denied(admission.reason));
        }
        let mut pacer = EpochPacer::new(epoch_ms)?;
        let source_profile = Self::running_core_vmm_profile(&api_sock)?;

        let unmodified = src_info.unmodified.unwrap_or(false);
        let disk_size = disk_path_opt.as_deref().map_or(Ok(0), size_of_disk)?;
        let mig_id = format!("cvmm-shadow-{canonical_name}-{}", BootTime::now().as_millis());
        let begin_req = CoreVmmMigBeginReq {
            mig_id: mig_id.clone(),
            vm_name: canonical_name.clone(),
            vcpus: src_info.vcpus,
            memory_bytes: src_info.memory_bytes,
            disk_size,
            workspace_id: src_info.workspace_id.clone(),
            persistent: src_info.persistent.unwrap_or(false),
            unmodified,
            enable_gpu: src_info.enable_gpu.unwrap_or(false),
            cmdline,
            for_shadow: true,
            shadow_peer_node: Some(self.identity.node_name.clone()),
            source_profile,
            origin,
        };
        let stop_notify = Arc::new(StopSignal::default());
        let cancelled = Arc::new(AtomicBool::new(false));
        let epoch_in_flight = Arc::new(AsyncMutex::new(()));
        let voters = ShadowVoters {
            vm_name: canonical_name.clone(),
            mig_id: mig_id.clone(),
            shadow: shadow_peer.meta.node_name.clone(),
            witnesses: links.witnesses.clone(),
        };
        let vm = Arc::new(WorkerPower(api_sock.clone()));
        let (lease, voting_peers) = self.new_shadow_lease(&voters, &shadow_peer, writable_layer2, &src_vm_id_hex, vm).await?;
        let session = ShadowSessionState {
            lease: Some(Arc::clone(&lease)),
            fencing_token: 1,
            rtt_us: links.shadow.rtt_us,
            t_max_shadow_ms: policy.t_max_shadow_ms,
            witness_quorum_ok: true,
            lan_storage_domains: links.storage_domains,
            writable_layer2,
            witness_nodes: links.witnesses.clone(),
            stop_notify: Arc::clone(&stop_notify),
            cancelled: Arc::clone(&cancelled),
            epoch_in_flight: Arc::clone(&epoch_in_flight),
            epoch_ms,
            bmc_pdu_fence,
            ..ShadowSessionState::new(
                &canonical_name,
                &mig_id,
                "active",
                (&self.identity.node_name, self.identity.host_id),
                &shadow_peer.meta.node_name,
            )
        };
        // An existing shadow stays armed until nothing on this host refuses its successor.
        self.disarm_active_shadow_session(&canonical_name, "shadow-restart").await?;
        self.begin_active_session(&src_vm_id_hex, session).await?;
        drop(devices);

        let start = async {
            // Pin/exclude M21-3 remote RAM eviction while shadow_live is active.
            let _ = call_worker(
                &api_sock,
                &CoreVmmWorkerReq::SetShadowLiveActive { active: true },
            )?;
            let _ = call_worker(&api_sock, &CoreVmmWorkerReq::EnableDirtyLog)?;

            let begin_env = self
                .call_peer_entry(
                    &shadow_peer,
                    PeerFrameOp::CoreVmmMigBegin,
                    minicbor::to_vec(&begin_req)
                        .map_err(|e| FabricError::InvalidState(format!("encode shadow begin: {e}")))?,
                )
                .await?;
            let begin_resp: CoreVmmMigBeginResp = minicbor::decode(&begin_env.payload)
                .map_err(|e| FabricError::InvalidState(format!("decode shadow begin resp: {e}")))?;

            self.hold_shadow_lease(&lease, &voting_peers, &src_vm_id_hex).await?;

            let mut swap = SwapHandover::new(&shadow_peer, &src_vm_id_hex);
            swap.staged(&mig_id, &begin_resp.dst_vm_id_hex);
            self.precopy_swap(&mut swap).await?;
            // A guest that nothing is injected into mounts no workspace.
            let mut workspace = if unmodified {
                None
            } else {
                let mut workspace = self.epoch_workspace(&src_vm_id_hex, Some(&api_sock)).await?;
                self.send_whole_workspace(&shadow_peer, (&canonical_name, &mig_id), &mut workspace).await?;
                Some(workspace)
            };
            let mut changes = Unacknowledged::after(swap);
            let mut disk = disk_path_opt.map(|path| EpochDisk::new(path, begin_resp.existing_disk_hashes));
            self
                .push_one_core_vmm_shadow_epoch(
                    &canonical_name,
                    &src_vm_id_hex,
                    &api_sock,
                    &mig_id,
                    &cancelled,
                    &epoch_in_flight,
                    &lease,
                    1,
                    1,
                    &shadow_peer,
                    &links.witnesses,
                    disk.as_mut(),
                    workspace.as_mut(),
                    &mut changes,
                    writable_layer2,
                    links.storage_domains,
                    policy.t_max_shadow_ms,
                    links.shadow.rtt_us,
                )
                .await?;
            FabricResult::Ok((changes, disk, workspace))
        };
        let (mut changes, mut disk, mut workspace) = match start.await {
            Ok(sent) => sent,
            Err(e) => {
                self.abandon_shadow_start(&voters, &e).await;
                return Err(e);
            }
        };

        let loop_daemon = self.clone();
        let loop_name = canonical_name.clone();
        let loop_vid = src_vm_id_hex.clone();
        let loop_stop = Arc::clone(&stop_notify);
        let loop_cancelled = Arc::clone(&cancelled);
        let loop_in_flight = Arc::clone(&epoch_in_flight);
        tokio::spawn(async move {
            let mut epoch = 2u64;
            let mut fence = 2u64;
            loop {
                if loop_cancelled.load(Ordering::SeqCst) {
                    break;
                }
                tokio::select! {
                    () = loop_stop.notified() => break,
                    () = loop_daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(pacer.pause()) => {
                        if loop_cancelled.load(Ordering::SeqCst)
                            || !loop_daemon.vms.lock().await.contains_key(&loop_vid)
                        {
                            break;
                        }
                        let pushed = loop_daemon
                            .push_one_core_vmm_shadow_epoch(
                                &loop_name,
                                &loop_vid,
                                &api_sock,
                                &mig_id,
                                &loop_cancelled,
                                &loop_in_flight,
                                &lease,
                                epoch,
                                fence,
                                &shadow_peer,
                                &links.witnesses,
                                disk.as_mut(),
                                workspace.as_mut(),
                                &mut changes,
                                writable_layer2,
                                links.storage_domains,
                                policy.t_max_shadow_ms,
                                links.shadow.rtt_us,
                            )
                            .await;
                        match pushed {
                            Ok(sent) => loop_daemon.pace_shadow_epochs(&loop_name, &mut pacer, sent).await,
                            Err(e) => {
                                if loop_cancelled.load(Ordering::SeqCst) {
                                    break;
                                }
                                let still_ours = loop_daemon
                                    .shadow_sessions
                                    .lock()
                                    .await
                                    .get(&loop_name)
                                    .is_some_and(|st| st.mig_id == mig_id);
                                if !still_ours {
                                    break;
                                }
                                eprintln!("fabricd: core.vmm shadow epoch {epoch} failed for '{loop_name}': {e}");
                                let _ = fs::remove_dir_all(
                                    loop_daemon
                                        .config
                                        .state_dir
                                        .join("core-vmm")
                                        .join(&loop_vid)
                                        .join("shadow-snap"),
                                );
                                let fence = loop_daemon.fence_for_degrading(&voters, &lease, &e.to_string()).await;
                                if let Some(st) = loop_daemon.shadow_sessions.lock().await.get_mut(&loop_name) {
                                    if st.mig_id == mig_id && st.divergence.try_degrade_to_default(fence).is_ok() {
                                        st.degraded_reason = Some(e.to_string());
                                        st.ha_mode = HaMode::DefaultNonLockstep;
                                        let _ = call_worker(&api_sock, &CoreVmmWorkerReq::SetShadowLiveActive { active: false });
                                        if let Some(workspace) = &workspace {
                                            workspace.stop();
                                        }
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                        }
                        epoch = epoch.saturating_add(1);
                        fence = fence.saturating_add(1);
                    }
                }
            }
        });

        self.shadow_sessions
            .lock()
            .await
            .get(&canonical_name)
            .map(ShadowSessionState::to_status)
            .ok_or_else(|| FabricError::NotFound("shadow session missing".into()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn push_one_core_vmm_shadow_epoch(
        &self,
        vm_name: &str,
        vm_id_hex: &str,
        api_sock: &Path,
        mig_id: &str,
        cancelled: &AtomicBool,
        epoch_in_flight: &AsyncMutex<()>,
        lease: &PrimaryLease,
        epoch: u64,
        fencing_token: u64,
        shadow_peer: &PeerEntry,
        witness_nodes: &[String],
        mut disk: Option<&mut EpochDisk>,
        workspace: Option<&mut EpochWorkspace>,
        changes: &mut Unacknowledged,
        writable_layer2: bool,
        lan_storage_domains: u32,
        t_max_shadow_ms: u64,
        rtt_us: u64,
    ) -> FabricResult<EpochSent> {
        let _in_flight = epoch_in_flight.lock().await;
        if cancelled.load(Ordering::SeqCst) {
            return Err(FabricError::InvalidState("shadow session cancelled".into()));
        }
        let t0 = Instant::now();
        let snap_dir = self
            .config
            .state_dir
            .join("core-vmm")
            .join(vm_id_hex)
            .join("shadow-snap");
        let is_first = epoch == 1;
        let full_ram = changes.take_dirty_log() || is_first;
        let request = CoreVmmWorkerReq::SnapshotDelta {
            out_dir: snap_dir.display().to_string(),
            resume_after: false,
            full_ram,
        };
        let taken = async |stopped: VmStopped| -> FabricResult<_> {
            match call_worker(api_sock, &request)? {
                CoreVmmWorkerResp::SnapshotDone { .. } => {}
                CoreVmmWorkerResp::Error(m) => return Err(FabricError::Transport(m)),
                other => return Err(FabricError::InvalidState(format!("unexpected shadow snap: {other:?}"))),
            }
            self.collect_swap(vm_id_hex, &stopped, changes).await?;
            if let Some(workspace) = workspace {
                workspace.read(&stopped, changes).await?;
            }
            match disk.as_deref_mut() {
                Some(disk) => disk.freeze(&stopped, changes).await,
                None => Ok(None),
            }
        };
        let frozen_disk = lease.with_vm_stopped(epoch, taken).await?;

        let ram_pages = if full_ram {
            let rp = snap_dir.join("memory.raw");
            let hp = snap_dir.join("virtio-mem.bin");
            let res = tokio::task::spawn_blocking({
                let rp = rp.clone();
                let hp = hp.clone();
                move || -> FabricResult<Vec<RamPageEntry>> {
                    // Only a new shadow is all zeros.
                    let mut pages = read_raw_ram_pages(&rp, is_first)?;
                    pages.extend(read_hotplug_pages(&hp, is_first)?);
                    Ok(pages)
                }
            })
            .await
            .map_err(|e| FabricError::Transport(format!("join shadow full ram: {e}")))?;
            let _ = fs::remove_file(&rp);
            let _ = fs::remove_file(&hp);
            res?
        } else {
            let dp = snap_dir.join("dirty-pages.bin");
            let res = tokio::task::spawn_blocking({
                let dp = dp.clone();
                move || read_dirty_delta_file(&dp)
            })
            .await
            .map_err(|e| FabricError::Transport(format!("join shadow delta ram: {e}")))?;
            let _ = fs::remove_file(&dp);
            res?
        };
        changes.add_ram_pages(ram_pages);

        if let (Some(disk), Some(frozen)) = (disk, frozen_disk) {
            disk.read(frozen, changes).await?;
        }

        // The memory of this epoch does not fit the state of an earlier one.
        let state_cbor = fs::read(snap_dir.join("core-vmm-state.cbor"))
            .map_err(|e| FabricError::Transport(format!("read the state of a shadow epoch: {e}")))?;
        let _ = fs::remove_file(snap_dir.join("memory.raw"));
        let _ = fs::remove_file(snap_dir.join("dirty-pages.bin"));
        let _ = fs::remove_file(snap_dir.join("virtio-mem.bin"));

        let dirty_bytes = changes.bytes();
        let collecting = t0.elapsed();

        // The last frame goes with the state of the VM and commits the epoch.
        let mut last = EpochPart::default();
        let mut frames = changes.frames(CORE_VMM_PAGES_PER_BATCH).peekable();
        while let Some(part) = frames.next() {
            if cancelled.load(Ordering::SeqCst) {
                return Err(FabricError::InvalidState("shadow session cancelled".into()));
            }
            if frames.peek().is_none() {
                last = part;
                break;
            }
            let EpochPart { ram_pages, disk_blocks, swap_extents, workspace_steps } = part;
            let frame = CoreVmmShadowEpochPushReq {
                vm_name: vm_name.to_string(),
                mig_id: mig_id.to_string(),
                epoch,
                ram_pages,
                disk_blocks,
                state_cbor: None,
                is_final: false,
                writable_layer2,
                lan_storage_domains,
                t_max_shadow_ms,
                rtt_us,
                primary_node: self.identity.node_name.clone(),
                fencing_token,
                witness_nodes: witness_nodes.to_vec(),
                swap_extents,
                workspace_steps,
            };
            self.call_peer_entry(
                shadow_peer,
                PeerFrameOp::CoreVmmShadowEpochPush,
                minicbor::to_vec(&frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow batch: {e}")))?,
            )
            .await?;
        }
        drop(frames);
        let EpochPart { ram_pages, disk_blocks, swap_extents, workspace_steps } = last;

        if cancelled.load(Ordering::SeqCst) {
            return Err(FabricError::InvalidState("shadow session cancelled".into()));
        }
        let final_frame = CoreVmmShadowEpochPushReq {
            vm_name: vm_name.to_string(),
            mig_id: mig_id.to_string(),
            epoch,
            ram_pages,
            disk_blocks,
            state_cbor: Some(state_cbor),
            is_final: true,
            writable_layer2,
            lan_storage_domains,
            t_max_shadow_ms,
            rtt_us,
            primary_node: self.identity.node_name.clone(),
            fencing_token,
            witness_nodes: witness_nodes.to_vec(),
            swap_extents,
            workspace_steps,
        };
        let ack_env = self
            .call_peer_entry(
                shadow_peer,
                PeerFrameOp::CoreVmmShadowEpochPush,
                minicbor::to_vec(&final_frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow final: {e}")))?,
            )
            .await?;
        let ack: ShadowEpochAckResp = minicbor::decode(&ack_env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode ShadowEpochAckResp: {e}")))?;
        let sending = t0.elapsed().saturating_sub(collecting);
        let has_all = ack.swap_extents == changes.swap_extent_count() && ack.workspace_steps == changes.workspace_step_count();
        if !ack.committed || !has_all {
            return Err(FabricError::InvalidState(format!("the shadow did not commit epoch {epoch}")));
        }
        changes.acknowledge();
        if let Some(st) = self.shadow_sessions.lock().await.get_mut(vm_name) {
            st.committed_epoch = ack.epoch;
            st.fencing_token = fencing_token;
            lease.commit(ack.epoch, fencing_token);
            st.last_ack_boot_ms = BootTime::now().as_millis();
        }
        Ok(EpochSent { dirty_bytes, collecting, sending })
    }

    /// Whether the microVM is one whose network this host has to speak to, since its guest runs no agent.
    ///
    /// Only a microVM that this host knows nothing of has every peer asked, so that a peer that does not answer holds up no stream to a microVM of another.
    pub(crate) async fn can_bridge_core_vmm_net(&self, vm_name_or_id: &str) -> bool {
        let has_no_agent = |info: &DaemonVmInfo| info.runtime_id == "core.vmm" && info.unmodified == Some(true);
        let is_it =
            |info: &&DaemonVmInfo| info.vm_id_hex == vm_name_or_id || info.vm_name.as_deref() == Some(vm_name_or_id);
        if let Some(id) = self.resolve_local_vm_id(vm_name_or_id).await {
            return self.vms.lock().await.get(&id).is_some_and(|vm| has_no_agent(&vm.info));
        }
        if self.remote_vms.lock().await.values().map(|vm| &vm.info).filter(is_it).any(has_no_agent) {
            return true;
        }
        if let Some(record) = self.vips.owner(vm_name_or_id).await {
            let owner = self.peers.lock().await.get(&record.owner_host_id).cloned();
            if let Some(owner) = owner {
                let Ok(reply) = self.call_peer_entry(&owner, PeerFrameOp::VmListRemote, Vec::new()).await else {
                    return false;
                };
                let Ok(vms) = minicbor::decode::<Vec<DaemonVmInfo>>(&reply.payload) else { return false };
                if let Some(info) = vms.iter().find(is_it) {
                    return has_no_agent(info);
                }
            }
        }
        self.vm_list_fleet().await.iter().filter(is_it).any(has_no_agent)
    }

    /// Connect to the network of a local microVM. What its guest sends there is held in the worker.
    #[cfg(unix)]
    async fn open_local_core_vmm_net(&self, vm_name_or_id: &str) -> Option<HeldStream> {
        let id = self.resolve_local_vm_id(vm_name_or_id).await?;
        let sock = self
            .vms
            .lock()
            .await
            .get(&id)
            .and_then(|v| v.core_vmm_net_socket.clone())?;
        let stream = UnixStream::connect(&sock).await.ok()?;
        Some(HeldStream::from(stream))
    }

    #[cfg(unix)]
    pub(crate) async fn open_core_vmm_net_once(
        &self,
        vm_name_or_id: &str,
    ) -> Option<crate::daemon_m16::TcpStreamOrUnix> {
        if let Some(u) = self.open_local_core_vmm_net(vm_name_or_id).await {
            return Some(crate::daemon_m16::TcpStreamOrUnix::Unix(u));
        }
        let vip_owner = self
            .vips
            .owner(vm_name_or_id)
            .await
            .map(|v| v.owner_host_id);
        let mut peers = Vec::new();
        if let Some(hid) = vip_owner {
            if let Some(p) = self.peers.lock().await.get(&hid).cloned() {
                peers.push(p);
            }
        }
        for p in self.peers.lock().await.values() {
            if !peers.iter().any(|x| x.meta.host_id == p.meta.host_id) {
                peers.push(p.clone());
            }
        }
        let req_bytes = minicbor::to_vec(&CoreVmmNetBridgeReq {
            vm_name_or_id: vm_name_or_id.to_string(),
        })
        .ok()?;
        for peer in peers {
            for addr in self.paths.candidates(&peer) {
                let connecting = self.links.dial(&addr, peer.meta.host_id, None, &[]);
                let Ok(Ok(mut s)) = tokio::time::timeout(Duration::from_millis(500), connecting).await else {
                    continue;
                };
                let req_id = self
                    .req_seq
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let env = sign_peer_frame(
                    &self.identity,
                    req_id,
                    PeerFrameOp::CoreVmmNetBridge,
                    req_bytes.clone(),
                );
                let Ok(raw) = minicbor::to_vec(&env) else {
                    continue;
                };
                if write_framed_bytes(&mut s, &raw).await.is_err() {
                    continue;
                }
                let Ok(Ok(reply_raw)) =
                    tokio::time::timeout(Duration::from_secs(2), read_framed_bytes(&mut s)).await
                else {
                    continue;
                };
                let Ok(reply) = minicbor::decode::<PeerFrameEnvelope>(&reply_raw) else {
                    continue;
                };
                if self
                    .authorize_peer_reply(&reply, Some(peer.meta.host_id))
                    .await
                    .is_ok()
                    && reply.op == PeerFrameOp::Ack
                {
                    return Some(crate::daemon_m16::TcpStreamOrUnix::Peer(Box::new(s)));
                }
            }
        }
        None
    }

    #[cfg(unix)]
    pub(crate) async fn serve_remote_core_vmm_net_bridge(
        &self,
        mut peer_stream: crate::peer_link::PeerStream,
        env: PeerFrameEnvelope,
    ) -> FabricResult<()> {
        if let Err(e) = self.authorize_inbound_peer_frame(&env).await {
            let err = sign_peer_frame(
                &self.identity,
                env.request_id,
                PeerFrameOp::Error,
                e.to_string().into_bytes(),
            );
            if let Ok(b) = minicbor::to_vec(&err) {
                let _ = write_framed_bytes(&mut peer_stream, &b).await;
            }
            return Ok(());
        }
        let req: CoreVmmNetBridgeReq = match minicbor::decode(&env.payload) {
            Ok(r) => r,
            Err(e) => {
                let err = sign_peer_frame(
                    &self.identity,
                    env.request_id,
                    PeerFrameOp::Error,
                    format!("decode CoreVmmNetBridgeReq: {e}").into_bytes(),
                );
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut peer_stream, &b).await;
                }
                return Ok(());
            }
        };
        if let Err(e) = self.check_tenant(env.sender_host_id, &req.vm_name_or_id).await {
            return self.refuse_upgrade(&mut peer_stream, env.request_id, &e).await;
        }
        // Held until the bridge ends. The peer does not say which port it is for, so one for SSH counts too.
        let admitted = self.admit_ingress(&req.vm_name_or_id, None).await;
        let net_sock = match &admitted {
            Ok(_) => self.open_local_core_vmm_net(&req.vm_name_or_id).await,
            Err(_) => None,
        };
        let Some(mut net_sock) = net_sock else {
            let err = sign_peer_frame(
                &self.identity,
                env.request_id,
                PeerFrameOp::Error,
                match &admitted {
                    Ok(_) => format!("no local core.vmm net socket for '{}'", req.vm_name_or_id),
                    Err(e) => e.to_string(),
                }
                .into_bytes(),
            );
            if let Ok(b) = minicbor::to_vec(&err) {
                let _ = write_framed_bytes(&mut peer_stream, &b).await;
            }
            return Ok(());
        };
        let ack = sign_peer_frame(&self.identity, env.request_id, PeerFrameOp::Ack, Vec::new());
        let ack_bytes = minicbor::to_vec(&ack)
            .map_err(|e| FabricError::InvalidState(format!("encode Ack: {e}")))?;
        write_framed_bytes(&mut peer_stream, &ack_bytes).await?;
        let _ = tokio::io::copy_bidirectional(&mut peer_stream, &mut net_sock).await;
        Ok(())
    }

    /// Pass everything between `client` and `port` of a guest without an agent, over `network`, the connection to its network. `interrupted` is told when that is lost and when there is another, and `accepted` when the guest takes the connection of the client.
    #[cfg(unix)]
    pub(crate) async fn bridge_core_vmm_l2_tcp<S>(
        &self,
        client: &mut S,
        vm_name_or_id: &str,
        port: u16,
        network: crate::daemon_m16::TcpStreamOrUnix,
        interrupted: &watch::Sender<bool>,
        accepted: Option<oneshot::Sender<()>>,
    ) -> Ended
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let reconnect = || async move {
            interrupted.send_replace(true);
            let network = self.open_core_vmm_net_once(vm_name_or_id).await?;
            interrupted.send_replace(false);
            Some(BridgeEthStream::from(network))
        };
        bridge_l2_tcp_stream(client, port, network.into(), reconnect, accepted).await
    }

    pub(crate) async fn test_local_core_vmm_paging(
        &self,
        vm_name_or_id: &str,
        offset_bytes: u64,
    ) -> FabricResult<(u64, u64, bool, String)> {
        let id = self
            .resolve_local_vm_id(vm_name_or_id)
            .await
            .ok_or_else(|| FabricError::NotFound(format!("local vm '{vm_name_or_id}' not found")))?;
        let api_sock = self
            .vms
            .lock()
            .await
            .get(&id)
            .and_then(|v| v.live_core_vmm_sock.clone())
            .ok_or_else(|| FabricError::Unsupported("VM is not core.vmm".into()))?;
        let _processors = self.claim_processors(parse_vm_id(&id)?).await?;
        if let CoreVmmWorkerResp::Error(e) = call_worker(&api_sock, &CoreVmmWorkerReq::Pause)? {
            return Err(FabricError::Transport(e));
        }
        let res = call_worker(&api_sock, &CoreVmmWorkerReq::TestLevel0Paging { offset_bytes });
        if !self.sleep.is_fenced(&id) {
            let _ = call_worker(&api_sock, &CoreVmmWorkerReq::Resume);
        }
        match res? {
            CoreVmmWorkerResp::PagingReport {
                evicted,
                fault_ins,
                roundtrip_ok,
                detail,
            } => Ok((evicted, fault_ins, roundtrip_ok, detail)),
            CoreVmmWorkerResp::Error(m) => Err(FabricError::Transport(m)),
            other => Err(FabricError::InvalidState(format!("unexpected paging resp: {other:?}"))),
        }
    }

    pub(crate) async fn vm_test_level0_paging(
        &self,
        vm_name_or_id: &str,
        offset_bytes: u64,
    ) -> FabricResult<(u64, u64, bool, String)> {
        if let Ok(res) = self
            .test_local_core_vmm_paging(vm_name_or_id, offset_bytes)
            .await
        {
            return Ok(res);
        }
        let owner = self.resolve_vm_owner(vm_name_or_id).await?;
        match owner {
            crate::daemon::VmLocation::Local(id) => {
                self.test_local_core_vmm_paging(&id, offset_bytes).await
            }
            crate::daemon::VmLocation::Remote(route) => {
                let peer = self.resolve_target_peer(&route.owner_node).await?;
                let req = CoreVmmTestPagingReq {
                    vm_name_or_id: route.info.vm_id_hex,
                    offset_bytes,
                };
                let env = self
                    .call_peer_entry(
                        &peer,
                        PeerFrameOp::CoreVmmTestPaging,
                        minicbor::to_vec(&req)
                            .map_err(|e| FabricError::InvalidState(format!("encode paging req: {e}")))?,
                    )
                    .await?;
                let resp: CoreVmmTestPagingResp = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode paging resp: {e}")))?;
                Ok((
                    resp.evicted,
                    resp.fault_ins,
                    resp.roundtrip_ok,
                    resp.detail,
                ))
            }
        }
    }
}

#[cfg(unix)]
enum BridgeEthStream {
    Unix(HeldStream),
    Tcp(TcpStream),
    Peer(Box<crate::peer_link::PeerStream>),
}

#[cfg(unix)]
impl From<crate::daemon_m16::TcpStreamOrUnix> for BridgeEthStream {
    fn from(stream: crate::daemon_m16::TcpStreamOrUnix) -> Self {
        match stream {
            crate::daemon_m16::TcpStreamOrUnix::Unix(stream) => Self::Unix(stream),
            crate::daemon_m16::TcpStreamOrUnix::Tcp(stream) => Self::Tcp(stream),
            crate::daemon_m16::TcpStreamOrUnix::Peer(stream) => Self::Peer(stream),
        }
    }
}

#[cfg(unix)]
impl AsyncRead for BridgeEthStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            BridgeEthStream::Unix(u) => std::pin::Pin::new(u).poll_read(cx, buf),
            BridgeEthStream::Tcp(t) => std::pin::Pin::new(t).poll_read(cx, buf),
            BridgeEthStream::Peer(p) => std::pin::Pin::new(p).poll_read(cx, buf),
        }
    }
}

#[cfg(unix)]
impl AsyncWrite for BridgeEthStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            BridgeEthStream::Unix(u) => std::pin::Pin::new(u).poll_write(cx, buf),
            BridgeEthStream::Tcp(t) => std::pin::Pin::new(t).poll_write(cx, buf),
            BridgeEthStream::Peer(p) => std::pin::Pin::new(p).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            BridgeEthStream::Unix(u) => std::pin::Pin::new(u).poll_flush(cx),
            BridgeEthStream::Tcp(t) => std::pin::Pin::new(t).poll_flush(cx),
            BridgeEthStream::Peer(p) => std::pin::Pin::new(p).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            BridgeEthStream::Unix(u) => std::pin::Pin::new(u).poll_shutdown(cx),
            BridgeEthStream::Tcp(t) => std::pin::Pin::new(t).poll_shutdown(cx),
            BridgeEthStream::Peer(p) => std::pin::Pin::new(p).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use fabric_schema::cpu_abi::{CTR_IDC, LateIdRegs, UntrappedFeatures};

    #[cfg(unix)]
    use crate::daemon::tests::{enrolled_pair_on, track_fake_vm};
    #[cfg(unix)]
    use crate::membership::tests::{OTHER_FABRIC, peer_like};
    use crate::workspace::LocalHostCapabilities;
    use std::io::{Seek, Write};

    /// The processors of every host of [`host_profile`].
    pub(crate) const SILICON: &str = "midr:410fd4f1";

    /// What `core.vmm` is, with a guest of one vCPU, on a host of `os` whose page is `host_page_size` bytes and whose counter ticks at `cntfrq_hz`.
    pub(crate) fn host_profile(os: &str, host_page_size: u64, cntfrq_hz: u64) -> CoreVmmHostProfile {
        let features = UntrappedFeatures { ssbs: 0, late: Some(LateIdRegs::default()) };
        let cpu = Arm64HostCpu {
            silicon: SILICON.into(),
            os_version: os.into(),
            ctr_el0: 0x8444_c004,
            clidr_el1: 0,
            max_ipa_bits: 40,
            max_vcpus: 8,
            midr_writable: false,
            present: features,
            visible: features,
        };
        CoreVmmHostProfile {
            os: os.into(),
            arch: "aarch64".into(),
            host_page_size,
            ipa_granule_bytes: 4096,
            cntfrq_hz,
            cache_geometry: fabric_schema::arm64_state::Arm64CacheGeometry::from_ctr_and_dczid(0x8444_c004, 0x4),
            host_dax_enabled: false,
            supported: true,
            id_aa64: fabric_schema::arm64_state::Arm64FeatureBaseline::default(),
            guest_cpu: Some(cpu.guest(1, 40)),
            host_cpu: Some(cpu),
        }
    }

    /// A daemon in `dir` whose host has `profile` as its `core.vmm` profile.
    async fn daemon_with_profile(dir: &Path, name: &str, profile: Option<CoreVmmHostProfile>) -> FabricDaemon {
        let config = crate::daemon::DaemonConfig {
            state_dir: dir.join(name),
            node_name: name.into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir.join(format!("{name}.sock")),
            bootstrap_peers: Vec::new(),
        };
        let host_caps = crate::workspace::LocalHostCapabilities {
            core_vmm_profile: profile,
            ..crate::workspace::LocalHostCapabilities::probe()
        };
        FabricDaemon::start_on_host(config, None, Vec::new(), host_caps, Arc::new(crate::warm_vms::WithHostKernel))
            .await
            .unwrap()
    }

    fn begin_from(source_profile: CoreVmmHostProfile) -> CoreVmmMigBeginReq {
        CoreVmmMigBeginReq {
            mig_id: "mig-pair".into(),
            vm_name: "pair".into(),
            vcpus: 1,
            memory_bytes: 64 * 1024 * 1024,
            disk_size: 0,
            workspace_id: None,
            persistent: false,
            unmodified: false,
            enable_gpu: false,
            cmdline: String::new(),
            for_shadow: false,
            shadow_peer_node: None,
            source_profile,
            origin: Some(origin_on(SILICON, VcpuElasticityMode::Fixed)),
        }
    }

    /// A shadow session and a staging entry of `dst` that a refused begin must leave in place.
    async fn untouched_by_a_refused_begin(dst: &FabricDaemon, dir: &Path) {
        assert!(dst.shadow_sessions.lock().await.is_empty());
        assert!(dst.core_vmm_mig_staging.lock().await.is_empty());
        assert!(!dir.join("core-vmm").exists() || fs::read_dir(dir.join("core-vmm")).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn a_begin_from_a_host_that_the_destination_cannot_take_a_microvm_from_is_denied() {
        let dir = tempfile::tempdir().unwrap();
        let dst = daemon_with_profile(dir.path(), "dst", Some(host_profile("linux", 4096, 25_000_000))).await;
        let refused = [
            ("a counter that ticks at another rate", host_profile("linux", 4096, 1_000_000_000)),
            ("a Linux host with 16 KiB pages", host_profile("linux", 16_384, 25_000_000)),
            ("a macOS host, which pairs with a Linux host only when its counter agrees", host_profile("macos", 16_384, 24_000_000)),
            (
                "a guest of which the source does not tell what it was given",
                CoreVmmHostProfile { guest_cpu: None, ..host_profile("linux", 4096, 25_000_000) },
            ),
        ];
        for (why, source) in refused {
            let err = dst.handle_core_vmm_mig_begin(HostId([1; 32]), begin_from(source)).await.unwrap_err();
            assert!(matches!(err, FabricError::Denied(_)), "{why}: {err:?}");
            untouched_by_a_refused_begin(&dst, &dir.path().join("dst")).await;
        }
        dst.shutdown();
    }

    #[tokio::test]
    async fn a_begin_from_a_host_with_16_kib_pages_is_denied_on_a_macos_destination_too() {
        let dir = tempfile::tempdir().unwrap();
        let dst = daemon_with_profile(dir.path(), "dst", Some(host_profile("macos", 16_384, 24_000_000))).await;
        let err = dst
            .handle_core_vmm_mig_begin(HostId([1; 32]), begin_from(host_profile("linux", 16_384, 24_000_000)))
            .await
            .unwrap_err();
        assert!(matches!(err, FabricError::Denied(_)), "{err:?}");
        dst.shutdown();
    }

    #[tokio::test]
    async fn a_begin_from_a_compatible_host_goes_on_past_the_check_of_the_pair() {
        let dir = tempfile::tempdir().unwrap();
        let dst = daemon_with_profile(dir.path(), "dst", Some(host_profile("macos", 16_384, 24_000_000))).await;
        // The host of the test has no worker to start, so the begin ends there and not at the check.
        let err = dst
            .handle_core_vmm_mig_begin(HostId([1; 32]), begin_from(host_profile("linux", 4096, 24_000_000)))
            .await
            .unwrap_err();
        assert!(!matches!(err, FabricError::Denied(_)), "{err:?}");
        dst.shutdown();
    }

    #[tokio::test]
    async fn a_host_without_core_vmm_takes_no_begin_and_sends_none() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon_with_profile(dir.path(), "plain", None).await;
        let err = daemon
            .handle_core_vmm_mig_begin(HostId([1; 32]), begin_from(host_profile("linux", 4096, 25_000_000)))
            .await
            .unwrap_err();
        assert!(matches!(err, FabricError::Unsupported(_)), "{err:?}");
        assert!(matches!(daemon.core_vmm_profile(), Err(FabricError::Unsupported(_))));
        daemon.shutdown();
    }

    #[test]
    fn a_begin_without_the_profile_of_the_source_does_not_decode() {
        let with = begin_from(host_profile("linux", 4096, 25_000_000));
        let bytes = minicbor::to_vec(&with).unwrap();
        let back: CoreVmmMigBeginReq = minicbor::decode(&bytes).unwrap();
        assert_eq!(back.source_profile, with.source_profile);

        #[derive(minicbor::Encode)]
        #[cbor(map)]
        struct Old {
            #[n(0)]
            mig_id: String,
            #[n(1)]
            vm_name: String,
            #[n(2)]
            vcpus: u32,
            #[n(3)]
            memory_bytes: u64,
            #[n(4)]
            disk_size: u64,
            #[n(6)]
            persistent: bool,
            #[n(7)]
            unmodified: bool,
            #[n(8)]
            enable_gpu: bool,
            #[n(9)]
            cmdline: String,
            #[n(10)]
            for_shadow: bool,
        }
        let old = minicbor::to_vec(Old {
            mig_id: "m".into(),
            vm_name: "v".into(),
            vcpus: 1,
            memory_bytes: 1,
            disk_size: 0,
            persistent: false,
            unmodified: false,
            enable_gpu: false,
            cmdline: String::new(),
            for_shadow: false,
        })
        .unwrap();
        assert!(minicbor::decode::<CoreVmmMigBeginReq>(&old).is_err());
    }

    #[tokio::test]
    async fn migration_guard_blocks_overlap_and_releases_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FabricDaemon::start(crate::daemon::DaemonConfig {
            state_dir: dir.path().to_path_buf(),
            node_name: "mig-guard-node".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir.path().join("mig.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();

        assert!(!daemon.is_vm_migrating("default"));
        {
            let _g = daemon.begin_vm_migration_guard("default").unwrap();
            assert!(daemon.is_vm_migrating("default"));
            assert!(daemon.begin_vm_migration_guard("default").is_err());
        }
        assert!(!daemon.is_vm_migrating("default"));
        let _g2 = daemon.begin_vm_migration_guard("default").unwrap();
        assert!(daemon.is_vm_migrating("default"));
        drop(_g2);
        daemon.shutdown();
    }

    #[test]
    fn read_raw_ram_pages_skips_zero_chunks_across_4mib_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("memory.raw");
        let mut f = fs::File::create(&path).unwrap();
        // Page 1 (offset 4096) non-zero in first 4 MiB chunk.
        let mut p1 = vec![0u8; RAM_PAGE_BYTES];
        p1[0] = 0xab;
        f.seek(SeekFrom::Start(RAM_PAGE_BYTES as u64)).unwrap();
        f.write_all(&p1).unwrap();
        // Second 4 MiB chunk entirely zero (sparse hole).
        // Page at 8 MiB + 8192 (page_index 2050) non-zero in third 4 MiB chunk.
        let off3 = (8 * 1024 * 1024 + 2 * RAM_PAGE_BYTES) as u64;
        let mut p3 = vec![0u8; RAM_PAGE_BYTES];
        p3[RAM_PAGE_BYTES - 1] = 0xcd;
        f.seek(SeekFrom::Start(off3)).unwrap();
        f.write_all(&p3).unwrap();
        f.set_len(12 * 1024 * 1024).unwrap();
        drop(f);

        let pages = read_raw_ram_pages(&path, true).unwrap();
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].page_index, 1);
        assert_eq!(pages[0].data[0], 0xab);
        assert_eq!(pages[1].page_index, 2050);
        assert_eq!(pages[1].data[RAM_PAGE_BYTES - 1], 0xcd);
    }

    /// A host with the processors `silicon`, which gives a VM addresses of `max_ipa_bits` and `max_vcpus`.
    fn arm64_host(silicon: &str, max_ipa_bits: u32, max_vcpus: u32) -> LocalHostCapabilities {
        let mut profile = host_profile("linux", 4096, 1_000_000_000);
        let cpu = profile.host_cpu.as_mut().unwrap();
        cpu.silicon = silicon.into();
        (cpu.max_ipa_bits, cpu.max_vcpus) = (max_ipa_bits, max_vcpus);
        LocalHostCapabilities { core_vmm_profile: Some(profile), ..LocalHostCapabilities::probe() }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_limits_of_a_pool_are_the_least_of_its_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = [arm64_host("a", 48, 64), arm64_host("a", 40, 123)];
        let daemons = enrolled_pair_on(dir.path(), hosts).await;
        for daemon in &daemons {
            let limits = daemon.core_vmm_pool_limits().await;
            assert_eq!(limits, Some(PoolVmLimits { max_ipa_bits: 40, max_vcpus: 64, coherence: CTR_IDC }));
        }
        for daemon in daemons {
            daemon.shutdown();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_host_of_another_fabric_does_not_limit_the_pool() {
        let dir = tempfile::tempdir().unwrap();
        let [a, _b] = &enrolled_pair_on(dir.path(), [arm64_host("a", 48, 64), arm64_host("a", 40, 123)]).await;
        let limits = a.core_vmm_pool_limits().await;
        let mut stranger = peer_like(&a.resolve_target_peer("b").await.unwrap(), "stranger", 7, OTHER_FABRIC);
        let cpu = stranger.meta.core_vmm.as_mut().unwrap().host_cpu.as_mut().unwrap();
        (cpu.max_ipa_bits, cpu.max_vcpus) = (36, 4);
        a.add_peer(stranger).await;
        assert_eq!(a.core_vmm_pool_limits().await, limits);
    }

    /// The reason of a refusal, or `None` for any other outcome.
    fn denial<T: std::fmt::Debug>(outcome: FabricResult<T>) -> Option<String> {
        match outcome {
            Err(FabricError::Denied(why)) => Some(why),
            // The worker does not answer here, so what is let through fails later.
            Err(_) => None,
            Ok(done) => panic!("it has no worker: {done:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_running_guest_goes_only_to_processors_that_its_kernel_can_run_on() {
        use VcpuElasticityMode::{Fixed, OriginMaxVcpusCpuset, PsciHotplug};
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair_on(dir.path(), [arm64_host("a", 40, 8), arm64_host("b", 40, 8)]).await;
        // The origin of the guest, and what its refusal says, if there is one.
        let cases = [
            (None, Some("nothing says")),
            (Some(origin_on("a", PsciHotplug)), Some("offline")),
            (Some(origin_on("a", Fixed)), None),
            (Some(origin_on("b", PsciHotplug)), None),
        ];
        let says = |outcome: Option<String>, expected: Option<&str>| match (&outcome, expected) {
            (Some(why), Some(part)) => assert!(why.contains(part), "{why}"),
            _ => assert_eq!(outcome.as_deref(), expected),
        };

        let arrival = |origin| CoreVmmMigBeginReq {
            mig_id: "move".into(),
            vm_name: "app".into(),
            vcpus: 1,
            memory_bytes: 64 << 20,
            disk_size: 0,
            workspace_id: None,
            persistent: false,
            unmodified: false,
            enable_gpu: false,
            cmdline: String::new(),
            for_shadow: false,
            shadow_peer_node: None,
            source_profile: host_profile("linux", 4096, 1_000_000_000),
            origin,
        };
        let arrives = async |origin| {
            let payload = minicbor::to_vec(arrival(origin)).unwrap();
            let frame = sign_peer_frame(a.identity(), 1, PeerFrameOp::CoreVmmMigBegin, payload);
            denial(b.handle_peer_envelope(frame).await.map(drop))
        };
        for (origin, expected) in &cases {
            says(arrives(origin.clone()).await, *expected);
        }
        if cfg!(target_os = "linux") {
            says(arrives(Some(origin_on("a", OriginMaxVcpusCpuset))).await, Some("cannot hold"));
        }

        let vm = track_fake_vm(a, [7; 16], Some("app"), dir.path().join("guest.sock")).await;
        let peer = a.resolve_target_peer("b").await.unwrap();
        for (origin, expected) in cases {
            {
                let mut vms = a.vms.lock().await;
                let tracked = vms.get_mut(&vm).unwrap();
                tracked.live_core_vmm_sock = Some(dir.path().join("no-worker.sock"));
                tracked.guest_origin = origin;
            }
            says(denial(a.vm_migrate_live_core_vmm(&vm, &peer).await), expected);
            let shadow = denial(a.vm_shadow_enable_core_vmm("app", "b", 250, true, false).await);
            if expected.is_some() {
                says(shadow, expected);
            }
        }
    }

    /// Where a guest booted that has an agent and changes its vCPUs by `elasticity`.
    pub(crate) fn origin_on(silicon: &str, elasticity: VcpuElasticityMode) -> GuestOrigin {
        let level = GuestIntegrationLevel::FullAgent;
        GuestOrigin { silicon: silicon.into(), elasticity, level, attestation: GUEST_ATTESTATION }
    }

    /// A VM named `default` that waits in `state_dir` for a migration to end.
    pub(crate) fn staged_vm(
        state_dir: &Path,
        id: &str,
        for_shadow: bool,
        last_request_boot_ms: u64,
        room: GuestRoom,
    ) -> CoreVmmMigStaging {
        let slot_dir = state_dir.join("core-vmm").join(id);
        let snap_dir = slot_dir.join("mig-snap");
        fs::create_dir_all(&snap_dir).unwrap();
        fs::write(snap_dir.join("memory.raw"), b"dummy").unwrap();
        CoreVmmMigStaging {
            source_host: HostId([1; 32]),
            dst_vm_id: [1; 16],
            room,
            dst_vm_id_hex: id.into(),
            vm_name: "default".into(),
            vcpus: 1,
            memory_bytes: 64 * 1024 * 1024,
            disk_size: 0,
            workspace_id: None,
            persistent: true,
            unmodified: false,
            enable_gpu: false,
            cmdline: String::new(),
            snap_dir,
            api_socket: slot_dir.join("api.sock"),
            disk_path: None,
            workspace_dir: state_dir.join("ws"),
            vsock_socket: slot_dir.join("vsock.sock"),
            net_socket: slot_dir.join("net.sock"),
            fleet_socket: None,
            fleet_listener: None,
            serial_log: slot_dir.join("serial.log"),
            last_request_boot_ms,
            for_shadow,
            origin: origin_on("a", VcpuElasticityMode::Fixed),
        }
    }

    async fn start_maintenance_test_daemon(dir: &Path) -> FabricDaemon {
        FabricDaemon::start(crate::daemon::DaemonConfig {
            state_dir: dir.to_path_buf(),
            node_name: "maintenance-node".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir.join("control.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shadow_reconciliation_requires_an_affirmative_setting() {
        use fabric_schema::runtime::RuntimeId;

        let dir = crate::node_bound::tests::short_dir();
        let daemon = start_maintenance_test_daemon(dir.path()).await;
        let vm_id = track_fake_vm(&daemon, [7; 16], Some("app"), dir.path().join("guest.sock")).await;
        {
            let mut vms = daemon.vms.lock().await;
            let vm = vms.get_mut(&vm_id).unwrap();
            vm.info.runtime_id = RuntimeId::CORE_VMM.into();
            vm.info.persistent = Some(true);
            vm.live_core_vmm_sock = Some(dir.path().join("worker.sock"));
        }

        let cases = [
            (None, false),
            (Some("0"), false),
            (Some("FALSE"), false),
            (Some(""), false),
            (Some("invalid"), false),
            (Some("1"), true),
            (Some("TrUe"), true),
        ];
        let now_ms = BootTime::now().as_millis();
        let mut unexpected = Vec::new();
        for (setting, enabled) in cases {
            daemon.maintain_core_vmm_once(setting, now_ms).await;
            let attempted = daemon.auto_shadow_last_attempt.lock().await.remove("app").is_some();
            if attempted != enabled {
                unexpected.push((setting, attempted));
            }
        }
        daemon.shutdown();
        assert!(unexpected.is_empty(), "unexpected automatic shadow attempts: {unexpected:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shadow_reconciliation_leaves_manual_enablement_available() {
        use crate::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};

        let dir = crate::node_bound::tests::short_dir();
        let daemon = start_maintenance_test_daemon(dir.path()).await;
        let vm_id = track_fake_vm(&daemon, [7; 16], Some("app"), dir.path().join("guest.sock")).await;
        daemon.vms.lock().await.get_mut(&vm_id).unwrap().live_core_vmm_sock =
            Some(dir.path().join("worker.sock"));
        daemon.maintain_core_vmm_once(None, BootTime::now().as_millis()).await;
        let reply = send_daemon_request(
            &dir.path().join("control.sock"),
            &DaemonControlReq::VmShadowEnable {
                vm_name: "app".into(),
                shadow_peer: "missing-peer".into(),
                epoch_ms: 250,
                writable_layer2: false,
                bmc_pdu_fence: false,
            },
        )
        .await
        .unwrap();
        daemon.shutdown();
        let DaemonControlResp::Error { message } = reply else {
            panic!("expected the missing peer to be refused: {reply:?}");
        };
        assert!(message.contains("unknown peer target 'missing-peer'"), "{message}");
    }

    #[tokio::test]
    async fn shadow_reconciliation_reaps_stale_staging_while_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = start_maintenance_test_daemon(dir.path()).await;
        let now_ms = BootTime::now().as_millis();
        let room = async || daemon.admit_guest(None, 1, 64 << 20).await.unwrap();
        let orphan_shadow = staged_vm(dir.path(), "aaaa1111", true, now_ms, room().await);
        let stale_mig = staged_vm(dir.path(), "bbbb2222", false, now_ms, room().await);
        let active_shadow = staged_vm(dir.path(), "cccc3333", true, now_ms, room().await);
        {
            let mut map = daemon.core_vmm_mig_staging.lock().await;
            map.insert("mig-orphan-shadow".into(), orphan_shadow);
            map.insert("mig-stale-nonshadow".into(), stale_mig);
            map.insert("mig-active-shadow".into(), active_shadow);
        }
        let session = ShadowSessionState::new("default", "mig-active-shadow", "shadow", ("primary-a", HostId([1; 32])), "maintenance-node");
        daemon.shadow_sessions.lock().await.insert("default".into(), session);

        // Evaluated at a later boot-clock instant so the result does not depend on host uptime.
        daemon.maintain_core_vmm_once(Some("false"), now_ms + CORE_VMM_STAGING_STALE_MS).await;
        assert!(!dir.path().join("core-vmm/aaaa1111").exists());
        assert!(!dir.path().join("core-vmm/bbbb2222").exists());
        assert!(dir.path().join("core-vmm/cccc3333").exists());
        assert!(daemon.core_vmm_mig_staging.lock().await.contains_key("mig-active-shadow"));
        daemon.shutdown();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_move_is_reaped_only_once_its_source_is_silent() {
        use crate::daemon::tests::enrolled_pair;
        use crate::daemon_swap::SwapHandoverReq;
        use crate::node_bound::tests::{short_dir, staged_core_vmm_app};
        use crate::ram_by_digest::RamByDigestReq;

        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let source = a.identity().host_id;
        let pages = CoreVmmMigRamPagesReq { mig_id: "move".into(), round: 0, pages: Vec::new(), disk_blocks: None, virtio_mem_chunk: None };
        let digests = RamByDigestReq { mig_id: "move".into(), pages: Vec::new() };
        let swap = SwapHandoverReq::Import { mig_id: "move".into(), extents: Vec::new() };
        let requests = [
            (PeerFrameOp::CoreVmmMigRamPages, minicbor::to_vec(&pages).unwrap()),
            (PeerFrameOp::RamByDigest, minicbor::to_vec(&digests).unwrap()),
            (PeerFrameOp::SwapHandover, minicbor::to_vec(&swap).unwrap()),
        ];
        for (number, (op, payload)) in (1..).zip(requests) {
            let mut staged = staged_core_vmm_app(b, source, false).await;
            // Not so long ago that a daemon reaps it by itself during the test.
            let before = BootTime::now().as_millis().saturating_sub(CORE_VMM_STAGING_STALE_MS / 2);
            staged.last_request_boot_ms = before;
            b.core_vmm_mig_staging.lock().await.insert("move".into(), staged);
            b.handle_peer_envelope(sign_peer_frame(a.identity(), number, op, payload)).await.unwrap();

            b.reap_stale_core_vmm_staging_at(before + CORE_VMM_STAGING_STALE_MS).await;
            assert!(b.core_vmm_mig_staging.lock().await.contains_key("move"), "{op:?} does not keep the move");
            b.reap_stale_core_vmm_staging_at(BootTime::now().as_millis() + CORE_VMM_STAGING_STALE_MS).await;
            assert!(b.core_vmm_mig_staging.lock().await.is_empty(), "{op:?} keeps the move for ever");
        }
    }

    #[test]
    fn apply_core_vmm_ram_pages_routes_base_and_hotplug_pages() {
        let dir = tempfile::tempdir().unwrap();
        let base_data = vec![0xaa; RAM_PAGE_BYTES];
        let hp_data = vec![0xbb; RAM_PAGE_BYTES];
        let pages = vec![
            RamPageEntry {
                page_index: 2,
                data: base_data.clone(),
            },
            RamPageEntry {
                page_index: CORE_VMM_HOTPLUG_PAGE_BIT | 3,
                data: hp_data.clone(),
            },
        ];
        apply_core_vmm_ram_pages(dir.path(), 64 * 1024, &pages).unwrap();
        let base_raw = fs::read(dir.path().join("memory.raw")).unwrap();
        assert_eq!(&base_raw[2 * RAM_PAGE_BYTES..3 * RAM_PAGE_BYTES], &base_data[..]);
        let hp_raw = fs::read(dir.path().join("virtio-mem.bin")).unwrap();
        assert_eq!(&hp_raw[3 * RAM_PAGE_BYTES..4 * RAM_PAGE_BYTES], &hp_data[..]);
    }
}
