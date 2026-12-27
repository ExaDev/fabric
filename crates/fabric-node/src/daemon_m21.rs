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
use fabric_schema::guest_rpc::GuestAgentReq;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::HaMode;
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::core_vmm::driver::call_worker;
use fabric_vmm::core_vmm::protocol::{CoreVmmBootSpec, CoreVmmWorkerReq, CoreVmmWorkerResp};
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
use tokio::sync::Mutex as AsyncMutex;

use crate::node_bound::size_of_disk;
use crate::daemon::{
    DaemonControlResp, DaemonVmInfo, FabricDaemon, PeerEntry, PeerFrameEnvelope, PeerFrameOp,
    RemoteVmRoute, TrackedDaemonVm, compute_local_ws_hash, hex_encode, read_framed_bytes,
    sign_peer_frame, write_framed_bytes,
};
use crate::daemon_m20::{
    DiskBlockEntry, RAM_PAGE_BYTES, RamPageEntry, ShadowSessionState, WitnessVoteReq,
    apply_disk_blocks_1mb, apply_ram_pages_to_file, clone_base_disk_if_missing,
    hash_disk_blocks_1mb, read_dirty_disk_blocks_1mb, write_atomic_local,
};
use crate::l2_tcp_bridge::bridge_l2_tcp_stream;
use crate::daemon_swap::SwapHandover;
use crate::gpu_rpc::GpuLease;
use crate::host_scheduler::GuestRoom;
use crate::shadow_live::{
    BufferedIntent, DEFAULT_SHADOW_EPOCH_MS, DivergenceAction, MAX_SHADOW_LEASE_MS,
    ShadowEpochBuffer, ShadowLivePolicy, ShadowLiveStatus,
    evaluate_shadow_live_admission,
};
use crate::stop_signal::StopSignal;
use crate::usage_receipts::parse_vm_id;
use crate::workspace::{WorkspaceBundleManifest, owner_store};

const CORE_VMM_PAGES_PER_BATCH: usize = 512; // 2 MiB per RPC frame (< 16 MiB limit)
const CORE_VMM_SHADOW_T_MAX_MS: u64 = 800;
/// Age at which a non-shadow core.vmm migration staging entry is reaped.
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
    /// The `core.vmm` profile of the host that sends the microVM, which the destination checks against its own before it takes anything.
    #[n(12)]
    pub source_profile: CoreVmmHostProfile,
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
    #[n(6)]
    pub workspace_manifest: Option<WorkspaceBundleManifest>,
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
    pub created_at_boot_ms: u64,
    pub for_shadow: bool,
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

fn read_nonzero_raw_ram_pages(path: &Path) -> FabricResult<Vec<RamPageEntry>> {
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
        if !is_zero_page(&buf[..filled]) {
            let mut off = 0usize;
            while off < filled {
                let end = (off + RAM_PAGE_BYTES).min(filled);
                let page = &buf[off..end];
                if !is_zero_page(page) {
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

fn read_nonzero_hotplug_pages(path: &Path) -> FabricResult<Vec<RamPageEntry>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let mut pages = read_nonzero_raw_ram_pages(path)?;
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
        }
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
            let peer_samples: Vec<crate::sizing::HostHeadroomSample> = self
                .peers
                .lock()
                .await
                .values()
                .map(|p| crate::sizing::HostHeadroomSample {
                    node_name: p.meta.node_name.clone(),
                    arch: p.meta.arch.clone(),
                    cpu_cores: p.meta.cpu_cores.unwrap_or(2),
                    mem_total_bytes: p.meta.mem_total_bytes.unwrap_or(8 << 30),
                    mem_free_bytes: p.meta.mem_free_bytes.unwrap_or(4 << 30),
                    psi_mem_bp: p.meta.psi_mem_some_avg10_bp.unwrap_or(0),
                    is_local: false,
                })
                .collect();
            let (cv, mut cm) = crate::sizing::compute_max_cluster_topology(&local_sample, &peer_samples);
            let has_macos_peer = local_meta.os == "macos"
                || self
                    .peers
                    .lock()
                    .await
                    .values()
                    .any(|p| p.meta.arch == local_sample.arch && p.meta.os == "macos");
            if has_macos_peer {
                // Keep hotplug window inside 36-bit Apple Silicon IPA space (0x4_0000_0000 + 48 GiB).
                const MACOS_MAX_HOTPLUG_BYTES: u64 = 48 * 1024 * 1024 * 1024;
                cm = cm.min(eff_mem.saturating_add(MACOS_MAX_HOTPLUG_BYTES));
                cm = (cm / crate::sizing::VIRTIO_MEM_ALIGN_BYTES)
                    * crate::sizing::VIRTIO_MEM_ALIGN_BYTES;
            }
            (Some(cv.max(eff_vcpus)), Some(cm.max(eff_mem)))
        } else {
            (None, None)
        };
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
        ))
    }

    pub(crate) async fn handle_m21_peer_op(
        &self,
        _sender_host_id: HostId,
        op: PeerFrameOp,
        payload: &[u8],
    ) -> Option<FabricResult<(PeerFrameOp, Vec<u8>)>> {
        match op {
            PeerFrameOp::CoreVmmMigBegin => Some(
                async {
                    let req: CoreVmmMigBeginReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode CoreVmmMigBegin: {e}")))?;
                    let resp = self.handle_core_vmm_mig_begin(req).await?;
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
                    self.handle_core_vmm_mig_ram_pages(req).await?;
                    Ok((PeerFrameOp::Ack, Vec::new()))
                }
                .await,
            ),
            PeerFrameOp::CoreVmmMigCutover => Some(
                async {
                    let req: CoreVmmMigCutoverReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode CoreVmmMigCutover: {e}")))?;
                    let resp = self.handle_core_vmm_mig_cutover(req).await?;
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
                    let resp = self.handle_core_vmm_shadow_epoch_push(req).await?;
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
        let slot_dir = self.config.state_dir.join("core-vmm").join(vm_id_hex);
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
    /// session, and non-shadow entries at least [`CORE_VMM_STAGING_STALE_MS`] old.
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
                        now_ms.saturating_sub(cst.created_at_boot_ms) >= CORE_VMM_STAGING_STALE_MS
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
        req: CoreVmmMigBeginReq,
    ) -> FabricResult<CoreVmmMigBeginResp> {
        // Before anything of this host changes: a pair that the profiles rule out leaves the shadow sessions and the staging entries as they are.
        let _ = self.check_core_vmm_pair(&req.source_profile);
        self.reap_stale_core_vmm_staging().await;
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
            let now_ms = BootTime::now().as_millis();
            if let Some(existing_primary) = self
                .shadow_sessions
                .lock()
                .await
                .get(&req.vm_name)
                .filter(|st| st.role == "shadow" && !st.promoted && !st.cancelled.load(Ordering::SeqCst))
                .and_then(|st| {
                    let req_primary = req.shadow_peer_node.as_deref().unwrap_or("");
                    let different_owner = !st.primary_node.is_empty()
                        && !req_primary.is_empty()
                        && st.primary_node != req_primary;
                    let still_fresh = now_ms.saturating_sub(st.last_primary_contact_ms)
                        < st.t_max_shadow_ms.saturating_mul(2);
                    (different_owner && still_fresh).then(|| st.primary_node.clone())
                })
            {
                return Err(FabricError::Denied(format!(
                    "shadow session for '{}' already owned by active primary '{}'",
                    req.vm_name, existing_primary
                )));
            }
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
        let old_shadow = {
            let mut sessions = self.shadow_sessions.lock().await;
            let is_old = sessions
                .get(&req.vm_name)
                .is_some_and(|st| st.role == "shadow" && !st.promoted);
            if is_old {
                sessions.remove(&req.vm_name)
            } else {
                None
            }
        };
        if let Some(old_st) = old_shadow {
            old_st.cancelled.store(true, Ordering::SeqCst);
            old_st.stop_notify.stop();
            if let Some(old_cst) = self.core_vmm_mig_staging.lock().await.remove(&old_st.mig_id) {
                self.cleanup_core_vmm_staging_entry(old_cst).await;
            }
        }
        let room = self
            .admit_guest(Some(&req.vm_name), req.vcpus.max(1), req.memory_bytes.max(64 * 1024 * 1024))
            .await?;
        let dst_vm_id = *blake3::hash(
            format!("core.vmm/dst/{}/{}", req.mig_id, BootTime::now().as_millis()).as_bytes(),
        )
        .as_bytes()[..16]
            .as_chunks::<16>()
            .0
            .first()
            .expect("16 bytes");
        let dst_vm_id_hex = hex_encode(&dst_vm_id);
        let slot_dir = self.config.state_dir.join("core-vmm").join(&dst_vm_id_hex);
        let snap_dir = slot_dir.join("mig-snap");
        fs::create_dir_all(&snap_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir mig-snap: {e}")))?;
        let ws_dir = self.config.state_dir.join("workspaces").join(if req.persistent {
            req.vm_name.clone()
        } else {
            dst_vm_id_hex.clone()
        });
        fs::create_dir_all(&ws_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir ws_dir: {e}")))?;

        let api_socket = short_unix_sock(&slot_dir, "api", &dst_vm_id_hex, "sock");
        let vsock_socket = short_unix_sock(&slot_dir, "vsock", &dst_vm_id_hex, "sock");
        let net_socket = short_unix_sock(&slot_dir, "net", &dst_vm_id_hex, "sock");
        let serial_log = slot_dir.join("serial.log");

        #[cfg(unix)]
        let (fleet_socket, fleet_listener) = if req.unmodified {
            (None, None)
        } else {
            let (fp, fl) = Self::bind_guest_fleet_listener(&vsock_socket)?;
            (Some(fp), Some(fl))
        };
        #[cfg(not(unix))]
        let (fleet_socket, fleet_listener): (Option<PathBuf>, Option<()>) = (None, None);

        let disk_path = if req.disk_size > 0 {
            let p = self
                .config
                .state_dir
                .join("disks")
                .join(format!("{}.ext4", req.vm_name));
            clone_base_disk_if_missing(self.host_caps.default_rootfs.as_deref(), &p, req.disk_size)?;
            Some(p)
        } else {
            None
        };
        let existing_disk_hashes = disk_path
            .as_deref()
            .and_then(|p| hash_disk_blocks_1mb(p).ok())
            .map(|(_, h)| h)
            .unwrap_or_default();

        if let Err(e) = ensure_ram_file_len(
            &snap_dir.join("memory.raw"),
            req.memory_bytes.max(64 * 1024 * 1024),
        ) {
            self.remove_core_vmm_slot_dir(&dst_vm_id_hex);
            return Err(e);
        }
        if let Err(e) = self
            .core_vmm_driver
            .spawn_worker(&dst_vm_id_hex, &api_socket)
            .await
        {
            self.remove_core_vmm_slot_dir(&dst_vm_id_hex);
            return Err(e);
        }

        self.core_vmm_mig_staging.lock().await.insert(
            req.mig_id.clone(),
            CoreVmmMigStaging {
                dst_vm_id,
                room,
                dst_vm_id_hex: dst_vm_id_hex.clone(),
                vm_name: req.vm_name.clone(),
                vcpus: req.vcpus.max(1),
                memory_bytes: req.memory_bytes.max(64 * 1024 * 1024),
                disk_size: req.disk_size,
                workspace_id: req.workspace_id,
                persistent: req.persistent,
                unmodified: req.unmodified,
                enable_gpu: req.enable_gpu,
                cmdline: req.cmdline,
                snap_dir,
                api_socket,
                disk_path,
                workspace_dir: ws_dir,
                vsock_socket,
                net_socket,
                fleet_socket,
                fleet_listener,
                serial_log,
                created_at_boot_ms: BootTime::now().as_millis(),
                for_shadow: req.for_shadow,
            },
        );
        if req.for_shadow {
            let now_ms = BootTime::now().as_millis();
            self.shadow_sessions.lock().await.insert(
                req.vm_name.clone(),
                ShadowSessionState {
                    vm_name: req.vm_name.clone(),
                    mig_id: req.mig_id,
                    role: "shadow".to_string(),
                    shadow_peer: self.identity.node_name.clone(),
                    primary_node: req.shadow_peer_node.unwrap_or_default(),
                    ha_mode: HaMode::ShadowLive,
                    committed_epoch: 0,
                    fencing_token: 0,
                    last_ack_boot_ms: now_ms,
                    last_primary_contact_ms: now_ms,
                    rtt_us: 0,
                    t_max_shadow_ms: CORE_VMM_SHADOW_T_MAX_MS,
                    witness_quorum_ok: false,
                    lan_storage_domains: 0,
                    writable_layer2: false,
                    local_exdev_scratch_disabled: true,
                    epoch_buffer: ShadowEpochBuffer::new(0),
                    degraded_reason: None,
                    promoted: false,
                    rto_ms: None,
                    witness_nodes: Vec::new(),
                    pending_epoch: 0,
                    pending_ram_pages: Vec::new(),
                    pending_disk_blocks: Vec::new(),
                    stop_notify: Arc::new(StopSignal::default()),
                    cancelled: Arc::new(AtomicBool::new(false)),
                    epoch_in_flight: Arc::new(AsyncMutex::new(())),
                },
            );
            self.spawn_shadow_watcher(req.vm_name);
        }
        Ok(CoreVmmMigBeginResp {
            dst_vm_id_hex,
            existing_disk_hashes,
        })
    }

    async fn handle_core_vmm_mig_ram_pages(
        &self,
        req: CoreVmmMigRamPagesReq,
    ) -> FabricResult<()> {
        let (snap_dir, mem_bytes, disk_path_opt, disk_size) = {
            let guard = self.core_vmm_mig_staging.lock().await;
            let Some(st) = guard.get(&req.mig_id) else {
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
        let t0 = Instant::now();
        let kpath = self
            .host_caps
            .default_kernel
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| FabricError::NotFound("missing default kernel for core.vmm restore".into()))?;
        let initrd = self.host_caps.default_initrd.as_deref().map(Path::new);
        let spec = self.build_core_vmm_boot_spec(
            &kpath,
            initrd,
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
        );
        if let Err(e) = self
            .core_vmm_driver
            .restore(&st.dst_vm_id_hex, &st.api_socket, &st.snap_dir, spec, resume)
            .await
        {
            self.cleanup_core_vmm_staging_entry(st).await;
            return Err(e);
        }
        let _ = fs::remove_dir_all(&st.snap_dir);
        let restore_ms = t0.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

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
                    vz_outcome: None,
                    live_vz: None,
                    vsock_socket: (!st.unmodified).then_some(st.vsock_socket),
                    fleet_socket: st.fleet_socket,
                    fleet_shutdown: Some(Arc::clone(&fleet_shutdown)),
                    workspace_dir: Some(st.workspace_dir.clone()),
                    ephemeral_rootfs: None,
                    interactive: !st.unmodified,
                    last_synced_ws_root: Arc::new(AsyncMutex::new(None)),
                    last_local_ws_hash: Arc::new(AsyncMutex::new(last_local_ws_hash)),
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
        self.publish_vip_and_lease(
            &st.vm_name,
            &st.dst_vm_id_hex,
            st.vcpus,
            st.memory_bytes,
            st.workspace_id,
            st.persistent,
            st.enable_gpu,
            None,
        )
        .await;
        Ok((info, restore_ms))
    }

    /// Disarm an active `shadow_live` session cleanly on planned migration or VM stop so
    /// the shadow peer stops watching and releases staged state without false failover.
    pub(crate) async fn disarm_active_shadow_session(&self, vm_name: &str, reason: &str) {
        let removed = {
            let mut sessions = self.shadow_sessions.lock().await;
            let is_active = sessions
                .get(vm_name)
                .is_some_and(|st| st.role == "active");
            if is_active {
                sessions.remove(vm_name)
            } else {
                None
            }
        };
        let Some(st) = removed else {
            return;
        };
        st.cancelled.store(true, Ordering::SeqCst);
        st.stop_notify.stop();
        // Immediately notify shadow peer and all witnesses in parallel before draining
        // epoch_in_flight, so shadow_watcher never sees >350ms silence during an active snapshot.
        let req = WitnessVoteReq::RequestDegrade {
            vm_name: vm_name.to_string(),
            owner_host_id: self.identity.host_id,
            reason: reason.to_string(),
        };
        if let Ok(enc) = minicbor::to_vec(&req) {
            let mut targets = vec![st.shadow_peer.clone()];
            for w in &st.witness_nodes {
                if !targets.iter().any(|t| t == w) {
                    targets.push(w.clone());
                }
            }
            let mut handles = Vec::with_capacity(targets.len());
            for peer_name in targets {
                let d = self.clone();
                let enc_c = enc.clone();
                handles.push(tokio::spawn(async move {
                    if let Ok(peer) = d.resolve_target_peer(&peer_name).await {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            d.call_peer_entry(&peer, PeerFrameOp::WitnessLeaseVote, enc_c),
                        )
                        .await;
                    }
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        }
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
        }
    }

    /// Opportunistically enable `shadow_live` for persistent local `core.vmm` VMs whenever
    /// a direct `< 2 ms` same-arch `core.vmm` peer and witness quorum are reachable.
    pub(crate) async fn reconcile_auto_shadow_live_once(&self) {
        if std::env::var("FABRIC_AUTO_SHADOW_LIVE")
            .is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
        {
            return;
        }
        self.reap_stale_core_vmm_staging().await;
        let candidates: Vec<(String, Option<String>, u32, u64)> = self
            .vms
            .lock()
            .await
            .values()
            .filter(|v| v.live_core_vmm_sock.is_some() && v.info.persistent == Some(true))
            .filter(|v| !self.usage.is_throttled(v.vm_id))
            .filter(|v| v.binds.held.is_empty())
            .filter_map(|v| v.info.vm_name.clone().map(|n| {
                (n, v.info.standby_shadow.clone(), v.info.vcpus, v.info.memory_bytes)
            }))
            .collect();
        if candidates.is_empty() {
            return;
        }

        for (vm_name, standby_hint, vcpus, memory_bytes) in candidates {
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

            let all_peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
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
                let Some(link) = link else { continue };
                direct_under_2ms += 1;
                let has_core_vmm = p.meta.arch == std::env::consts::ARCH
                    && p.meta
                        .runtimes
                        .as_deref()
                        .is_some_and(|rts| rts.iter().any(|r| r == "core.vmm"));
                if has_core_vmm && self.check_target(&p.meta, vcpus, memory_bytes).is_ok() {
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
        req: CoreVmmMigCutoverReq,
    ) -> FabricResult<CoreVmmMigCutoverResp> {
        let unknown = || FabricError::NotFound("unknown core.vmm migration id".into());
        let staged_workspace = self
            .core_vmm_mig_staging
            .lock()
            .await
            .get(&req.mig_id)
            .map(|st| (!st.unmodified).then(|| st.workspace_dir.clone()))
            .ok_or_else(unknown)?;
        // Before the staging is taken, so that a failure leaves it to be reaped while the VM runs on at its source.
        if let (Some(dir), Some(ws)) = (staged_workspace, &req.workspace_manifest) {
            self.hydrate_workspace_dir(&dir, owner_store(false), ws).await?;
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

    /// Whether a microVM of a host with `source` may move onto this one. Every guest counts as one that reads `CNTFRQ_EL0`, because none of them reports that its kernel has moved its time off the counter.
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
        let (api_sock, src_info, disk_path_opt, cmdline) = {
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
            )
        };
        let source_profile = self.core_vmm_profile()?.clone();
        let vm_name = src_info
            .vm_name
            .clone()
            .unwrap_or_else(|| src_vm_id_hex.to_string());
        let _mig_guard = self.claim_processors(parse_vm_id(src_vm_id_hex)?).await?;
        self.disarm_active_shadow_session(&vm_name, "planned-migration")
            .await;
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
        let mut dirty_pages_transferred = 0u64;

        // Round 1: full live RAM dump without pausing vCPUs.
        let r1_path = slot_dir.join("precopy-r1.raw");
        match call_worker(
            &api_sock,
            &CoreVmmWorkerReq::DumpRamLive {
                out_path: r1_path.display().to_string(),
            },
        )? {
            CoreVmmWorkerResp::Ack => {}
            CoreVmmWorkerResp::Error(m) => return Err(FabricError::Transport(m)),
            other => return Err(FabricError::InvalidState(format!("unexpected DumpRamLive: {other:?}"))),
        }
        let r1_path_c = r1_path.clone();
        let r1_hp_path = r1_path.with_file_name("virtio-mem.bin");
        let r1_hp_c = r1_hp_path.clone();
        let r1_pages = tokio::task::spawn_blocking(move || -> FabricResult<Vec<RamPageEntry>> {
            let mut pages = read_nonzero_raw_ram_pages(&r1_path_c)?;
            pages.extend(read_nonzero_hotplug_pages(&r1_hp_c)?);
            Ok(pages)
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join r1 scan: {e}")))??;
        let _ = fs::remove_file(&r1_path);
        let _ = fs::remove_file(&r1_hp_path);
        for chunk in r1_pages.chunks(CORE_VMM_PAGES_PER_BATCH) {
            let frame = CoreVmmMigRamPagesReq {
                mig_id: mig_id.clone(),
                round: 1,
                pages: chunk.to_vec(),
                disk_blocks: None,
                virtio_mem_chunk: None,
            };
            self.call_peer_entry(
                dst_peer,
                PeerFrameOp::CoreVmmMigRamPages,
                minicbor::to_vec(&frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode r1 pages: {e}")))?,
            )
            .await?;
            dirty_pages_transferred = dirty_pages_transferred.saturating_add(chunk.len() as u64);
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
                let frame = CoreVmmMigRamPagesReq {
                    mig_id: mig_id.clone(),
                    round,
                    pages: chunk.to_vec(),
                    disk_blocks: None,
                    virtio_mem_chunk: None,
                };
                self.call_peer_entry(
                    dst_peer,
                    PeerFrameOp::CoreVmmMigRamPages,
                    minicbor::to_vec(&frame)
                        .map_err(|e| FabricError::InvalidState(format!("encode r{round} pages: {e}")))?,
                )
                .await?;
                dirty_pages_transferred = dirty_pages_transferred.saturating_add(chunk.len() as u64);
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

        let cut_res: FabricResult<(CoreVmmMigCutoverResp, Option<WorkspaceBundleManifest>)> = async {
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
                for chunk in tail.chunks(CORE_VMM_PAGES_PER_BATCH) {
                    let frame = CoreVmmMigRamPagesReq {
                        mig_id: mig_id.clone(),
                        round: precopy_rounds.saturating_add(1),
                        pages: chunk.to_vec(),
                        disk_blocks: None,
                        virtio_mem_chunk: None,
                    };
                    self.call_peer_entry(
                        dst_peer,
                        PeerFrameOp::CoreVmmMigRamPages,
                        minicbor::to_vec(&frame).map_err(|e| {
                            FabricError::InvalidState(format!("encode tail pages: {e}"))
                        })?,
                    )
                    .await?;
                    dirty_pages_transferred =
                        dirty_pages_transferred.saturating_add(chunk.len() as u64);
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
            Ok((cut_resp, manifest))
        }
        .await;

        let (cut_resp, manifest) = match cut_res {
            Ok(v) => v,
            Err(e) => {
                let _ = call_worker(&api_sock, &CoreVmmWorkerReq::Resume);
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
        })
    }

    async fn handle_core_vmm_shadow_epoch_push(
        &self,
        req: CoreVmmShadowEpochPushReq,
    ) -> FabricResult<crate::daemon_m20::ShadowEpochAckResp> {
        let now_ms = BootTime::now().as_millis();
        let (mig_id, ram_pages, disk_blocks) = {
            let mut guard = self.shadow_sessions.lock().await;
            let st = guard.get_mut(&req.vm_name).ok_or_else(|| {
                FabricError::NotFound(format!("no shadow session for '{}'", req.vm_name))
            })?;
            if st.mig_id != req.mig_id {
                return Err(FabricError::Denied("stale shadow mig_id".into()));
            }
            if st.promoted {
                return Err(FabricError::Denied("shadow already promoted".into()));
            }
            st.last_primary_contact_ms = now_ms;
            st.primary_node = req.primary_node.clone();
            st.fencing_token = req.fencing_token;
            st.witness_nodes = req.witness_nodes.clone();
            st.writable_layer2 = req.writable_layer2;
            st.lan_storage_domains = req.lan_storage_domains;
            st.t_max_shadow_ms = req.t_max_shadow_ms;
            st.rtt_us = req.rtt_us;
            st.witness_quorum_ok = req.witness_nodes.len() + 2 >= 3;
            if req.epoch != st.pending_epoch {
                st.pending_ram_pages.clear();
                st.pending_disk_blocks.clear();
                st.pending_epoch = req.epoch;
            }
            st.pending_ram_pages.extend(req.ram_pages);
            st.pending_disk_blocks.extend(req.disk_blocks);
            if !req.is_final {
                return Ok(crate::daemon_m20::ShadowEpochAckResp {
                    epoch: req.epoch,
                    committed: false,
                });
            }
            (
                st.mig_id.clone(),
                std::mem::take(&mut st.pending_ram_pages),
                std::mem::take(&mut st.pending_disk_blocks),
            )
        };
        let (snap_dir, mem_bytes, disk_path_opt, disk_size, ws_dir, unmodified) = {
            let guard = self.core_vmm_mig_staging.lock().await;
            let st = guard
                .get(&mig_id)
                .ok_or_else(|| FabricError::NotFound("core.vmm shadow staging missing".into()))?;
            (
                st.snap_dir.clone(),
                st.memory_bytes,
                st.disk_path.clone(),
                st.disk_size,
                st.workspace_dir.clone(),
                st.unmodified,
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
        if let Some(state_cbor) = req.state_cbor {
            write_atomic_local(&snap_dir.join("core-vmm-state.cbor"), &state_cbor)?;
        }
        if !unmodified {
            if let Some(ref ws) = req.workspace_manifest {
                let _ = self.hydrate_workspace_dir(&ws_dir, owner_store(false), ws).await;
            }
        }
        if let Some(st) = self.shadow_sessions.lock().await.get_mut(&req.vm_name) {
            st.committed_epoch = req.epoch;
            st.last_ack_boot_ms = BootTime::now().as_millis();
            st.last_primary_contact_ms = st.last_ack_boot_ms;
        }
        Ok(crate::daemon_m20::ShadowEpochAckResp {
            epoch: req.epoch,
            committed: true,
        })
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
        let (src_vm_id_hex, api_sock, src_info, disk_path_opt, cmdline) = {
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
            )
        };
        let canonical_name = src_info
            .vm_name
            .clone()
            .unwrap_or_else(|| src_vm_id_hex.clone());
        // An existing shadow stays armed when there is no link for its successor.
        let shadow_peer = self.resolve_target_peer(shadow_peer_name).await?;
        self.check_target(&shadow_peer.meta, src_info.vcpus, src_info.memory_bytes)?;
        let links = self.shadow_links(&shadow_peer).await?;
        if self.is_vm_migrating(&canonical_name) {
            return Err(FabricError::InvalidState(format!(
                "vm '{canonical_name}' is migrating; deferring shadow_live"
            )));
        }
        self.usage.refuse_throttled(parse_vm_id(&src_vm_id_hex)?)?;
        self.disarm_active_shadow_session(&canonical_name, "shadow-restart")
            .await;
        self.ensure_no_swap(&src_vm_id_hex).await?;
        let lan_domains = (2 + links.witnesses.len()) as u32;
        let policy = ShadowLivePolicy {
            confidential: false,
            underlay_tier: links.shadow.tier,
            rtt_us: links.shadow.rtt_us,
            bmc_pdu_fence,
            lan_witness_domains: lan_domains,
            max_witness_rtt_us: links.max_rtt_us,
            t_max_shadow_ms: CORE_VMM_SHADOW_T_MAX_MS.min(MAX_SHADOW_LEASE_MS),
            lan_storage_domains: lan_domains,
            writable_layer2,
        };
        let admission = evaluate_shadow_live_admission(&policy);
        if !admission.admitted {
            return Err(FabricError::Denied(admission.reason));
        }

        // Pin/exclude M21-3 remote RAM eviction while shadow_live is active.
        let _ = call_worker(
            &api_sock,
            &CoreVmmWorkerReq::SetShadowLiveActive { active: true },
        )?;
        let _ = call_worker(&api_sock, &CoreVmmWorkerReq::EnableDirtyLog)?;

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
            source_profile: self.core_vmm_profile()?.clone(),
        };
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

        let stop_notify = Arc::new(StopSignal::default());
        let cancelled = Arc::new(AtomicBool::new(false));
        let epoch_in_flight = Arc::new(AsyncMutex::new(()));
        let now_ms = BootTime::now().as_millis();
        self.shadow_sessions.lock().await.insert(
            canonical_name.clone(),
            ShadowSessionState {
                vm_name: canonical_name.clone(),
                mig_id: mig_id.clone(),
                role: "active".to_string(),
                shadow_peer: shadow_peer.meta.node_name.clone(),
                primary_node: self.identity.node_name.clone(),
                ha_mode: HaMode::ShadowLive,
                committed_epoch: 0,
                fencing_token: 1,
                last_ack_boot_ms: now_ms,
                last_primary_contact_ms: now_ms,
                rtt_us: links.shadow.rtt_us,
                t_max_shadow_ms: policy.t_max_shadow_ms,
                witness_quorum_ok: true,
                lan_storage_domains: lan_domains,
                writable_layer2,
                local_exdev_scratch_disabled: true,
                epoch_buffer: ShadowEpochBuffer::new(0),
                degraded_reason: None,
                promoted: false,
                rto_ms: None,
                witness_nodes: links.witnesses.clone(),
                pending_epoch: 0,
                pending_ram_pages: Vec::new(),
                pending_disk_blocks: Vec::new(),
                stop_notify: Arc::clone(&stop_notify),
                cancelled: Arc::clone(&cancelled),
                epoch_in_flight: Arc::clone(&epoch_in_flight),
            },
        );
        if let Some(v) = self.vms.lock().await.get_mut(&src_vm_id_hex) {
            v.info.standby_shadow = Some(shadow_peer.meta.node_name.clone());
        }

        // Spawn 50 ms witness/shadow heartbeat loop over probed direct LAN underlays.
        let hb_daemon = self.clone();
        let hb_name = canonical_name.clone();
        let hb_mig_id = mig_id.clone();
        let hb_witnesses = links.witnesses.clone();
        let hb_stop = Arc::clone(&stop_notify);
        let hb_cancelled = Arc::clone(&cancelled);
        let hb_shadow = shadow_peer.clone();
        tokio::spawn(async move {
            loop {
                if hb_cancelled.load(Ordering::SeqCst) {
                    break;
                }
                let (ep, tok) = {
                    let guard = hb_daemon.shadow_sessions.lock().await;
                    let Some(st) = guard.get(&hb_name) else { break };
                    if st.mig_id != hb_mig_id || st.role != "active" || st.degraded_reason.is_some() {
                        break;
                    }
                    (st.committed_epoch, st.fencing_token)
                };
                let hb = WitnessVoteReq::Heartbeat {
                    vm_name: hb_name.clone(),
                    owner_host_id: hb_daemon.identity.host_id,
                    owner_node: hb_daemon.identity.node_name.clone(),
                    epoch: ep,
                    fencing_token: tok,
                    t_max_shadow_ms: CORE_VMM_SHADOW_T_MAX_MS,
                };
                if let Ok(enc) = minicbor::to_vec(&hb) {
                    let d_s = hb_daemon.clone();
                    let p_s = hb_shadow.clone();
                    let e_s = enc.clone();
                    tokio::spawn(async move {
                        let _ = d_s
                            .call_peer_entry(&p_s, PeerFrameOp::WitnessLeaseVote, e_s)
                            .await;
                    });
                    for wn in &hb_witnesses {
                        if let Ok(p) = hb_daemon.resolve_target_peer(wn).await {
                            let d_w = hb_daemon.clone();
                            let e_w = enc.clone();
                            tokio::spawn(async move {
                                let _ = d_w
                                    .call_peer_entry(&p, PeerFrameOp::WitnessLeaseVote, e_w)
                                    .await;
                            });
                        }
                    }
                }
                tokio::select! {
                    () = hb_stop.notified() => break,
                    () = hb_daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        });

        let mut prev_disk_hashes = begin_resp.existing_disk_hashes;
        let mut last_disk_meta: Option<(u64, std::time::SystemTime)> = None;
        if let Err(e) = self
            .push_one_core_vmm_shadow_epoch(
                &canonical_name,
                &src_vm_id_hex,
                &api_sock,
                &mig_id,
                &cancelled,
                &epoch_in_flight,
                1,
                1,
                true,
                unmodified,
                &shadow_peer,
                &links.witnesses,
                disk_path_opt.as_deref(),
                &mut prev_disk_hashes,
                &mut last_disk_meta,
                writable_layer2,
                lan_domains,
                policy.t_max_shadow_ms,
                links.shadow.rtt_us,
            )
            .await
        {
            cancelled.store(true, Ordering::SeqCst);
            stop_notify.stop();
            self.shadow_sessions.lock().await.remove(&canonical_name);
            let _ = call_worker(
                &api_sock,
                &CoreVmmWorkerReq::SetShadowLiveActive { active: false },
            );
            let req = WitnessVoteReq::RequestDegrade {
                vm_name: canonical_name.clone(),
                owner_host_id: self.identity.host_id,
                reason: format!("epoch-1-failed: {e}"),
            };
            if let Ok(enc) = minicbor::to_vec(&req) {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    self.call_peer_entry(&shadow_peer, PeerFrameOp::WitnessLeaseVote, enc),
                )
                .await;
            }
            return Err(e);
        }

        let loop_daemon = self.clone();
        let loop_name = canonical_name.clone();
        let loop_vid = src_vm_id_hex.clone();
        let loop_interval = epoch_ms.max(DEFAULT_SHADOW_EPOCH_MS);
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
                    () = tokio::time::sleep(Duration::from_millis(loop_interval)) => {
                        if loop_cancelled.load(Ordering::SeqCst)
                            || !loop_daemon.vms.lock().await.contains_key(&loop_vid)
                        {
                            break;
                        }
                        if let Err(e) = loop_daemon
                            .push_one_core_vmm_shadow_epoch(
                                &loop_name,
                                &loop_vid,
                                &api_sock,
                                &mig_id,
                                &loop_cancelled,
                                &loop_in_flight,
                                epoch,
                                fence,
                                false,
                                unmodified,
                                &shadow_peer,
                                &links.witnesses,
                                disk_path_opt.as_deref(),
                                &mut prev_disk_hashes,
                                &mut last_disk_meta,
                                writable_layer2,
                                lan_domains,
                                policy.t_max_shadow_ms,
                                links.shadow.rtt_us,
                            )
                            .await
                        {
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
                            let err_msg = e.to_string();
                            eprintln!("fabricd: core.vmm shadow epoch {epoch} failed for '{loop_name}': {err_msg}");
                            let _ = fs::remove_dir_all(
                                loop_daemon
                                    .config
                                    .state_dir
                                    .join("core-vmm")
                                    .join(&loop_vid)
                                    .join("shadow-snap"),
                            );
                            if err_msg.contains("shadow already promoted") {
                                eprintln!(
                                    "fabricd: self-fencing superseded local VM '{loop_name}' ({loop_vid}) after shadow promotion"
                                );
                                let mut sessions = loop_daemon.shadow_sessions.lock().await;
                                if sessions
                                    .get(&loop_name)
                                    .is_some_and(|st| st.mig_id == mig_id)
                                {
                                    sessions.remove(&loop_name);
                                }
                                drop(sessions);
                                let _ = loop_daemon
                                    .stop_local_vm_internal_mode(&loop_vid, false, false)
                                    .await;
                                break;
                            }
                            let mut witness_ack = bmc_pdu_fence;
                            for wn in &links.witnesses {
                                if let Ok(p) = loop_daemon.resolve_target_peer(wn).await {
                                    let req = WitnessVoteReq::RequestDegrade {
                                        vm_name: loop_name.clone(),
                                        owner_host_id: loop_daemon.identity.host_id,
                                        reason: e.to_string(),
                                    };
                                    if let Ok(enc) = minicbor::to_vec(&req) {
                                        if loop_daemon.call_peer_entry(&p, PeerFrameOp::WitnessLeaseVote, enc).await.is_ok() {
                                            witness_ack = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if let Some(st) = loop_daemon.shadow_sessions.lock().await.get_mut(&loop_name) {
                                if st.mig_id == mig_id
                                    && st.epoch_buffer.try_degrade_to_default(witness_ack, bmc_pdu_fence).is_ok()
                                {
                                    st.degraded_reason = Some(e.to_string());
                                    st.ha_mode = HaMode::DefaultNonLockstep;
                                    let _ = call_worker(&api_sock, &CoreVmmWorkerReq::SetShadowLiveActive { active: false });
                                    break;
                                }
                            } else {
                                break;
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
        epoch: u64,
        fencing_token: u64,
        full_ram: bool,
        unmodified: bool,
        shadow_peer: &PeerEntry,
        witness_nodes: &[String],
        disk_path: Option<&Path>,
        prev_disk_hashes: &mut Vec<Digest32>,
        last_disk_meta: &mut Option<(u64, std::time::SystemTime)>,
        writable_layer2: bool,
        lan_storage_domains: u32,
        t_max_shadow_ms: u64,
        rtt_us: u64,
    ) -> FabricResult<()> {
        let _in_flight = epoch_in_flight.lock().await;
        if cancelled.load(Ordering::SeqCst) {
            return Err(FabricError::InvalidState("shadow session cancelled".into()));
        }
        let no_swap = self.ensure_no_swap(vm_id_hex).await?;
        let t0 = Instant::now();
        let snap_dir = self
            .config
            .state_dir
            .join("core-vmm")
            .join(vm_id_hex)
            .join("shadow-snap");
        match call_worker(
            api_sock,
            &CoreVmmWorkerReq::SnapshotDelta {
                out_dir: snap_dir.display().to_string(),
                resume_after: true,
                full_ram,
            },
        )? {
            CoreVmmWorkerResp::SnapshotDone { .. } => {}
            CoreVmmWorkerResp::Error(m) => return Err(FabricError::Transport(m)),
            other => return Err(FabricError::InvalidState(format!("unexpected shadow snap: {other:?}"))),
        }

        self.ensure_no_swap_since(vm_id_hex, no_swap)?;

        let ram_pages = if full_ram {
            let rp = snap_dir.join("memory.raw");
            let hp = snap_dir.join("virtio-mem.bin");
            let res = tokio::task::spawn_blocking({
                let rp = rp.clone();
                let hp = hp.clone();
                move || -> FabricResult<Vec<RamPageEntry>> {
                    let mut pages = read_nonzero_raw_ram_pages(&rp)?;
                    pages.extend(read_nonzero_hotplug_pages(&hp)?);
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

        let disk_blocks = if let Some(dp) = disk_path {
            let cur_meta = fs::metadata(dp)
                .ok()
                .and_then(|m| Some((m.len(), m.modified().ok()?)));
            if last_disk_meta.is_some() && cur_meta == *last_disk_meta {
                Vec::new()
            } else {
                let dp_c = dp.to_path_buf();
                let mut dh = std::mem::take(prev_disk_hashes);
                let (d, dh_back) = tokio::task::spawn_blocking(move || {
                    read_dirty_disk_blocks_1mb(&dp_c, &mut dh).map(|b| (b, dh))
                })
                .await
                .map_err(|e| FabricError::Transport(format!("join shadow disk diff: {e}")))??;
                *prev_disk_hashes = dh_back;
                *last_disk_meta = cur_meta;
                d
            }
        } else {
            Vec::new()
        };

        let state_cbor = fs::read(snap_dir.join("core-vmm-state.cbor")).ok();
        let _ = fs::remove_file(snap_dir.join("memory.raw"));
        let _ = fs::remove_file(snap_dir.join("dirty-pages.bin"));
        let _ = fs::remove_file(snap_dir.join("virtio-mem.bin"));
        let manifest = if unmodified {
            None
        } else {
            self.pack_local_workspace(vm_id_hex).await.ok()
        };
        if let Some(ref m) = manifest {
            for entry in &m.files {
                // Only saves the peer the fetch: it asks the cluster for what it lacks.
                let _ = self.replicate_object_to_peer(shadow_peer, entry.digest).await;
            }
        }

        let dirty_bytes: u64 = ram_pages.iter().map(|p| p.data.len() as u64).sum::<u64>()
            + disk_blocks.iter().map(|b| b.data.len() as u64).sum::<u64>();
        if let Some(st) = self.shadow_sessions.lock().await.get_mut(vm_name) {
            st.epoch_buffer.push(
                epoch,
                BufferedIntent::CasPutRoot(
                    manifest
                        .as_ref()
                        .map_or(Digest32([0; 32]), |m| m.root_digest),
                ),
            );
        }

        let mut ram_rem = ram_pages;
        while ram_rem.len() > CORE_VMM_PAGES_PER_BATCH {
            if cancelled.load(Ordering::SeqCst) {
                return Err(FabricError::InvalidState("shadow session cancelled".into()));
            }
            let batch: Vec<RamPageEntry> = ram_rem.drain(..CORE_VMM_PAGES_PER_BATCH).collect();
            let frame = CoreVmmShadowEpochPushReq {
                vm_name: vm_name.to_string(),
                mig_id: mig_id.to_string(),
                epoch,
                ram_pages: batch,
                disk_blocks: Vec::new(),
                state_cbor: None,
                workspace_manifest: None,
                is_final: false,
                writable_layer2,
                lan_storage_domains,
                t_max_shadow_ms,
                rtt_us,
                primary_node: self.identity.node_name.clone(),
                fencing_token,
                witness_nodes: witness_nodes.to_vec(),
            };
            self.call_peer_entry(
                shadow_peer,
                PeerFrameOp::CoreVmmShadowEpochPush,
                minicbor::to_vec(&frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow batch: {e}")))?,
            )
            .await?;
        }
        let mut disk_rem = disk_blocks;
        while disk_rem.len() > 4 {
            if cancelled.load(Ordering::SeqCst) {
                return Err(FabricError::InvalidState("shadow session cancelled".into()));
            }
            let batch: Vec<DiskBlockEntry> = disk_rem.drain(..4).collect();
            let frame = CoreVmmShadowEpochPushReq {
                vm_name: vm_name.to_string(),
                mig_id: mig_id.to_string(),
                epoch,
                ram_pages: Vec::new(),
                disk_blocks: batch,
                state_cbor: None,
                workspace_manifest: None,
                is_final: false,
                writable_layer2,
                lan_storage_domains,
                t_max_shadow_ms,
                rtt_us,
                primary_node: self.identity.node_name.clone(),
                fencing_token,
                witness_nodes: witness_nodes.to_vec(),
            };
            self.call_peer_entry(
                shadow_peer,
                PeerFrameOp::CoreVmmShadowEpochPush,
                minicbor::to_vec(&frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow disk batch: {e}")))?,
            )
            .await?;
        }

        if cancelled.load(Ordering::SeqCst) {
            return Err(FabricError::InvalidState("shadow session cancelled".into()));
        }
        let final_frame = CoreVmmShadowEpochPushReq {
            vm_name: vm_name.to_string(),
            mig_id: mig_id.to_string(),
            epoch,
            ram_pages: ram_rem,
            disk_blocks: disk_rem,
            state_cbor,
            workspace_manifest: manifest,
            is_final: true,
            writable_layer2,
            lan_storage_domains,
            t_max_shadow_ms,
            rtt_us,
            primary_node: self.identity.node_name.clone(),
            fencing_token,
            witness_nodes: witness_nodes.to_vec(),
        };
        let ack_env = self
            .call_peer_entry(
                shadow_peer,
                PeerFrameOp::CoreVmmShadowEpochPush,
                minicbor::to_vec(&final_frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow final: {e}")))?,
            )
            .await?;
        let ack: crate::daemon_m20::ShadowEpochAckResp = minicbor::decode(&ack_env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode ShadowEpochAckResp: {e}")))?;
        let elapsed_ms = t0.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        if ack.committed {
            let hb = WitnessVoteReq::Heartbeat {
                vm_name: vm_name.to_string(),
                owner_host_id: self.identity.host_id,
                owner_node: self.identity.node_name.clone(),
                epoch,
                fencing_token,
                t_max_shadow_ms,
            };
            if let Ok(enc) = minicbor::to_vec(&hb) {
                for wn in witness_nodes {
                    if let Ok(p) = self.resolve_target_peer(wn).await {
                        let _ = self
                            .call_peer_entry(&p, PeerFrameOp::WitnessLeaseVote, enc.clone())
                            .await;
                    }
                }
            }
            if let Some(st) = self.shadow_sessions.lock().await.get_mut(vm_name) {
                let _ = st.epoch_buffer.commit_epoch_ack(ack.epoch);
                st.committed_epoch = ack.epoch;
                st.fencing_token = fencing_token;
                st.last_ack_boot_ms = BootTime::now().as_millis();
                if matches!(
                    st.epoch_buffer
                        .record_epoch_transfer(dirty_bytes, elapsed_ms, 10_000_000_000),
                    DivergenceAction::DegradePendingWitness
                ) {
                    st.degraded_reason = None;
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn can_bridge_core_vmm_net(&self, vm_name_or_id: &str) -> bool {
        if let Some(id) = self.resolve_local_vm_id(vm_name_or_id).await {
            if self
                .vms
                .lock()
                .await
                .get(&id)
                .is_some_and(|v| v.core_vmm_net_socket.is_some() && v.info.unmodified == Some(true))
            {
                return true;
            }
        }
        if self
            .remote_vms
            .lock()
            .await
            .values()
            .any(|r| {
                (r.info.vm_id_hex == vm_name_or_id
                    || r.info.vm_name.as_deref() == Some(vm_name_or_id))
                    && r.info.runtime_id == "core.vmm"
                    && r.info.unmodified == Some(true)
            })
        {
            return true;
        }
        self.vm_list_fleet().await.iter().any(|info| {
            (info.vm_id_hex == vm_name_or_id || info.vm_name.as_deref() == Some(vm_name_or_id))
                && info.runtime_id == "core.vmm"
                && info.unmodified == Some(true)
        })
    }

    #[cfg(unix)]
    async fn open_local_core_vmm_net(&self, vm_name_or_id: &str) -> Option<UnixStream> {
        let id = self.resolve_local_vm_id(vm_name_or_id).await?;
        let sock = self
            .vms
            .lock()
            .await
            .get(&id)
            .and_then(|v| v.core_vmm_net_socket.clone())?;
        UnixStream::connect(&sock).await.ok()
    }

    #[cfg(unix)]
    async fn open_core_vmm_net_once(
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
                let Ok(Ok(mut s)) =
                    tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(&addr))
                        .await
                else {
                    continue;
                };
                let _ = s.set_nodelay(true);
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
                    return Some(crate::daemon_m16::TcpStreamOrUnix::Tcp(s));
                }
            }
        }
        None
    }

    #[cfg(unix)]
    pub(crate) async fn serve_remote_core_vmm_net_bridge(
        &self,
        mut peer_stream: TcpStream,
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

    #[cfg(unix)]
    pub(crate) async fn bridge_core_vmm_l2_tcp<S>(
        &self,
        client: S,
        vm_name_or_id: &str,
        port: u16,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(initial) = self.open_core_vmm_net_once(vm_name_or_id).await else {
            return;
        };
        let daemon = self.clone();
        let vm = vm_name_or_id.to_string();
        match initial {
            crate::daemon_m16::TcpStreamOrUnix::Unix(u) => {
                // Unify into TcpStreamOrUnix enum wrapper implementing AsyncRead+AsyncWrite.
                bridge_l2_tcp_stream(
                    client,
                    port,
                    BridgeEthStream::Unix(u),
                    move || {
                        let d = daemon.clone();
                        let v = vm.clone();
                        async move {
                            d.open_core_vmm_net_once(&v).await.map(|s| match s {
                                crate::daemon_m16::TcpStreamOrUnix::Unix(us) => {
                                    BridgeEthStream::Unix(us)
                                }
                                crate::daemon_m16::TcpStreamOrUnix::Tcp(ts) => {
                                    BridgeEthStream::Tcp(ts)
                                }
                            })
                        }
                    },
                )
                .await;
            }
            crate::daemon_m16::TcpStreamOrUnix::Tcp(t) => {
                bridge_l2_tcp_stream(
                    client,
                    port,
                    BridgeEthStream::Tcp(t),
                    move || {
                        let d = daemon.clone();
                        let v = vm.clone();
                        async move {
                            d.open_core_vmm_net_once(&v).await.map(|s| match s {
                                crate::daemon_m16::TcpStreamOrUnix::Unix(us) => {
                                    BridgeEthStream::Unix(us)
                                }
                                crate::daemon_m16::TcpStreamOrUnix::Tcp(ts) => {
                                    BridgeEthStream::Tcp(ts)
                                }
                            })
                        }
                    },
                )
                .await;
            }
        }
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
        let _ = call_worker(&api_sock, &CoreVmmWorkerReq::Pause)?;
        let res = call_worker(&api_sock, &CoreVmmWorkerReq::TestLevel0Paging { offset_bytes });
        let _ = call_worker(&api_sock, &CoreVmmWorkerReq::Resume);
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
    Unix(UnixStream),
    Tcp(TcpStream),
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
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            BridgeEthStream::Unix(u) => std::pin::Pin::new(u).poll_flush(cx),
            BridgeEthStream::Tcp(t) => std::pin::Pin::new(t).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            BridgeEthStream::Unix(u) => std::pin::Pin::new(u).poll_shutdown(cx),
            BridgeEthStream::Tcp(t) => std::pin::Pin::new(t).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Seek, Write};

    /// What `core.vmm` is on a host of `os` whose page is `host_page_size` bytes and whose counter ticks at `cntfrq_hz`.
    pub(crate) fn host_profile(os: &str, host_page_size: u64, cntfrq_hz: u64) -> CoreVmmHostProfile {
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
        ];
        for (why, source) in refused {
            let err = dst.handle_core_vmm_mig_begin(begin_from(source)).await.unwrap_err();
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
            .handle_core_vmm_mig_begin(begin_from(host_profile("linux", 16_384, 24_000_000)))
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
            .handle_core_vmm_mig_begin(begin_from(host_profile("linux", 4096, 24_000_000)))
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
            .handle_core_vmm_mig_begin(begin_from(host_profile("linux", 4096, 25_000_000)))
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
    fn read_nonzero_raw_ram_pages_skips_zero_chunks_across_4mib_boundary() {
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

        let pages = read_nonzero_raw_ram_pages(&path).unwrap();
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].page_index, 1);
        assert_eq!(pages[0].data[0], 0xab);
        assert_eq!(pages[1].page_index, 2050);
        assert_eq!(pages[1].data[RAM_PAGE_BYTES - 1], 0xcd);
    }

    /// A VM named `default` that waits in `state_dir` for a migration to end.
    pub(crate) fn staged_vm(
        state_dir: &Path,
        id: &str,
        for_shadow: bool,
        created_at_boot_ms: u64,
        room: GuestRoom,
    ) -> CoreVmmMigStaging {
        let slot_dir = state_dir.join("core-vmm").join(id);
        let snap_dir = slot_dir.join("mig-snap");
        fs::create_dir_all(&snap_dir).unwrap();
        fs::write(snap_dir.join("memory.raw"), b"dummy").unwrap();
        CoreVmmMigStaging {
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
            created_at_boot_ms,
            for_shadow,
        }
    }

    #[tokio::test]
    async fn reap_stale_staging_removes_orphan_dirs_and_preserves_active_shadow() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FabricDaemon::start(crate::daemon::DaemonConfig {
            state_dir: dir.path().to_path_buf(),
            node_name: "reap-node".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir.path().join("reap.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();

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
        daemon.shadow_sessions.lock().await.insert(
            "default".into(),
            ShadowSessionState {
                vm_name: "default".into(),
                mig_id: "mig-active-shadow".into(),
                role: "shadow".into(),
                shadow_peer: "reap-node".into(),
                primary_node: "primary-a".into(),
                ha_mode: HaMode::ShadowLive,
                committed_epoch: 1,
                fencing_token: 1,
                last_ack_boot_ms: now_ms,
                last_primary_contact_ms: now_ms,
                rtt_us: 300,
                t_max_shadow_ms: CORE_VMM_SHADOW_T_MAX_MS,
                witness_quorum_ok: true,
                lan_storage_domains: 3,
                writable_layer2: true,
                local_exdev_scratch_disabled: true,
                epoch_buffer: ShadowEpochBuffer::new(0),
                degraded_reason: None,
                promoted: false,
                rto_ms: None,
                witness_nodes: Vec::new(),
                pending_epoch: 0,
                pending_ram_pages: Vec::new(),
                pending_disk_blocks: Vec::new(),
                stop_notify: Arc::new(StopSignal::default()),
                cancelled: Arc::new(AtomicBool::new(false)),
                epoch_in_flight: Arc::new(AsyncMutex::new(())),
            },
        );

        // Evaluated at a later boot-clock instant so the result does not depend on host uptime.
        daemon.reap_stale_core_vmm_staging_at(now_ms + CORE_VMM_STAGING_STALE_MS + 10_000).await;
        assert!(!dir.path().join("core-vmm/aaaa1111").exists());
        assert!(!dir.path().join("core-vmm/bbbb2222").exists());
        assert!(dir.path().join("core-vmm/cccc3333").exists());
        assert!(daemon.core_vmm_mig_staging.lock().await.contains_key("mig-active-shadow"));
        daemon.shutdown();
    }

    #[tokio::test]
    async fn competing_primary_shadow_begin_and_non_owner_degrade_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon_with_profile(dir.path(), "shadow-host", Some(host_profile("linux", 4096, 25_000_000))).await;

        let now_ms = BootTime::now().as_millis();
        let owner_id = HostId([0x11; 32]);
        let intruder_id = HostId([0x22; 32]);
        daemon.witness_leases.lock().await.insert(
            "default".into(),
            crate::daemon_m20::WitnessLeaseRecord {
                owner_host_id: owner_id,
                epoch: 5,
                fencing_token: 3,
                last_heartbeat_ms: now_ms,
                promoted_to: None,
            },
        );
        daemon.shadow_sessions.lock().await.insert(
            "default".into(),
            ShadowSessionState {
                vm_name: "default".into(),
                mig_id: "mig-owner".into(),
                role: "shadow".into(),
                shadow_peer: "shadow-host".into(),
                primary_node: "primary-a".into(),
                ha_mode: HaMode::ShadowLive,
                committed_epoch: 5,
                fencing_token: 3,
                last_ack_boot_ms: now_ms,
                last_primary_contact_ms: now_ms,
                rtt_us: 250,
                t_max_shadow_ms: CORE_VMM_SHADOW_T_MAX_MS,
                witness_quorum_ok: true,
                lan_storage_domains: 3,
                writable_layer2: true,
                local_exdev_scratch_disabled: true,
                epoch_buffer: ShadowEpochBuffer::new(0),
                degraded_reason: None,
                promoted: false,
                rto_ms: None,
                witness_nodes: Vec::new(),
                pending_epoch: 0,
                pending_ram_pages: Vec::new(),
                pending_disk_blocks: Vec::new(),
                stop_notify: Arc::new(StopSignal::default()),
                cancelled: Arc::new(AtomicBool::new(false)),
                epoch_in_flight: Arc::new(AsyncMutex::new(())),
            },
        );

        let degrade_resp = daemon
            .handle_witness_lease_vote(WitnessVoteReq::RequestDegrade {
                vm_name: "default".into(),
                owner_host_id: intruder_id,
                reason: "intruder".into(),
            })
            .await;
        assert!(!degrade_resp.granted);
        assert!(daemon.shadow_sessions.lock().await.contains_key("default"));
        assert!(daemon.witness_leases.lock().await.contains_key("default"));

        let err = daemon
            .handle_core_vmm_mig_begin(CoreVmmMigBeginReq {
                mig_id: "mig-competing".into(),
                vm_name: "default".into(),
                vcpus: 2,
                memory_bytes: 64 * 1024 * 1024,
                disk_size: 0,
                workspace_id: None,
                persistent: true,
                unmodified: false,
                enable_gpu: false,
                cmdline: String::new(),
                for_shadow: true,
                shadow_peer_node: Some("primary-b".into()),
                source_profile: host_profile("linux", 4096, 25_000_000),
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already owned by active primary"));
        assert!(daemon.shadow_sessions.lock().await.contains_key("default"));
        daemon.shutdown();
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
