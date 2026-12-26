//! Milestone M20 daemon methods:
//! - `core.kvm` live pre-copy RAM migration (`LiveMigBegin` / `LiveMigRamPages` / `LiveMigCutover`)
//! - Opt-in non-CVM `ha_mode = shadow_live` 1-to-1 Active/Shadow Remus-style micro-checkpointing
//! - Witness-fenced zero-reboot automated shadow crash-failover cutover (`RTO < 1 s`, `RPO = 0`)
//! - Resumable Layer 6 SSH/TCP proxy (`TcpDialResumable` + `STREAM_RESUME`)

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fabric_schema::clock::BootTime;
use fabric_schema::guest_rpc::{
    GuestAgentReq, GuestAgentResp, StreamRelayFrame, compute_stream_resume_mac,
};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::HaMode;
use fabric_traits::kvm_internal::VmmDriver;
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::cloud_hypervisor::CloudHypervisorDriver;
use minicbor::{Decode, Encode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use crate::daemon_m16::TcpStreamOrUnix;
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::daemon::{
    DaemonControlResp, DaemonVmInfo, FabricDaemon, PeerEntry, PeerFrameEnvelope, PeerFrameOp,
    RemoteVmRoute, TrackedDaemonVm, compute_local_ws_hash, hex_encode, read_framed_bytes,
    sign_peer_frame, write_framed_bytes,
};
use crate::daemon_m16::ClusterLeaseSyncPayload;
use crate::failover::ClusterVmLease;
use crate::multipath::{UnderlayTier, VipMovedRecord, derive_vm_vip};
use crate::daemon_swap::SwapHandover;
use crate::shadow_live::{
    BufferedIntent, DEFAULT_SHADOW_EPOCH_MS, DivergenceAction, MAX_SHADOW_LEASE_MS,
    MAX_SHADOW_RTT_US, ShadowEpochBuffer, ShadowLivePolicy, ShadowLiveStatus,
    evaluate_shadow_live_admission,
};
use crate::ssh_proxy::VmTcpProxyReq;
use crate::workspace::{WorkspaceBundleManifest, WorkspaceState, owner_store};
use fabric_vmm::guest_owner::OwnerStore;

pub const RAM_PAGE_BYTES: usize = 4096;
pub const MIG_DISK_BLOCK_BYTES: usize = 1024 * 1024;
const RAM_PAGES_PER_BATCH: usize = 256;
const RESUMABLE_HOST_BUF_MAX_BYTES: usize = 512 * 1024;
const SHADOW_SILENT_DETECT_MS: u64 = 600;
const WITNESS_STALE_PRIMARY_MS: u64 = 450;
const SHADOW_T_MAX_MS: u64 = 800;

static M20_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct RamPageEntry {
    #[n(0)]
    pub page_index: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct DiskBlockEntry {
    #[n(0)]
    pub block_index: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct LiveMigBeginReq {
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
    pub enable_gpu: bool,
    #[n(8)]
    pub for_shadow: bool,
    #[n(9)]
    pub shadow_peer_node: Option<String>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct LiveMigBeginResp {
    #[n(0)]
    pub dst_vm_id_hex: String,
    #[n(1)]
    pub existing_disk_hashes: Vec<Digest32>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct LiveMigRamPagesReq {
    #[n(0)]
    pub mig_id: String,
    #[n(1)]
    pub round: u32,
    #[n(2)]
    pub pages: Vec<RamPageEntry>,
    #[n(3)]
    pub disk_blocks: Option<Vec<DiskBlockEntry>>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct LiveMigCutoverReq {
    #[n(0)]
    pub mig_id: String,
    #[n(1)]
    pub final_ram_pages: Vec<RamPageEntry>,
    #[n(2)]
    pub dirty_disk_blocks: Vec<DiskBlockEntry>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub config_json: Vec<u8>,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub state_json: Vec<u8>,
    #[n(5)]
    pub workspace_manifest: Option<WorkspaceBundleManifest>,
    #[n(6)]
    pub checkpoint_digest: Digest32,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct LiveMigCutoverResp {
    #[n(0)]
    pub new_vm_id_hex: String,
    #[n(1)]
    pub restore_ms: u64,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ShadowEpochPushReq {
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
    pub config_json: Option<Vec<u8>>,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub state_json: Option<Vec<u8>>,
    #[n(7)]
    pub workspace_manifest: Option<WorkspaceBundleManifest>,
    #[n(8)]
    pub is_final: bool,
    #[n(9)]
    pub writable_layer2: bool,
    #[n(10)]
    pub lan_storage_domains: u32,
    #[n(11)]
    pub t_max_shadow_ms: u64,
    #[n(12)]
    pub rtt_us: u64,
    #[n(13)]
    pub primary_node: String,
    #[n(14)]
    pub fencing_token: u64,
    #[n(15)]
    pub witness_nodes: Vec<String>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ShadowEpochAckResp {
    #[n(0)]
    pub epoch: u64,
    #[n(1)]
    pub committed: bool,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ShadowPromoteReq {
    #[n(0)]
    pub vm_name: String,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) enum WitnessVoteReq {
    #[n(0)]
    Heartbeat {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        owner_host_id: HostId,
        #[n(2)]
        owner_node: String,
        #[n(3)]
        epoch: u64,
        #[n(4)]
        fencing_token: u64,
        #[n(5)]
        t_max_shadow_ms: u64,
    },
    #[n(1)]
    RequestPromote {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        candidate_host_id: HostId,
        #[n(2)]
        proposed_fence: u64,
        #[n(3)]
        t_max_shadow_ms: u64,
    },
    #[n(2)]
    RequestDegrade {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        owner_host_id: HostId,
        #[n(2)]
        reason: String,
    },
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct WitnessVoteResp {
    #[n(0)]
    pub granted: bool,
    #[n(1)]
    pub fencing_token: u64,
    #[n(2)]
    pub reason: String,
}

pub(crate) struct LiveMigStaging {
    pub dst_vm_id: [u8; 16],
    pub dst_vm_id_hex: String,
    pub vm_name: String,
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub disk_size: u64,
    pub workspace_id: Option<String>,
    pub persistent: bool,
    pub enable_gpu: bool,
    pub snap_dir: PathBuf,
    pub disk_path: Option<PathBuf>,
    pub workspace_dir: PathBuf,
    pub virtiofs_socks: Vec<PathBuf>,
    pub net_taps: Vec<(String, String)>,
    pub vsock_socket: PathBuf,
    pub fleet_socket: PathBuf,
    #[cfg(unix)]
    pub fleet_listener: Option<UnixListener>,
    #[cfg(not(unix))]
    pub fleet_listener: Option<()>,
    pub serial_log: PathBuf,
}

pub(crate) struct ShadowSessionState {
    pub vm_name: String,
    pub mig_id: String,
    pub role: String,
    pub shadow_peer: String,
    pub primary_node: String,
    pub ha_mode: HaMode,
    pub committed_epoch: u64,
    pub fencing_token: u64,
    pub last_ack_boot_ms: u64,
    pub last_primary_contact_ms: u64,
    pub rtt_us: u64,
    pub t_max_shadow_ms: u64,
    pub witness_quorum_ok: bool,
    pub lan_storage_domains: u32,
    pub writable_layer2: bool,
    pub local_exdev_scratch_disabled: bool,
    pub epoch_buffer: ShadowEpochBuffer,
    pub degraded_reason: Option<String>,
    pub promoted: bool,
    pub rto_ms: Option<u64>,
    pub witness_nodes: Vec<String>,
    pub pending_epoch: u64,
    pub pending_ram_pages: Vec<RamPageEntry>,
    pub pending_disk_blocks: Vec<DiskBlockEntry>,
    pub stop_notify: Arc<Notify>,
    pub cancelled: Arc<AtomicBool>,
    pub epoch_in_flight: Arc<AsyncMutex<()>>,
}

impl ShadowSessionState {
    pub fn to_status(&self) -> ShadowLiveStatus {
        ShadowLiveStatus {
            vm_name: self.vm_name.clone(),
            ha_mode: self.ha_mode,
            role: self.role.clone(),
            shadow_peer: self.shadow_peer.clone(),
            committed_epoch: self.committed_epoch,
            last_ack_boot_ms: self.last_ack_boot_ms,
            rtt_us: self.rtt_us,
            t_max_shadow_ms: self.t_max_shadow_ms,
            witness_quorum_ok: self.witness_quorum_ok,
            lan_storage_domains: self.lan_storage_domains,
            local_exdev_scratch_disabled: self.local_exdev_scratch_disabled,
            buffered_outbound_count: self.epoch_buffer.buffered_count() as u64,
            dirty_rate_bps: self.epoch_buffer.dirty_rate_bps,
            degraded_reason: self.degraded_reason.clone(),
            promoted: self.promoted,
            rto_ms: self.rto_ms,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct WitnessLeaseRecord {
    pub owner_host_id: HostId,
    pub epoch: u64,
    pub fencing_token: u64,
    pub last_heartbeat_ms: u64,
    pub promoted_to: Option<HostId>,
}

pub(crate) fn write_atomic_local(target: &Path, bytes: &[u8]) -> FabricResult<()> {
    let seq = M20_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = target.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| FabricError::Transport(format!("open {}: {e}", tmp.display())))?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(FabricError::Transport(format!(
                "write/sync {}: {e}",
                tmp.display()
            )));
        }
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(FabricError::Transport(format!(
            "rename {}: {e}",
            target.display()
        )));
    }
    Ok(())
}

fn is_all_zero_page(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    chunks.iter().all(|c| u64::from_ne_bytes(*c) == 0) && rem.iter().all(|&b| b == 0)
}

fn scan_ram_dirty_pages(
    path: &Path,
    prev_hashes: &mut Vec<Option<[u8; 32]>>,
    skip_zero_unseen: bool,
) -> FabricResult<Vec<RamPageEntry>> {
    let mut file = fs::File::open(path)
        .map_err(|e| FabricError::Transport(format!("open ram {}: {e}", path.display())))?;
    let mut buf = vec![0u8; RAM_PAGE_BYTES];
    let mut dirty = Vec::new();
    let mut page_idx = 0usize;
    loop {
        let mut filled = 0usize;
        while filled < RAM_PAGE_BYTES {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => return Err(FabricError::Transport(format!("read ram page: {e}"))),
            }
        }
        if filled == 0 {
            break;
        }
        let slice = &buf[..filled];
        if page_idx >= prev_hashes.len() {
            prev_hashes.resize(page_idx + 1, None);
        }
        let zero = is_all_zero_page(slice);
        if zero && prev_hashes[page_idx].is_none() && skip_zero_unseen {
            prev_hashes[page_idx] = Some([0u8; 32]);
            page_idx += 1;
            continue;
        }
        let h = if zero {
            [0u8; 32]
        } else {
            *blake3::hash(slice).as_bytes()
        };
        if prev_hashes[page_idx] != Some(h) {
            prev_hashes[page_idx] = Some(h);
            dirty.push(RamPageEntry {
                page_index: page_idx as u64,
                data: slice.to_vec(),
            });
        }
        page_idx += 1;
        if filled < RAM_PAGE_BYTES {
            break;
        }
    }
    Ok(dirty)
}

pub(crate) fn apply_ram_pages_to_file(path: &Path, memory_bytes: u64, pages: &[RamPageEntry]) -> FabricResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FabricError::Transport(format!("mkdir {}: {e}", parent.display())))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|e| FabricError::Transport(format!("open ram staging {}: {e}", path.display())))?;
    let cur_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if cur_len < memory_bytes {
        file.set_len(memory_bytes)
            .map_err(|e| FabricError::Transport(format!("set_len ram staging: {e}")))?;
    }
    for p in pages {
        let off = p.page_index.saturating_mul(RAM_PAGE_BYTES as u64);
        file.seek(SeekFrom::Start(off))
            .map_err(|e| FabricError::Transport(format!("seek ram page {}: {e}", p.page_index)))?;
        file.write_all(&p.data)
            .map_err(|e| FabricError::Transport(format!("write ram page {}: {e}", p.page_index)))?;
    }
    Ok(())
}

pub(crate) fn hash_disk_blocks_1mb(path: &Path) -> FabricResult<(u64, Vec<Digest32>)> {
    let mut file = fs::File::open(path)
        .map_err(|e| FabricError::Transport(format!("open disk {}: {e}", path.display())))?;
    let disk_size = file
        .metadata()
        .map_err(|e| FabricError::Transport(format!("stat disk: {e}")))?
        .len();
    let mut buf = vec![0u8; MIG_DISK_BLOCK_BYTES];
    let mut out = Vec::new();
    loop {
        let mut filled = 0usize;
        while filled < MIG_DISK_BLOCK_BYTES {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => return Err(FabricError::Transport(format!("read disk block: {e}"))),
            }
        }
        if filled == 0 {
            break;
        }
        out.push(Digest32(*blake3::hash(&buf[..filled]).as_bytes()));
        if filled < MIG_DISK_BLOCK_BYTES {
            break;
        }
    }
    Ok((disk_size, out))
}

pub(crate) fn read_dirty_disk_blocks_1mb(
    path: &Path,
    prev_hashes: &mut Vec<Digest32>,
) -> FabricResult<Vec<DiskBlockEntry>> {
    let mut file = fs::File::open(path)
        .map_err(|e| FabricError::Transport(format!("open disk {}: {e}", path.display())))?;
    let mut buf = vec![0u8; MIG_DISK_BLOCK_BYTES];
    let mut dirty = Vec::new();
    let mut idx = 0usize;
    loop {
        let mut filled = 0usize;
        while filled < MIG_DISK_BLOCK_BYTES {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => return Err(FabricError::Transport(format!("read disk block: {e}"))),
            }
        }
        if filled == 0 {
            break;
        }
        let d = Digest32(*blake3::hash(&buf[..filled]).as_bytes());
        if prev_hashes.get(idx) != Some(&d) {
            if idx >= prev_hashes.len() {
                prev_hashes.resize(idx + 1, Digest32([0u8; 32]));
            }
            prev_hashes[idx] = d;
            dirty.push(DiskBlockEntry {
                block_index: idx as u64,
                data: buf[..filled].to_vec(),
            });
        }
        idx += 1;
        if filled < MIG_DISK_BLOCK_BYTES {
            break;
        }
    }
    Ok(dirty)
}

pub(crate) fn apply_disk_blocks_1mb(path: &Path, disk_size: u64, blocks: &[DiskBlockEntry]) -> FabricResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FabricError::Transport(format!("mkdir {}: {e}", parent.display())))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|e| FabricError::Transport(format!("open disk staging {}: {e}", path.display())))?;
    let cur_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if cur_len < disk_size {
        file.set_len(disk_size)
            .map_err(|e| FabricError::Transport(format!("set_len disk staging: {e}")))?;
    }
    for b in blocks {
        let off = b.block_index.saturating_mul(MIG_DISK_BLOCK_BYTES as u64);
        file.seek(SeekFrom::Start(off))
            .map_err(|e| FabricError::Transport(format!("seek disk block {}: {e}", b.block_index)))?;
        file.write_all(&b.data)
            .map_err(|e| FabricError::Transport(format!("write disk block {}: {e}", b.block_index)))?;
    }
    Ok(())
}

pub(crate) fn clone_base_disk_if_missing(src: Option<&str>, dst: &Path, disk_size: u64) -> FabricResult<()> {
    if dst.is_file() {
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FabricError::Transport(format!("mkdir disks: {e}")))?;
    }
    if let Some(s) = src {
        let sp = Path::new(s);
        if sp.is_file() {
            #[cfg(target_os = "linux")]
            if std::process::Command::new("cp")
                .args(["--reflink=auto", "--sparse=always"])
                .arg(sp)
                .arg(dst)
                .status()
                .is_ok_and(|st| st.success())
            {
                let f = OpenOptions::new().write(true).open(dst)
                    .map_err(|e| FabricError::Transport(format!("open cloned disk: {e}")))?;
                if disk_size > 0 && f.metadata().map(|m| m.len()).unwrap_or(0) < disk_size {
                    let _ = f.set_len(disk_size);
                }
                return Ok(());
            }
            let _ = fs::copy(sp, dst);
            if dst.is_file() {
                if disk_size > 0 {
                    if let Ok(f) = OpenOptions::new().write(true).open(dst) {
                        if f.metadata().map(|m| m.len()).unwrap_or(0) < disk_size {
                            let _ = f.set_len(disk_size);
                        }
                    }
                }
                return Ok(());
            }
        }
    }
    let f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dst)
        .map_err(|e| FabricError::Transport(format!("create disk {}: {e}", dst.display())))?;
    if disk_size > 0 {
        f.set_len(disk_size)
            .map_err(|e| FabricError::Transport(format!("set_len disk: {e}")))?;
    }
    Ok(())
}

impl FabricDaemon {
    pub(crate) async fn handle_m20_peer_op(
        &self,
        _sender_host_id: HostId,
        op: PeerFrameOp,
        payload: &[u8],
    ) -> Option<FabricResult<(PeerFrameOp, Vec<u8>)>> {
        match op {
            PeerFrameOp::LiveMigBegin => Some(
                async {
                    let req: LiveMigBeginReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode LiveMigBegin: {e}")))?;
                    let resp = self.handle_live_mig_begin(req).await?;
                    let out = minicbor::to_vec(&resp)
                        .map_err(|e| FabricError::InvalidState(format!("encode LiveMigBeginResp: {e}")))?;
                    Ok((PeerFrameOp::LiveMigBegin, out))
                }
                .await,
            ),
            PeerFrameOp::LiveMigRamPages => Some(
                async {
                    let req: LiveMigRamPagesReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode LiveMigRamPages: {e}")))?;
                    self.handle_live_mig_ram_pages(req).await?;
                    Ok((PeerFrameOp::Ack, Vec::new()))
                }
                .await,
            ),
            PeerFrameOp::LiveMigCutover => Some(
                async {
                    let req: LiveMigCutoverReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode LiveMigCutover: {e}")))?;
                    let resp = self.handle_live_mig_cutover(req).await?;
                    let out = minicbor::to_vec(&resp)
                        .map_err(|e| FabricError::InvalidState(format!("encode LiveMigCutoverResp: {e}")))?;
                    Ok((PeerFrameOp::LiveMigCutover, out))
                }
                .await,
            ),
            PeerFrameOp::ShadowEpochPush => Some(
                async {
                    let req: ShadowEpochPushReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode ShadowEpochPush: {e}")))?;
                    let resp = self.handle_shadow_epoch_push(req).await?;
                    let out = minicbor::to_vec(&resp)
                        .map_err(|e| FabricError::InvalidState(format!("encode ShadowEpochAckResp: {e}")))?;
                    Ok((PeerFrameOp::ShadowEpochPush, out))
                }
                .await,
            ),
            PeerFrameOp::ShadowPromote => Some(
                async {
                    let req: ShadowPromoteReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode ShadowPromote: {e}")))?;
                    let status = self.promote_shadow_vm_live(&req.vm_name, None).await?;
                    let out = minicbor::to_vec(&status)
                        .map_err(|e| FabricError::InvalidState(format!("encode ShadowLiveStatus: {e}")))?;
                    Ok((PeerFrameOp::ShadowPromote, out))
                }
                .await,
            ),
            PeerFrameOp::WitnessLeaseVote => Some(
                async {
                    let req: WitnessVoteReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode WitnessVoteReq: {e}")))?;
                    let resp = self.handle_witness_lease_vote(req).await;
                    let out = minicbor::to_vec(&resp)
                        .map_err(|e| FabricError::InvalidState(format!("encode WitnessVoteResp: {e}")))?;
                    Ok((PeerFrameOp::WitnessLeaseVote, out))
                }
                .await,
            ),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn publish_vip_and_lease(&self, vm_name: &str, vm_id_hex: &str, vcpus: u32, memory_bytes: u64, workspace_id: Option<String>, persistent: bool, enable_gpu: bool, shadow_node: Option<String>) {
        let (vip6, nat46) = derive_vm_vip(self.identity.fabric_id, vm_name);
        let next_epoch = {
            let mut leases = self.cluster_leases.lock().await;
            let prev_ep = leases.get(vm_name).map_or(0, |(l, _)| l.epoch);
            let prev_tok = leases.get(vm_name).map_or(0, |(l, _)| l.fencing_token);
            let next_ep = prev_ep.saturating_add(1);
            let lease = ClusterVmLease {
                vm_name: vm_name.to_string(),
                wg_vip: vip6.to_string(),
                owner_host_id: self.identity.host_id,
                owner_node: self.identity.node_name.clone(),
                owner_arch: std::env::consts::ARCH.to_string(),
                epoch: next_ep,
                fencing_token: prev_tok.saturating_add(1),
                lease_ttl_ms: 15_000,
                standby_shadow_node: shadow_node,
                latest_disk_root: None,
                workspace_id,
                persistent,
                unmodified: false,
                enable_gpu,
                vcpus,
                memory_bytes,
                active_vm_id_hex: Some(vm_id_hex.to_string()),
                workspace_manifest_cbor: Vec::new(),
            };
            let now_ms = BootTime::now().as_millis();
            leases.insert(vm_name.to_string(), (lease.clone(), now_ms));
            let vip_rec = VipMovedRecord {
                vm_name: vm_name.to_string(),
                wg_vip: vip6.to_string(),
                nat46_v4: nat46.to_string(),
                owner_host_id: self.identity.host_id,
                owner_node: self.identity.node_name.clone(),
                epoch: next_ep,
            };
            self.multipath.lock().await.apply_vip_moved(vip_rec.clone());
            self.ssh_proxy
                .register_vm_endpoint(vm_name, vip6, self.identity.host_id);
            (next_ep, lease, vip_rec)
        };
        let payload = ClusterLeaseSyncPayload {
            leases: vec![next_epoch.1],
            vips: vec![next_epoch.2],
        };
        if let Ok(enc) = minicbor::to_vec(&payload) {
            let peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
            let daemon = self.clone();
            tokio::spawn(async move {
                for peer in peers {
                    let _ = daemon
                        .call_peer_entry(&peer, PeerFrameOp::ClusterLeaseSync, enc.clone())
                        .await;
                }
            });
        }
    }

    async fn handle_live_mig_begin(&self, req: LiveMigBeginReq) -> FabricResult<LiveMigBeginResp> {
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
                .live_mig_staging
                .lock()
                .await
                .values()
                .any(|s| s.vm_name == req.vm_name);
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
            old_st.stop_notify.notify_waiters();
            if let Some(old_mig) = self.live_mig_staging.lock().await.remove(&old_st.mig_id) {
                let _ = self.ch_driver.quiesce(old_mig.dst_vm_id).await;
            }
        }
        let vm_id = self
            .ch_driver
            .claim_warm_vm(req.vcpus.max(1), req.memory_bytes.max(64 * 1024 * 1024))
            .await?;
        let dst_vm_id_hex = hex_encode(&vm_id);
        let slot_dir = self.ch_driver.slot_dir(vm_id).await?;
        let snap_dir = slot_dir.join("mig-snap");
        fs::create_dir_all(&snap_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir mig-snap: {e}")))?;
        let ws_dir = self
            .config
            .state_dir
            .join("workspaces")
            .join(if req.persistent {
                req.vm_name.clone()
            } else {
                dst_vm_id_hex.clone()
            });
        fs::create_dir_all(&ws_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir ws_dir: {e}")))?;

        let mut virtiofs_socks = Vec::new();
        if CloudHypervisorDriver::find_virtiofsd().is_some() {
            if let Ok(sock) = self.ch_driver.spawn_virtiofsd(vm_id, "workspace", &ws_dir).await {
                virtiofs_socks.push(sock);
            }
        }
        let vsock_socket = self.ch_driver.vsock_socket_path(vm_id).await?;
        #[cfg(unix)]
        let (fleet_socket, fleet_listener) = {
            let (fp, fl) = Self::bind_guest_fleet_listener(&vsock_socket)?;
            (fp, Some(fl))
        };
        #[cfg(not(unix))]
        let (fleet_socket, fleet_listener): (PathBuf, Option<()>) =
            (PathBuf::new(), None);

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

        let bridge = std::env::var("FABRIC_NET_BRIDGE")
            .unwrap_or_else(|_| crate::net::FABRIC_BRIDGE_DEFAULT.to_string());
        let net_taps = match self.ch_driver.attach_bridge_tap(vm_id, &bridge).await {
            Ok(Some(pair)) => vec![pair],
            Ok(None) => Vec::new(),
            Err(e) => {
                eprintln!("fabricd: bridge tap skipped on {bridge}: {e}");
                Vec::new()
            }
        };

        // Pre-spawn idle cloud-hypervisor waiting for fast vm.restore (< 250 ms).
        let _ = self.ch_driver.spawn_waiting_ch(vm_id, false).await?;
        let serial_log = slot_dir.join("serial.log");

        self.live_mig_staging.lock().await.insert(
            req.mig_id.clone(),
            LiveMigStaging {
                dst_vm_id: vm_id,
                dst_vm_id_hex: dst_vm_id_hex.clone(),
                vm_name: req.vm_name.clone(),
                vcpus: req.vcpus.max(1),
                memory_bytes: req.memory_bytes.max(64 * 1024 * 1024),
                disk_size: req.disk_size,
                workspace_id: req.workspace_id,
                persistent: req.persistent,
                enable_gpu: req.enable_gpu,
                snap_dir,
                disk_path,
                workspace_dir: ws_dir,
                virtiofs_socks,
                net_taps,
                vsock_socket,
                fleet_socket,
                fleet_listener,
                serial_log,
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
                    t_max_shadow_ms: SHADOW_T_MAX_MS,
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
                    stop_notify: Arc::new(Notify::new()),
                    cancelled: Arc::new(AtomicBool::new(false)),
                    epoch_in_flight: Arc::new(AsyncMutex::new(())),
                },
            );
            self.spawn_shadow_watcher(req.vm_name);
        }
        Ok(LiveMigBeginResp {
            dst_vm_id_hex,
            existing_disk_hashes,
        })
    }

    async fn handle_live_mig_ram_pages(&self, req: LiveMigRamPagesReq) -> FabricResult<()> {
        let (ram_path, mem_bytes, disk_path_opt, disk_size) = {
            let guard = self.live_mig_staging.lock().await;
            let st = guard
                .get(&req.mig_id)
                .ok_or_else(|| FabricError::NotFound("unknown live migration id".into()))?;
            (
                st.snap_dir.join("memory-ranges"),
                st.memory_bytes,
                st.disk_path.clone(),
                st.disk_size,
            )
        };
        let pages = req.pages;
        let disk_blocks = req.disk_blocks.unwrap_or_default();
        tokio::task::spawn_blocking(move || -> FabricResult<()> {
            if !pages.is_empty() {
                apply_ram_pages_to_file(&ram_path, mem_bytes, &pages)?;
            }
            if !disk_blocks.is_empty() {
                if let Some(ref dp) = disk_path_opt {
                    apply_disk_blocks_1mb(dp, disk_size, &disk_blocks)?;
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join apply_ram_pages: {e}")))??;
        Ok(())
    }

    async fn finalize_restored_kvm_vm(
        &self,
        st: LiveMigStaging,
        resume: bool,
    ) -> FabricResult<(DaemonVmInfo, u64)> {
        let t0 = Instant::now();
        let disk_paths: Vec<PathBuf> = st.disk_path.iter().cloned().collect();
        self.ch_driver
            .restore_from_snapshot(
                st.dst_vm_id,
                &st.snap_dir,
                &st.vsock_socket,
                &st.serial_log,
                &disk_paths,
                &st.virtiofs_socks,
                &st.net_taps,
                resume,
            )
            .await?;
        let restore_ms = t0.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

        let fleet_shutdown = Arc::new(Notify::new());
        let last_local_ws_hash = compute_local_ws_hash(&st.workspace_dir, owner_store(true)).ok();
        let (vip6, _) = derive_vm_vip(self.identity.fabric_id, &st.vm_name);
        let info = DaemonVmInfo {
            vm_id_hex: st.dst_vm_id_hex.clone(),
            runtime_id: "core.kvm".to_string(),
            state: "Running (KVM-Interactive)".to_string(),
            vcpus: st.vcpus,
            memory_bytes: st.memory_bytes,
            started_at_boot_ms: BootTime::now().as_millis(),
            last_snapshot_root: None,
            owner_node: Some(self.identity.node_name.clone()),
            workspace_id: st.workspace_id.clone(),
            vm_name: Some(st.vm_name.clone()),
            rootfs_image: st.disk_path.as_ref().map(|p| p.display().to_string()),
            persistent: Some(st.persistent),
            unmodified: Some(false),
            enable_gpu: Some(st.enable_gpu),
            wg_vip: Some(vip6.to_string()),
            standby_shadow: None,
            durable_disk_root_hex: None,
            guest_ip: None,
        };
        self.vms.lock().await.insert(
            st.dst_vm_id_hex.clone(),
            TrackedDaemonVm {
                vm_id: st.dst_vm_id,
                info: info.clone(),
                live_ch: true,
                live_core_vmm_sock: None,
                core_vmm_net_socket: None,
                core_vmm_cmdline: None,
                vz_outcome: None,
                live_vz: None,
                vsock_socket: Some(st.vsock_socket),
                fleet_socket: Some(st.fleet_socket),
                fleet_shutdown: Some(Arc::clone(&fleet_shutdown)),
                workspace_dir: Some(st.workspace_dir.clone()),
                ephemeral_rootfs: None,
                interactive: true,
                last_synced_ws_root: Arc::new(AsyncMutex::new(None)),
                last_local_ws_hash: Arc::new(AsyncMutex::new(last_local_ws_hash)),
            },
        );
        #[cfg(unix)]
        if let Some(listener) = st.fleet_listener {
            self.spawn_guest_fleet_proxy(
                st.dst_vm_id_hex.clone(),
                listener,
                Arc::clone(&fleet_shutdown),
            );
        }
        self.watch_workspace(&st.dst_vm_id_hex).await;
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

    async fn handle_live_mig_cutover(&self, req: LiveMigCutoverReq) -> FabricResult<LiveMigCutoverResp> {
        let st = self
            .live_mig_staging
            .lock()
            .await
            .remove(&req.mig_id)
            .ok_or_else(|| FabricError::NotFound("unknown live migration id".into()))?;
        let ram_path = st.snap_dir.join("memory-ranges");
        let mem_bytes = st.memory_bytes;
        let final_pages = req.final_ram_pages;
        let disk_path_opt = st.disk_path.clone();
        let disk_size = st.disk_size;
        let disk_blocks = req.dirty_disk_blocks;
        tokio::task::spawn_blocking(move || -> FabricResult<()> {
            apply_ram_pages_to_file(&ram_path, mem_bytes, &final_pages)?;
            if let Some(ref dp) = disk_path_opt {
                apply_disk_blocks_1mb(dp, disk_size, &disk_blocks)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join cutover apply: {e}")))??;

        write_atomic_local(&st.snap_dir.join("config.json"), &req.config_json)?;
        write_atomic_local(&st.snap_dir.join("state.json"), &req.state_json)?;
        if let Some(ref ws) = req.workspace_manifest {
            let _ = self.hydrate_workspace_dir(&st.workspace_dir, owner_store(true), ws).await;
        }
        let (mut info, restore_ms) = self.finalize_restored_kvm_vm(st, true).await?;
        info.last_snapshot_root = Some(req.checkpoint_digest);
        if let Some(v) = self.vms.lock().await.get_mut(&info.vm_id_hex) {
            v.info.last_snapshot_root = info.last_snapshot_root;
        }
        Ok(LiveMigCutoverResp {
            new_vm_id_hex: info.vm_id_hex,
            restore_ms,
        })
    }

    /// Write the files of `manifest` into the workspace at `dir`, whose owners are in `owners`.
    pub(crate) async fn hydrate_workspace_dir(
        &self,
        dir: &Path,
        owners: OwnerStore,
        manifest: &WorkspaceBundleManifest,
    ) -> FabricResult<()> {
        let mut state = WorkspaceState::default();
        self.fetch_workspace(manifest).await?.write(dir, owners, None, &mut state)?;
        Ok(())
    }

    /// Execute planned `core.kvm` live pre-copy RAM migration with zero-drop VIP/SSH handoff.
    pub(crate) async fn vm_migrate_live_kvm(
        &self,
        src_vm_id_hex: &str,
        dst_peer: &PeerEntry,
    ) -> FabricResult<DaemonControlResp> {
        let mut swap = SwapHandover::new(dst_peer, src_vm_id_hex);
        let moved = self.vm_migrate_live_kvm_with_swap(src_vm_id_hex, dst_peer, &mut swap).await;
        if moved.is_err() {
            self.abort_swap_handover(swap).await;
        }
        moved
    }

    async fn vm_migrate_live_kvm_with_swap(
        &self,
        src_vm_id_hex: &str,
        dst_peer: &PeerEntry,
        swap: &mut SwapHandover,
    ) -> FabricResult<DaemonControlResp> {
        let (src_vm_id, src_info, disk_path_opt) = {
            let guard = self.vms.lock().await;
            let tracked = guard
                .get(src_vm_id_hex)
                .ok_or_else(|| FabricError::NotFound(format!("vm {src_vm_id_hex} not found")))?;
            if !tracked.live_ch {
                return Err(FabricError::Unsupported("source VM is not core.kvm".into()));
            }
            (
                tracked.vm_id,
                tracked.info.clone(),
                tracked.info.rootfs_image.as_ref().map(PathBuf::from),
            )
        };
        let vm_name = src_info
            .vm_name
            .clone()
            .unwrap_or_else(|| src_vm_id_hex.to_string());
        let _mig_guard = self.claim_processors(src_vm_id).await?;
        self.disarm_active_shadow_session(&vm_name, "planned-migration")
            .await;
        let disk_size = disk_path_opt
            .as_deref()
            .and_then(|p| fs::metadata(p).ok())
            .map_or(0, |m| m.len());
        let mig_id = format!(
            "mig-{}-{}",
            vm_name,
            BootTime::now().as_millis()
        );
        let begin_req = LiveMigBeginReq {
            mig_id: mig_id.clone(),
            vm_name: vm_name.clone(),
            vcpus: src_info.vcpus,
            memory_bytes: src_info.memory_bytes,
            disk_size,
            workspace_id: src_info.workspace_id.clone(),
            persistent: src_info.persistent.unwrap_or(false),
            enable_gpu: src_info.enable_gpu.unwrap_or(false),
            for_shadow: false,
            shadow_peer_node: None,
        };
        let begin_resp_env = self
            .call_peer_entry(
                dst_peer,
                PeerFrameOp::LiveMigBegin,
                minicbor::to_vec(&begin_req)
                    .map_err(|e| FabricError::InvalidState(format!("encode LiveMigBegin: {e}")))?,
            )
            .await?;
        let begin_resp: LiveMigBeginResp = minicbor::decode(&begin_resp_env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode LiveMigBeginResp: {e}")))?;
        swap.staged(&mig_id, &begin_resp.dst_vm_id_hex);

        let mut prev_ram_hashes: Vec<Option<[u8; 32]>> = Vec::new();
        let mut precopy_rounds = 0u32;
        let mut dirty_pages_transferred = 0u64;

        // Zero-pause pre-copy rounds 1..=4 over /proc/<ch_pid>/fd/<memfd>.
        if let Ok(Some(pid)) = self.ch_driver.child_pid(src_vm_id).await {
            if let Ok(memfd_path) = CloudHypervisorDriver::find_guest_ram_memfd(pid) {
                for round in 1..=4u32 {
                    let mp = memfd_path.clone();
                    let mut ph = std::mem::take(&mut prev_ram_hashes);
                    let (pages, ph_back) = tokio::task::spawn_blocking(move || {
                        let res = scan_ram_dirty_pages(&mp, &mut ph, round == 1);
                        res.map(|d| (d, ph))
                    })
                    .await
                    .map_err(|e| FabricError::Transport(format!("join precopy scan: {e}")))??;
                    prev_ram_hashes = ph_back;
                    precopy_rounds = round;
                    let total_dirty = pages.len();
                    for chunk in pages.chunks(RAM_PAGES_PER_BATCH) {
                        let frame = LiveMigRamPagesReq {
                            mig_id: mig_id.clone(),
                            round,
                            pages: chunk.to_vec(),
                            disk_blocks: None,
                        };
                        self.call_peer_entry(
                            dst_peer,
                            PeerFrameOp::LiveMigRamPages,
                            minicbor::to_vec(&frame).map_err(|e| {
                                FabricError::InvalidState(format!("encode LiveMigRamPages: {e}"))
                            })?,
                        )
                        .await?;
                        dirty_pages_transferred =
                            dirty_pages_transferred.saturating_add(chunk.len() as u64);
                    }
                    if total_dirty <= 128 && round >= 2 {
                        break;
                    }
                }
            }
        }

        self.precopy_swap(swap).await?;

        // Best-effort guest filesystem quiesce before final pause/snapshot.
        #[cfg(unix)]
        {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                self.send_guest_agent_rpc(src_vm_id_hex, &GuestAgentReq::FsQuiesce),
            )
            .await;
        }

        let t_pause = Instant::now();
        let snap_dir = self.ch_driver.slot_dir(src_vm_id).await?.join("mig-final");
        self.ch_driver
            .pause_and_snapshot(src_vm_id, &snap_dir, false)
            .await?;
        let pause_ms = t_pause.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

        let cut_res: FabricResult<(LiveMigCutoverResp, Option<WorkspaceBundleManifest>)> = async {
            self.finish_swap_handover(swap).await?;
            let final_ram_path = snap_dir.join("memory-ranges");
            let mut ph_final = prev_ram_hashes;
            let final_pages = tokio::task::spawn_blocking(move || {
                scan_ram_dirty_pages(&final_ram_path, &mut ph_final, true)
            })
            .await
            .map_err(|e| FabricError::Transport(format!("join final ram scan: {e}")))??;

            let mut prev_disk_hashes = begin_resp.existing_disk_hashes;
            let dirty_disk_blocks = if let Some(ref dp) = disk_path_opt {
                let dp_clone = dp.clone();
                tokio::task::spawn_blocking(move || {
                    read_dirty_disk_blocks_1mb(&dp_clone, &mut prev_disk_hashes)
                })
                .await
                .map_err(|e| FabricError::Transport(format!("join disk diff: {e}")))??
            } else {
                Vec::new()
            };

            let config_json = fs::read(snap_dir.join("config.json"))
                .map_err(|e| FabricError::Transport(format!("read config.json: {e}")))?;
            let state_json = fs::read(snap_dir.join("state.json"))
                .map_err(|e| FabricError::Transport(format!("read state.json: {e}")))?;
            let manifest = self.pack_local_workspace(src_vm_id_hex).await.ok();
            if let Some(ref m) = manifest {
                for entry in &m.files {
                    // Only saves the peer the fetch: it asks the cluster for what it lacks.
                    let _ = self.replicate_object_to_peer(dst_peer, entry.digest).await;
                }
            }
            let mut ckpt_hasher = blake3::Hasher::new();
            ckpt_hasher.update(&config_json);
            ckpt_hasher.update(&state_json);
            let checkpoint_digest = Digest32(*ckpt_hasher.finalize().as_bytes());

            // Stream overflow final RAM pages in batches so cutover frame stays well below 16 MiB.
            let mut send_final = final_pages;
            if send_final.len() > RAM_PAGES_PER_BATCH {
                let tail = send_final.split_off(RAM_PAGES_PER_BATCH);
                for chunk in tail.chunks(RAM_PAGES_PER_BATCH) {
                    let frame = LiveMigRamPagesReq {
                        mig_id: mig_id.clone(),
                        round: precopy_rounds.saturating_add(1),
                        pages: chunk.to_vec(),
                        disk_blocks: None,
                    };
                    self.call_peer_entry(
                        dst_peer,
                        PeerFrameOp::LiveMigRamPages,
                        minicbor::to_vec(&frame).map_err(|e| {
                            FabricError::InvalidState(format!("encode tail RAM pages: {e}"))
                        })?,
                    )
                    .await?;
                    dirty_pages_transferred =
                        dirty_pages_transferred.saturating_add(chunk.len() as u64);
                }
            }
            dirty_pages_transferred =
                dirty_pages_transferred.saturating_add(send_final.len() as u64);

            // Stream dirty 1 MiB disk blocks in chunks of 4 before cutover (< 16 MiB frame limit).
            for chunk in dirty_disk_blocks.chunks(4) {
                let frame = LiveMigRamPagesReq {
                    mig_id: mig_id.clone(),
                    round: precopy_rounds.saturating_add(2),
                    pages: Vec::new(),
                    disk_blocks: Some(chunk.to_vec()),
                };
                self.call_peer_entry(
                    dst_peer,
                    PeerFrameOp::LiveMigRamPages,
                    minicbor::to_vec(&frame).map_err(|e| {
                        FabricError::InvalidState(format!("encode dirty disk blocks: {e}"))
                    })?,
                )
                .await?;
            }

            let cutover_req = LiveMigCutoverReq {
                mig_id,
                final_ram_pages: send_final,
                dirty_disk_blocks: Vec::new(),
                config_json,
                state_json,
                workspace_manifest: manifest.clone(),
                checkpoint_digest,
            };
            let cut_env = self
                .call_peer_entry(
                    dst_peer,
                    PeerFrameOp::LiveMigCutover,
                    minicbor::to_vec(&cutover_req).map_err(|e| {
                        FabricError::InvalidState(format!("encode LiveMigCutover: {e}"))
                    })?,
                )
                .await?;
            let cut_resp: LiveMigCutoverResp = minicbor::decode(&cut_env.payload)
                .map_err(|e| FabricError::InvalidState(format!("decode LiveMigCutoverResp: {e}")))?;
            Ok((cut_resp, manifest))
        }
        .await;
        let (cut_resp, manifest) = match cut_res {
            Ok(v) => v,
            Err(e) => {
                if let Ok(c) = self.ch_driver.api_client(src_vm_id).await {
                    let _ = c.vm_resume().await;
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
        let (vip6, nat46) = derive_vm_vip(self.identity.fabric_id, &vm_name);
        self.multipath.lock().await.apply_vip_moved(VipMovedRecord {
            vm_name: vm_name.clone(),
            wg_vip: vip6.to_string(),
            nat46_v4: nat46.to_string(),
            owner_host_id: dst_peer.meta.host_id,
            owner_node: dst_peer.meta.node_name.clone(),
            epoch: BootTime::now().as_millis(),
        });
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

    async fn handle_shadow_epoch_push(&self, req: ShadowEpochPushReq) -> FabricResult<ShadowEpochAckResp> {
        let now_ms = BootTime::now().as_millis();
        let (mig_id, ram_pages, disk_blocks) = {
            let mut guard = self.shadow_sessions.lock().await;
            let st = guard
                .get_mut(&req.vm_name)
                .ok_or_else(|| FabricError::NotFound(format!("no shadow session for '{}'", req.vm_name)))?;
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
                return Ok(ShadowEpochAckResp {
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

        let (snap_dir, mem_bytes, disk_path_opt, disk_size, ws_dir) = {
            let guard = self.live_mig_staging.lock().await;
            let st = guard
                .get(&mig_id)
                .ok_or_else(|| FabricError::NotFound("shadow staging missing".into()))?;
            (
                st.snap_dir.clone(),
                st.memory_bytes,
                st.disk_path.clone(),
                st.disk_size,
                st.workspace_dir.clone(),
            )
        };

        let ram_path = snap_dir.join("memory-ranges");
        tokio::task::spawn_blocking(move || -> FabricResult<()> {
            apply_ram_pages_to_file(&ram_path, mem_bytes, &ram_pages)?;
            if let Some(ref dp) = disk_path_opt {
                apply_disk_blocks_1mb(dp, disk_size, &disk_blocks)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join shadow apply: {e}")))??;

        if let Some(cfg) = req.config_json {
            write_atomic_local(&snap_dir.join("config.json"), &cfg)?;
        }
        if let Some(stj) = req.state_json {
            write_atomic_local(&snap_dir.join("state.json"), &stj)?;
        }
        if let Some(ref ws) = req.workspace_manifest {
            let _ = self.hydrate_workspace_dir(&ws_dir, owner_store(true), ws).await;
        }
        if let Some(st) = self.shadow_sessions.lock().await.get_mut(&req.vm_name) {
            st.committed_epoch = req.epoch;
            st.last_ack_boot_ms = BootTime::now().as_millis();
            st.last_primary_contact_ms = st.last_ack_boot_ms;
        }
        Ok(ShadowEpochAckResp {
            epoch: req.epoch,
            committed: true,
        })
    }

    pub(crate) async fn handle_witness_lease_vote(&self, req: WitnessVoteReq) -> WitnessVoteResp {
        let now_ms = BootTime::now().as_millis();
        match req {
            WitnessVoteReq::Heartbeat {
                vm_name,
                owner_host_id,
                epoch,
                fencing_token,
                ..
            } => {
                let resp = {
                    let mut leases = self.witness_leases.lock().await;
                    let entry = leases.entry(vm_name.clone()).or_insert(WitnessLeaseRecord {
                        owner_host_id,
                        epoch,
                        fencing_token,
                        last_heartbeat_ms: now_ms,
                        promoted_to: None,
                    });
                    if fencing_token >= entry.fencing_token {
                        entry.owner_host_id = owner_host_id;
                        entry.epoch = epoch;
                        entry.fencing_token = fencing_token;
                        entry.last_heartbeat_ms = now_ms;
                        entry.promoted_to = None;
                    }
                    WitnessVoteResp {
                        granted: true,
                        fencing_token: entry.fencing_token,
                        reason: "heartbeat-recorded".into(),
                    }
                };
                if let Some(st) = self.shadow_sessions.lock().await.get_mut(&vm_name) {
                    if st.role == "shadow" {
                        st.last_primary_contact_ms = now_ms;
                    }
                }
                resp
            }
            WitnessVoteReq::RequestPromote {
                vm_name,
                candidate_host_id,
                proposed_fence,
                ..
            } => {
                let mut leases = self.witness_leases.lock().await;
                let entry = leases.entry(vm_name.clone()).or_insert(WitnessLeaseRecord {
                    owner_host_id: candidate_host_id,
                    epoch: 0,
                    fencing_token: 0,
                    last_heartbeat_ms: 0,
                    promoted_to: None,
                });
                if entry.promoted_to == Some(candidate_host_id) {
                    return WitnessVoteResp {
                        granted: true,
                        fencing_token: entry.fencing_token,
                        reason: "already-promoted-to-candidate".into(),
                    };
                }
                let silence_ms = now_ms.saturating_sub(entry.last_heartbeat_ms);
                if entry.owner_host_id != candidate_host_id && silence_ms < WITNESS_STALE_PRIMARY_MS {
                    return WitnessVoteResp {
                        granted: false,
                        fencing_token: entry.fencing_token,
                        reason: format!("primary still active (silence={silence_ms}ms)"),
                    };
                }
                let tok = proposed_fence.max(entry.fencing_token.saturating_add(1));
                entry.owner_host_id = candidate_host_id;
                entry.fencing_token = tok;
                entry.last_heartbeat_ms = now_ms;
                entry.promoted_to = Some(candidate_host_id);
                eprintln!(
                    "fabricd: witness granted promote for '{vm_name}' (silence={silence_ms}ms)"
                );
                WitnessVoteResp {
                    granted: true,
                    fencing_token: tok,
                    reason: format!("fenced-old-primary (silence={silence_ms}ms)"),
                }
            }
            WitnessVoteReq::RequestDegrade {
                vm_name,
                owner_host_id,
                ..
            } => {
                let owner_matches = {
                    let mut leases = self.witness_leases.lock().await;
                    let matches = match leases.get(&vm_name) {
                        Some(entry) => {
                            owner_host_id == HostId([0; 32]) || entry.owner_host_id == owner_host_id
                        }
                        None => true,
                    };
                    if matches {
                        leases.remove(&vm_name);
                    }
                    matches
                };
                if !owner_matches {
                    return WitnessVoteResp {
                        granted: false,
                        fencing_token: 0,
                        reason: "degrade ignored: requester is not current witness owner".into(),
                    };
                }
                let requester_node = if owner_host_id == self.identity.host_id {
                    Some(self.identity.node_name.clone())
                } else {
                    self.peers
                        .lock()
                        .await
                        .values()
                        .find(|p| p.meta.host_id == owner_host_id)
                        .map(|p| p.meta.node_name.clone())
                };
                let removed = {
                    let mut sessions = self.shadow_sessions.lock().await;
                    let should_remove = sessions.get(&vm_name).is_some_and(|st| {
                        st.role == "shadow"
                            && !st.promoted
                            && (st.primary_node.is_empty()
                                || owner_host_id == HostId([0; 32])
                                || requester_node.as_deref() == Some(st.primary_node.as_str()))
                    });
                    if should_remove {
                        sessions.remove(&vm_name)
                    } else {
                        None
                    }
                };
                if let Some(st) = removed {
                    st.cancelled.store(true, Ordering::SeqCst);
                    st.stop_notify.notify_waiters();
                    if let Some(cst) = self.core_vmm_mig_staging.lock().await.remove(&st.mig_id) {
                        self.cleanup_core_vmm_staging_entry(cst).await;
                    }
                    if let Some(lst) = self.live_mig_staging.lock().await.remove(&st.mig_id) {
                        let _ = self.ch_driver.quiesce(lst.dst_vm_id).await;
                    }
                }
                WitnessVoteResp {
                    granted: true,
                    fencing_token: 0,
                    reason: "degrade-acknowledged".into(),
                }
            }
        }
    }

    pub(crate) fn spawn_shadow_watcher(&self, vm_name: String) {
        let daemon = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let (stop, need_promote, silent, witness_nodes, fence, t_max, committed_epoch, last_contact) = {
                    let guard = daemon.shadow_sessions.lock().await;
                    let Some(st) = guard.get(&vm_name) else {
                        return;
                    };
                    if st.role != "shadow"
                        || st.promoted
                        || st.degraded_reason.is_some()
                        || st.cancelled.load(Ordering::SeqCst)
                    {
                        return;
                    }
                    let now = BootTime::now().as_millis();
                    let silent = now.saturating_sub(st.last_primary_contact_ms);
                    (
                        Arc::clone(&st.stop_notify),
                        st.committed_epoch >= 1 && silent >= SHADOW_SILENT_DETECT_MS,
                        silent,
                        st.witness_nodes.clone(),
                        st.fencing_token.saturating_add(1),
                        st.t_max_shadow_ms,
                        st.committed_epoch,
                        st.last_primary_contact_ms,
                    )
                };
                if !need_promote {
                    let _ = stop;
                    continue;
                }
                // Gather quorum votes from `< 2 ms` LAN witness nodes (shadow holds 1 vote).
                let mut votes = 1u32;
                let mut vote_details = Vec::new();
                let req = WitnessVoteReq::RequestPromote {
                    vm_name: vm_name.clone(),
                    candidate_host_id: daemon.identity.host_id,
                    proposed_fence: fence,
                    t_max_shadow_ms: t_max,
                };
                if let Ok(enc) = minicbor::to_vec(&req) {
                    for wn in &witness_nodes {
                        if let Ok(peer) = daemon.resolve_target_peer(wn).await {
                            match daemon
                                .call_peer_entry(&peer, PeerFrameOp::WitnessLeaseVote, enc.clone())
                                .await
                            {
                                Ok(env) => {
                                    if let Ok(v) = minicbor::decode::<WitnessVoteResp>(&env.payload) {
                                        if v.granted {
                                            votes = votes.saturating_add(1);
                                        }
                                        vote_details.push(format!(
                                            "{wn}:granted={}({})",
                                            v.granted, v.reason
                                        ));
                                    }
                                }
                                Err(e) => vote_details.push(format!("{wn}:err={e}")),
                            }
                        }
                    }
                }
                if votes >= 2 {
                    eprintln!(
                        "fabricd: shadow watcher promoting '{vm_name}' at epoch={committed_epoch} silent={silent}ms votes={votes} details=[{}]",
                        vote_details.join(", ")
                    );
                    let _ = daemon.promote_shadow_vm_live(&vm_name, Some(last_contact)).await;
                    return;
                }
            }
        });
    }

    pub(crate) async fn promote_shadow_vm_live(
        &self,
        vm_name: &str,
        fail_ref_boot_ms: Option<u64>,
    ) -> FabricResult<ShadowLiveStatus> {
        let t_start = BootTime::now().as_millis();
        if self
            .vms
            .lock()
            .await
            .values()
            .any(|v| v.info.vm_name.as_deref() == Some(vm_name))
        {
            if let Some(st) = self.shadow_sessions.lock().await.remove(vm_name) {
                st.cancelled.store(true, Ordering::SeqCst);
                st.stop_notify.notify_waiters();
                if let Some(cst) = self.core_vmm_mig_staging.lock().await.remove(&st.mig_id) {
                    self.cleanup_core_vmm_staging_entry(cst).await;
                }
                if let Some(lst) = self.live_mig_staging.lock().await.remove(&st.mig_id) {
                    let _ = self.ch_driver.quiesce(lst.dst_vm_id).await;
                }
            }
            return Err(FabricError::InvalidState(format!(
                "vm '{vm_name}' already running locally; refusing duplicate shadow promotion"
            )));
        }
        let mig_id = {
            let mut guard = self.shadow_sessions.lock().await;
            let st = guard
                .get_mut(vm_name)
                .ok_or_else(|| FabricError::NotFound(format!("no shadow session for '{vm_name}'")))?;
            if st.promoted {
                return Ok(st.to_status());
            }
            st.promoted = true;
            st.cancelled.store(true, Ordering::SeqCst);
            st.role = "promoting".to_string();
            st.mig_id.clone()
        };
        let core_vmm_staging = self.core_vmm_mig_staging.lock().await.remove(&mig_id);
        let (_info, restore_ms) = if let Some(cst) = core_vmm_staging {
            match self.finalize_restored_core_vmm(cst, true).await {
                Ok(v) => v,
                Err(e) => {
                    if let Some(st) = self.shadow_sessions.lock().await.get_mut(vm_name) {
                        st.promoted = false;
                        st.role = "shadow".to_string();
                    }
                    return Err(e);
                }
            }
        } else {
            let staging = match self.live_mig_staging.lock().await.remove(&mig_id) {
                Some(s) => s,
                None => {
                    if let Some(st) = self.shadow_sessions.lock().await.get_mut(vm_name) {
                        st.promoted = false;
                        st.role = "shadow".to_string();
                    }
                    return Err(FabricError::NotFound("shadow staging already consumed".into()));
                }
            };
            match self.finalize_restored_kvm_vm(staging, true).await {
                Ok(v) => v,
                Err(e) => {
                    if let Some(st) = self.shadow_sessions.lock().await.get_mut(vm_name) {
                        st.promoted = false;
                        st.role = "shadow".to_string();
                    }
                    return Err(e);
                }
            }
        };
        let now_ms = BootTime::now().as_millis();
        let rto_ms = fail_ref_boot_ms
            .map(|r| now_ms.saturating_sub(r))
            .unwrap_or(now_ms.saturating_sub(t_start).max(restore_ms));

        let mut guard = self.shadow_sessions.lock().await;
        if let Some(st) = guard.get_mut(vm_name) {
            st.role = "promoted".to_string();
            st.promoted = true;
            st.rto_ms = Some(rto_ms);
            st.stop_notify.notify_waiters();
            return Ok(st.to_status());
        }
        Err(FabricError::NotFound("shadow session disappeared".into()))
    }

    /// Enable opt-in non-CVM `ha_mode = shadow_live` 1-to-1 Active/Shadow replication.
    pub(crate) async fn vm_shadow_enable(
        &self,
        vm_name: &str,
        shadow_peer_name: &str,
        epoch_ms: u64,
        writable_layer2: bool,
        bmc_pdu_fence: bool,
    ) -> FabricResult<ShadowLiveStatus> {
        let (src_vm_id_hex, src_vm_id, src_info, disk_path_opt, is_core_vmm) = {
            let guard = self.vms.lock().await;
            let tracked = guard
                .values()
                .find(|v| v.info.vm_name.as_deref() == Some(vm_name) || v.info.vm_id_hex == vm_name)
                .ok_or_else(|| FabricError::NotFound(format!("local VM '{vm_name}' not found")))?;
            if tracked.live_core_vmm_sock.is_some() {
                (
                    tracked.info.vm_id_hex.clone(),
                    tracked.vm_id,
                    tracked.info.clone(),
                    tracked.info.rootfs_image.as_ref().map(PathBuf::from),
                    true,
                )
            } else if tracked.live_ch {
                (
                    tracked.info.vm_id_hex.clone(),
                    tracked.vm_id,
                    tracked.info.clone(),
                    tracked.info.rootfs_image.as_ref().map(PathBuf::from),
                    false,
                )
            } else {
                return Err(FabricError::Unsupported(
                    "shadow_live requires a running core.vmm or core.kvm VM".into(),
                ));
            }
        };
        if is_core_vmm {
            return self
                .vm_shadow_enable_core_vmm(
                    vm_name,
                    shadow_peer_name,
                    epoch_ms,
                    writable_layer2,
                    bmc_pdu_fence,
                )
                .await;
        }
        let canonical_name = src_info
            .vm_name
            .clone()
            .unwrap_or_else(|| src_vm_id_hex.clone());
        if self.is_vm_migrating(&canonical_name) {
            return Err(FabricError::InvalidState(format!(
                "vm '{canonical_name}' is migrating; deferring shadow_live"
            )));
        }
        self.usage.refuse_throttled(src_vm_id)?;
        self.disarm_active_shadow_session(&canonical_name, "shadow-restart")
            .await;
        self.ensure_no_swap(&src_vm_id_hex).await?;
        let shadow_peer = self.resolve_target_peer(shadow_peer_name).await?;
        let (shadow_tier, _shadow_addr, shadow_rtt_us) = self
            .probe_best_direct_rtt_us(&shadow_peer)
            .await
            .ok_or_else(|| {
                FabricError::Transport(format!("shadow peer '{shadow_peer_name}' unreachable"))
            })?;

        let all_peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        let mut lan_witnesses = Vec::new();
        let mut max_witness_rtt_us = shadow_rtt_us;
        for p in &all_peers {
            if p.meta.host_id == shadow_peer.meta.host_id {
                continue;
            }
            if let Some((tier, _addr, rtt)) = self.probe_best_direct_rtt_us(p).await {
                if matches!(tier, UnderlayTier::DirectLan | UnderlayTier::DirectThunderbolt)
                    && rtt < MAX_SHADOW_RTT_US
                {
                    max_witness_rtt_us = max_witness_rtt_us.max(rtt);
                    lan_witnesses.push(p.meta.node_name.clone());
                }
            }
        }
        let lan_domains = (2 + lan_witnesses.len()) as u32;
        let policy = ShadowLivePolicy {
            confidential: false,
            underlay_tier: shadow_tier,
            rtt_us: shadow_rtt_us,
            bmc_pdu_fence,
            lan_witness_domains: lan_domains,
            max_witness_rtt_us,
            t_max_shadow_ms: SHADOW_T_MAX_MS.min(MAX_SHADOW_LEASE_MS),
            lan_storage_domains: lan_domains,
            writable_layer2,
        };
        let admission = evaluate_shadow_live_admission(&policy);
        if !admission.admitted {
            return Err(FabricError::Denied(admission.reason));
        }

        let disk_size = disk_path_opt
            .as_deref()
            .and_then(|p| fs::metadata(p).ok())
            .map_or(0, |m| m.len());
        let mig_id = format!("shadow-{canonical_name}-{}", BootTime::now().as_millis());
        let begin_req = LiveMigBeginReq {
            mig_id: mig_id.clone(),
            vm_name: canonical_name.clone(),
            vcpus: src_info.vcpus,
            memory_bytes: src_info.memory_bytes,
            disk_size,
            workspace_id: src_info.workspace_id.clone(),
            persistent: src_info.persistent.unwrap_or(false),
            enable_gpu: src_info.enable_gpu.unwrap_or(false),
            for_shadow: true,
            shadow_peer_node: Some(self.identity.node_name.clone()),
        };
        let begin_env = self
            .call_peer_entry(
                &shadow_peer,
                PeerFrameOp::LiveMigBegin,
                minicbor::to_vec(&begin_req)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow begin: {e}")))?,
            )
            .await?;
        let begin_resp: LiveMigBeginResp = minicbor::decode(&begin_env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode shadow begin resp: {e}")))?;

        let stop_notify = Arc::new(Notify::new());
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
                rtt_us: shadow_rtt_us,
                t_max_shadow_ms: policy.t_max_shadow_ms,
                witness_quorum_ok: true,
                lan_storage_domains: lan_domains,
                writable_layer2,
                local_exdev_scratch_disabled: true,
                epoch_buffer: ShadowEpochBuffer::new(0),
                degraded_reason: None,
                promoted: false,
                rto_ms: None,
                witness_nodes: lan_witnesses.clone(),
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

        // Spawn lightweight heartbeat task BEFORE epoch 1 snapshot so shadow & witnesses stay fresh immediately.
        let hb_daemon = self.clone();
        let hb_name = canonical_name.clone();
        let hb_mig_id = mig_id.clone();
        let hb_witnesses = lan_witnesses.clone();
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
                    let Some(st) = guard.get(&hb_name) else { break; };
                    if st.mig_id != hb_mig_id || st.role != "active" || st.degraded_reason.is_some() { break; }
                    (st.committed_epoch, st.fencing_token)
                };
                let hb = WitnessVoteReq::Heartbeat {
                    vm_name: hb_name.clone(),
                    owner_host_id: hb_daemon.identity.host_id,
                    owner_node: hb_daemon.identity.node_name.clone(),
                    epoch: ep,
                    fencing_token: tok,
                    t_max_shadow_ms: SHADOW_T_MAX_MS,
                };
                if let Ok(enc) = minicbor::to_vec(&hb) {
                    let d_s = hb_daemon.clone();
                    let p_s = hb_shadow.clone();
                    let e_s = enc.clone();
                    tokio::spawn(async move {
                        if let Err(e) = d_s.call_peer_entry(&p_s, PeerFrameOp::WitnessLeaseVote, e_s).await {
                            eprintln!("fabricd: shadow heartbeat to {} failed: {e}", p_s.meta.node_name);
                        }
                    });
                    for wn in &hb_witnesses {
                        if let Ok(p) = hb_daemon.resolve_target_peer(wn).await {
                            let d_w = hb_daemon.clone();
                            let e_w = enc.clone();
                            tokio::spawn(async move {
                                if let Err(e) = d_w.call_peer_entry(&p, PeerFrameOp::WitnessLeaseVote, e_w).await {
                                    eprintln!("fabricd: shadow heartbeat to {} failed: {e}", p.meta.node_name);
                                }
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

        // Send epoch 1 synchronously so caller gets an immediately active committed shadow!
        let mut prev_ram_hashes: Vec<Option<[u8; 32]>> = Vec::new();
        let mut prev_disk_hashes = begin_resp.existing_disk_hashes;
        let mut last_disk_meta: Option<(u64, std::time::SystemTime)> = None;
        if let Err(e) = self
            .push_one_shadow_epoch(
                &canonical_name,
                &src_vm_id_hex,
                src_vm_id,
                &mig_id,
                &cancelled,
                &epoch_in_flight,
                1,
                1,
                &shadow_peer,
                &lan_witnesses,
                disk_path_opt.as_deref(),
                &mut prev_ram_hashes,
                &mut prev_disk_hashes,
                &mut last_disk_meta,
                writable_layer2,
                lan_domains,
                policy.t_max_shadow_ms,
                shadow_rtt_us,
            )
            .await
        {
            cancelled.store(true, Ordering::SeqCst);
            stop_notify.notify_waiters();
            self.shadow_sessions.lock().await.remove(&canonical_name);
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

        // Continuous micro-checkpoint epoch loop.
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
                            .push_one_shadow_epoch(
                                &loop_name,
                                &loop_vid,
                                src_vm_id,
                                &mig_id,
                                &loop_cancelled,
                                &loop_in_flight,
                                epoch,
                                fence,
                                &shadow_peer,
                                &lan_witnesses,
                                disk_path_opt.as_deref(),
                                &mut prev_ram_hashes,
                                &mut prev_disk_hashes,
                                &mut last_disk_meta,
                                writable_layer2,
                                lan_domains,
                                policy.t_max_shadow_ms,
                                shadow_rtt_us,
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
                            eprintln!("fabricd: shadow epoch {epoch} for '{loop_name}' failed: {e}");
                            // Request witness ACK before stepping down (no unilateral degradation).
                            let mut witness_ack = bmc_pdu_fence;
                            for wn in &lan_witnesses {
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
    async fn push_one_shadow_epoch(
        &self,
        vm_name: &str,
        vm_id_hex: &str,
        vm_id: [u8; 16],
        mig_id: &str,
        cancelled: &AtomicBool,
        epoch_in_flight: &AsyncMutex<()>,
        epoch: u64,
        fencing_token: u64,
        shadow_peer: &PeerEntry,
        witness_nodes: &[String],
        disk_path: Option<&Path>,
        prev_ram_hashes: &mut Vec<Option<[u8; 32]>>,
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
        let snap_dir = self.ch_driver.slot_dir(vm_id).await?.join("shadow-snap");
        self.ch_driver
            .pause_and_snapshot(vm_id, &snap_dir, true)
            .await?;
        self.ensure_no_swap_since(vm_id_hex, no_swap)?;

        let ram_path = snap_dir.join("memory-ranges");
        let mut ph = std::mem::take(prev_ram_hashes);
        let (ram_pages, ph_back) = tokio::task::spawn_blocking(move || {
            scan_ram_dirty_pages(&ram_path, &mut ph, true).map(|d| (d, ph))
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join shadow ram scan: {e}")))??;
        *prev_ram_hashes = ph_back;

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

        let config_json = fs::read(snap_dir.join("config.json")).ok();
        let state_json = fs::read(snap_dir.join("state.json")).ok();
        let manifest = self.pack_local_workspace(vm_id_hex).await.ok();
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
                BufferedIntent::CasPutRoot(manifest.as_ref().map_or(Digest32([0; 32]), |m| m.root_digest)),
            );
        }

        // Send intermediate RAM batches before final commit batch.
        let mut ram_remaining = ram_pages;
        while ram_remaining.len() > RAM_PAGES_PER_BATCH {
            if cancelled.load(Ordering::SeqCst) {
                return Err(FabricError::InvalidState("shadow session cancelled".into()));
            }
            let batch: Vec<RamPageEntry> = ram_remaining.drain(..RAM_PAGES_PER_BATCH).collect();
            let frame = ShadowEpochPushReq {
                vm_name: vm_name.to_string(),
                mig_id: mig_id.to_string(),
                epoch,
                ram_pages: batch,
                disk_blocks: Vec::new(),
                config_json: None,
                state_json: None,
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
                PeerFrameOp::ShadowEpochPush,
                minicbor::to_vec(&frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow batch: {e}")))?,
            )
            .await?;
        }

        let mut disk_remaining = disk_blocks;
        while disk_remaining.len() > 4 {
            if cancelled.load(Ordering::SeqCst) {
                return Err(FabricError::InvalidState("shadow session cancelled".into()));
            }
            let batch: Vec<DiskBlockEntry> = disk_remaining.drain(..4).collect();
            let frame = ShadowEpochPushReq {
                vm_name: vm_name.to_string(),
                mig_id: mig_id.to_string(),
                epoch,
                ram_pages: Vec::new(),
                disk_blocks: batch,
                config_json: None,
                state_json: None,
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
                PeerFrameOp::ShadowEpochPush,
                minicbor::to_vec(&frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow disk batch: {e}")))?,
            )
            .await?;
        }

        if cancelled.load(Ordering::SeqCst) {
            return Err(FabricError::InvalidState("shadow session cancelled".into()));
        }
        let final_frame = ShadowEpochPushReq {
            vm_name: vm_name.to_string(),
            mig_id: mig_id.to_string(),
            epoch,
            ram_pages: ram_remaining,
            disk_blocks: disk_remaining,
            config_json,
            state_json,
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
                PeerFrameOp::ShadowEpochPush,
                minicbor::to_vec(&final_frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow final: {e}")))?,
            )
            .await?;
        let ack: ShadowEpochAckResp = minicbor::decode(&ack_env.payload)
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
                let _released = st.epoch_buffer.commit_epoch_ack(ack.epoch);
                st.committed_epoch = ack.epoch;
                st.fencing_token = fencing_token;
                st.last_ack_boot_ms = BootTime::now().as_millis();
                if matches!(
                    st.epoch_buffer.record_epoch_transfer(dirty_bytes, elapsed_ms, 10_000_000_000),
                    DivergenceAction::DegradePendingWitness
                ) {
                    st.degraded_reason = None; // Kept pending witness ACK.
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn vm_shadow_status(&self, vm_name: Option<&str>) -> Vec<ShadowLiveStatus> {
        let guard = self.shadow_sessions.lock().await;
        guard
            .values()
            .filter(|st| vm_name.is_none_or(|n| st.vm_name == n))
            .map(ShadowSessionState::to_status)
            .collect()
    }

    /// Open a resumable guest `AF_VSOCK` `TcpDialResumable` stream on a local VM.
    #[cfg(unix)]
    pub(crate) async fn open_local_vm_tcp_resumable(
        &self,
        vm_name_or_id: &str,
        port: u16,
        req: &VmTcpProxyReq,
    ) -> FabricResult<TcpStreamOrUnix> {
        let resolved_id = self
            .resolve_local_vm_id(vm_name_or_id)
            .await
            .ok_or_else(|| FabricError::NotFound(format!("vm '{vm_name_or_id}' not found")))?;
        let sock = self
            .vms
            .lock()
            .await
            .get(&resolved_id)
            .and_then(|v| v.vsock_socket.clone())
            .ok_or_else(|| {
                FabricError::NotFound(format!("vm '{vm_name_or_id}' has no AF_VSOCK socket"))
            })?;
        let key_vec = req
            .resume_key
            .as_ref()
            .filter(|k| k.len() == 32)
            .ok_or_else(|| FabricError::InvalidState("missing 32-byte resume_key".into()))?;
        let mut resume_key = [0u8; 32];
        resume_key.copy_from_slice(key_vec);
        let mut resume_mac = [0u8; 32];
        if let Some(m) = req.resume_mac.as_ref().filter(|m| m.len() == 32) {
            resume_mac.copy_from_slice(m);
        }
        let mut guest = Self::vsock_connect_stream(&sock, 5000).await?;
        let dial_bytes = minicbor::to_vec(&GuestAgentReq::TcpDialResumable {
            addr: format!("127.0.0.1:{port}"),
            stream_id: req.stream_id,
            resume_key,
            resume: req.resume.unwrap_or(false),
            ack_seq: req.ack_seq.unwrap_or(0),
            resume_mac,
        })
        .map_err(|e| FabricError::InvalidState(format!("encode TcpDialResumable: {e}")))?;
        let resp_raw = tokio::time::timeout(Duration::from_secs(3), async {
            write_framed_bytes(&mut guest, &dial_bytes).await?;
            read_framed_bytes(&mut guest).await
        })
        .await
        .map_err(|_| {
            FabricError::Transport("guest TcpDialResumable handshake timed out".into())
        })??;
        let resp: GuestAgentResp = minicbor::decode(&resp_raw)
            .map_err(|e| FabricError::InvalidState(format!("decode TcpDialResumable resp: {e}")))?;
        if !matches!(resp, GuestAgentResp::StreamReady) {
            return Err(FabricError::Transport(format!(
                "guest TcpDialResumable rejected port {port}: {resp:?}"
            )));
        }
        Ok(TcpStreamOrUnix::Unix(guest))
    }

    #[cfg(unix)]
    async fn open_resumable_backend_once(
        &self,
        vm_name_or_id: &str,
        port: u16,
        stream_id: [u8; 16],
        resume_key: [u8; 32],
        resume: bool,
        ack_seq: u64,
    ) -> FabricResult<TcpStreamOrUnix> {
        let resume_mac = compute_stream_resume_mac(&resume_key, &stream_id, ack_seq);
        let req = VmTcpProxyReq {
            vm_name_or_id: vm_name_or_id.to_string(),
            port,
            stream_id,
            resume_key: Some(resume_key.to_vec()),
            resume: Some(resume),
            ack_seq: Some(ack_seq),
            resume_mac: Some(resume_mac.to_vec()),
        };
        if let Ok(t) = self.open_local_vm_tcp_resumable(vm_name_or_id, port, &req).await {
            return Ok(t);
        }
        let target_peer = {
            let vip_owner = self
                .multipath
                .lock()
                .await
                .get_vip(vm_name_or_id)
                .map(|v| v.owner_host_id);
            if let Some(hid) = vip_owner {
                self.peers.lock().await.get(&hid).cloned()
            } else {
                None
            }
        };
        let mut peers_to_try = if let Some(p) = target_peer {
            vec![p]
        } else {
            Vec::new()
        };
        for p in self.peers.lock().await.values() {
            if !peers_to_try.iter().any(|x| x.meta.host_id == p.meta.host_id) {
                peers_to_try.push(p.clone());
            }
        }
        let req_bytes = minicbor::to_vec(&req)
            .map_err(|e| FabricError::InvalidState(format!("encode VmTcpProxyReq: {e}")))?;
        let mut last_err = FabricError::NotFound(format!("resumable vm '{vm_name_or_id}' unreachable"));
        for peer in peers_to_try {
            let underlays = peer.meta.underlays.clone().unwrap_or_default();
            let cands = self
                .multipath
                .lock()
                .await
                .rank_candidates(&underlays, &peer.connect_addr);
            for (_tier, addr) in cands {
                let Ok(Ok(mut s)) =
                    tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(&addr)).await
                else {
                    self.multipath.lock().await.record_failure(&addr);
                    continue;
                };
                let _ = s.set_nodelay(true);
                let req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
                let env = sign_peer_frame(
                    &self.identity,
                    req_id,
                    PeerFrameOp::VmTcpProxy,
                    req_bytes.clone(),
                );
                let Ok(raw) = minicbor::to_vec(&env) else {
                    continue;
                };
                let Ok(Ok(reply_raw)) = tokio::time::timeout(Duration::from_secs(3), async {
                    write_framed_bytes(&mut s, &raw).await?;
                    read_framed_bytes(&mut s).await
                })
                .await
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
                    return Ok(TcpStreamOrUnix::Tcp(s));
                }
                if reply.op == PeerFrameOp::Error {
                    let msg = String::from_utf8_lossy(&reply.payload).into_owned();
                    let is_not_found = msg.to_ascii_lowercase().contains("not found");
                    if !is_not_found || matches!(last_err, FabricError::NotFound(_)) {
                        last_err = FabricError::Transport(msg);
                    }
                    break;
                }
            }
        }
        Err(last_err)
    }

    /// Bridge a client TCP/Unix stream through `TcpDialResumable` + `STREAM_RESUME` so open
    /// SSH sessions survive live migration and witness-fenced crash failover with zero drop.
    #[cfg(unix)]
    pub(crate) async fn bridge_resumable_client<S>(
        &self,
        mut client: S,
        vm_name_or_id: &str,
        port: u16,
        stream_id: [u8; 16],
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Held until the connection ends.
        let _admitted = match self.admit_ingress(vm_name_or_id, Some(port)).await {
            Ok(admitted) => admitted,
            Err(e) => {
                eprintln!("fabricd: connection to {vm_name_or_id}:{port}: {e}");
                return;
            }
        };
        let mut resume_key = [0u8; 32];
        let k_hash = blake3::Hasher::new_keyed(&self.identity.host_id.0)
            .update(&stream_id)
            .update(b"fabric/resumable-ssh-key/v1")
            .finalize();
        resume_key.copy_from_slice(k_hash.as_bytes());

        // Level 0 black-box core.vmm guests speak raw Ethernet via reconnectable L2/TCP bridge.
        if self.can_bridge_core_vmm_net(vm_name_or_id).await {
            self.bridge_core_vmm_l2_tcp(client, vm_name_or_id, port).await;
            return;
        }

        let mut first_backend = None;
        let mut last_err: Option<FabricError> = None;
        for attempt in 0..8 {
            match self
                .open_resumable_backend_once(vm_name_or_id, port, stream_id, resume_key, false, 0)
                .await
            {
                Ok(b) => {
                    first_backend = Some(b);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 7 {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
            }
        }
        let Some(first_backend) = first_backend else {
            let err_msg = last_err.as_ref().map(|e| e.to_string()).unwrap_or_default();
            let err_lc = err_msg.to_ascii_lowercase();
            let allow_legacy = err_lc.contains("unsupported")
                || err_lc.contains("decode")
                || err_lc.contains("no af_vsock")
                || err_lc.contains("unknown");
            if !allow_legacy {
                eprintln!(
                    "fabricd: bridge_resumable_client({vm_name_or_id}:{port}) initial connect failed without legacy fallback: {err_msg}"
                );
                return;
            }
            eprintln!(
                "fabricd: bridge_resumable_client({vm_name_or_id}:{port}) falling back to legacy TcpDial: {err_msg}"
            );
            // Fall back cleanly to legacy raw TcpDial proxy for older guests or Level 0.
            if let Ok(raw_target) = self.open_proxy_backend_with_retry(vm_name_or_id, port, stream_id).await {
                let (mut cr, mut cw) = tokio::io::split(client);
                match raw_target {
                    TcpStreamOrUnix::Tcp(tb) => {
                        let (mut br, mut bw) = tb.into_split();
                        let t1 = tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut cr, &mut bw).await;
                            let _ = bw.shutdown().await;
                        });
                        let _ = tokio::io::copy(&mut br, &mut cw).await;
                        let _ = cw.shutdown().await;
                        let _ = t1.await;
                    }
                    TcpStreamOrUnix::Unix(ub) => {
                        let (mut br, mut bw) = ub.into_split();
                        let t1 = tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut cr, &mut bw).await;
                            let _ = bw.shutdown().await;
                        });
                        let _ = tokio::io::copy(&mut br, &mut cw).await;
                        let _ = cw.shutdown().await;
                        let _ = t1.await;
                    }
                }
            }
            return;
        };

        let mut tx_next_seq = 1u64;
        let mut rx_highest_seq = 0u64;
        let mut tx_buf: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
        let mut tx_buf_bytes = 0usize;
        let mut backend_opt = Some(first_backend);
        let mut cli_buf = vec![0u8; 16 * 1024];
        let mut client_closed = false;

        loop {
            let Some(mut backend) = backend_opt.take() else {
                eprintln!(
                    "fabricd: bridge_resumable_client({vm_name_or_id}:{port}) entering reconnect (rx_highest_seq={rx_highest_seq}, tx_buf={})",
                    tx_buf.len()
                );
                let deadline = Instant::now() + Duration::from_secs(45);
                let mut reconnected = None;
                let mut last_reconn_err = None;
                while Instant::now() < deadline {
                    match self
                        .open_resumable_backend_once(
                            vm_name_or_id,
                            port,
                            stream_id,
                            resume_key,
                            true,
                            rx_highest_seq,
                        )
                        .await
                    {
                        Ok(b) => {
                            reconnected = Some(b);
                            break;
                        }
                        Err(e) => {
                            last_reconn_err = Some(e);
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                let Some(mut b) = reconnected else {
                    eprintln!(
                        "fabricd: bridge_resumable_client({vm_name_or_id}:{port}) reconnect gave up: {:?}",
                        last_reconn_err.map(|e| e.to_string())
                    );
                    break;
                };
                eprintln!(
                    "fabricd: bridge_resumable_client({vm_name_or_id}:{port}) reconnect succeeded (replaying {} frames)",
                    tx_buf.len()
                );
                // Replay all buffered un-acked client->guest frames (guest deduplicates <= rx_highest_seq).
                let mut replay_ok = true;
                for (seq, payload) in &tx_buf {
                    let frame = StreamRelayFrame::Data {
                        seq: *seq,
                        ack_seq: rx_highest_seq,
                        payload: payload.clone(),
                    };
                    if let Ok(enc) = minicbor::to_vec(&frame) {
                        if write_backend_frame(&mut b, &enc).await.is_err() {
                            replay_ok = false;
                            break;
                        }
                    }
                }
                if replay_ok {
                    backend_opt = Some(b);
                }
                continue;
            };

            let mut need_reconnect = false;
            loop {
                tokio::select! {
                    cli_res = client.read(&mut cli_buf), if !client_closed => {
                        match cli_res {
                            Ok(0) | Err(_) => {
                                client_closed = true;
                                if let Ok(enc) = minicbor::to_vec(&StreamRelayFrame::Fin) {
                                    let _ = write_backend_frame(&mut backend, &enc).await;
                                }
                                break;
                            }
                            Ok(n) => {
                                let payload = cli_buf[..n].to_vec();
                                let seq = tx_next_seq;
                                tx_next_seq = tx_next_seq.saturating_add(1);
                                tx_buf_bytes = tx_buf_bytes.saturating_add(payload.len());
                                tx_buf.push_back((seq, payload.clone()));
                                self.ssh_proxy.record_stream_frame(stream_id, resume_key, seq, &payload);
                                while tx_buf_bytes > RESUMABLE_HOST_BUF_MAX_BYTES {
                                    if let Some((_, dropped)) = tx_buf.pop_front() {
                                        tx_buf_bytes = tx_buf_bytes.saturating_sub(dropped.len());
                                    } else {
                                        break;
                                    }
                                }
                                let frame = StreamRelayFrame::Data {
                                    seq,
                                    ack_seq: rx_highest_seq,
                                    payload,
                                };
                                if let Ok(enc) = minicbor::to_vec(&frame) {
                                    if write_backend_frame(&mut backend, &enc).await.is_err() {
                                        need_reconnect = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    b_res = read_backend_frame(&mut backend) => {
                        match b_res {
                            Err(_) => {
                                need_reconnect = true;
                                break;
                            }
                            Ok(raw) => {
                                let Ok(frame) = minicbor::decode::<StreamRelayFrame>(&raw) else {
                                    need_reconnect = true;
                                    break;
                                };
                                match frame {
                                    StreamRelayFrame::Data { seq, ack_seq, payload } => {
                                        while let Some((s, _)) = tx_buf.front() {
                                            if *s <= ack_seq {
                                                if let Some((_, dropped)) = tx_buf.pop_front() {
                                                    tx_buf_bytes = tx_buf_bytes.saturating_sub(dropped.len());
                                                }
                                            } else {
                                                break;
                                            }
                                        }
                                        if seq > rx_highest_seq {
                                            rx_highest_seq = seq;
                                            if client.write_all(&payload).await.is_err()
                                                || client.flush().await.is_err()
                                            {
                                                if let Ok(enc) = minicbor::to_vec(&StreamRelayFrame::Fin) {
                                                    let _ = write_backend_frame(&mut backend, &enc).await;
                                                }
                                                return;
                                            }
                                        }
                                        if let Ok(enc) = minicbor::to_vec(&StreamRelayFrame::Ack { ack_seq: rx_highest_seq }) {
                                            if write_backend_frame(&mut backend, &enc).await.is_err() {
                                                need_reconnect = true;
                                                break;
                                            }
                                        }
                                    }
                                    StreamRelayFrame::Ack { ack_seq } => {
                                        while let Some((s, _)) = tx_buf.front() {
                                            if *s <= ack_seq {
                                                if let Some((_, dropped)) = tx_buf.pop_front() {
                                                    tx_buf_bytes = tx_buf_bytes.saturating_sub(dropped.len());
                                                }
                                            } else {
                                                break;
                                            }
                                        }
                                    }
                                    StreamRelayFrame::Fin => {
                                        let _ = client.shutdown().await;
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if client_closed || !need_reconnect {
                let _ = client.shutdown().await;
                return;
            }
        }
    }
}

#[cfg(unix)]
async fn write_backend_frame(b: &mut TcpStreamOrUnix, bytes: &[u8]) -> FabricResult<()> {
    match b {
        TcpStreamOrUnix::Tcp(s) => write_framed_bytes(s, bytes).await,
        TcpStreamOrUnix::Unix(s) => write_framed_bytes(s, bytes).await,
    }
}

#[cfg(unix)]
async fn read_backend_frame(b: &mut TcpStreamOrUnix) -> FabricResult<Vec<u8>> {
    match b {
        TcpStreamOrUnix::Tcp(s) => read_framed_bytes(s).await,
        TcpStreamOrUnix::Unix(s) => read_framed_bytes(s).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::DaemonConfig;

    #[test]
    fn witness_vote_cbor_roundtrips() {
        let owner = HostId([7; 32]);
        let reqs = vec![
            WitnessVoteReq::Heartbeat {
                vm_name: "vm-a".into(),
                owner_host_id: owner,
                owner_node: "node-a".into(),
                epoch: 3,
                fencing_token: 4,
                t_max_shadow_ms: SHADOW_T_MAX_MS,
            },
            WitnessVoteReq::RequestPromote {
                vm_name: "vm-a".into(),
                candidate_host_id: HostId([8; 32]),
                proposed_fence: 5,
                t_max_shadow_ms: SHADOW_T_MAX_MS,
            },
            WitnessVoteReq::RequestDegrade {
                vm_name: "vm-a".into(),
                owner_host_id: owner,
                reason: "test".into(),
            },
        ];
        for req in reqs {
            let enc = minicbor::to_vec(&req).unwrap();
            let _dec: WitnessVoteReq = minicbor::decode(&enc).unwrap();
        }
        let resp = WitnessVoteResp {
            granted: true,
            fencing_token: 5,
            reason: "ok".into(),
        };
        let enc = minicbor::to_vec(&resp).unwrap();
        let dec: WitnessVoteResp = minicbor::decode(&enc).unwrap();
        assert!(dec.granted);
        assert_eq!(dec.fencing_token, 5);
    }

    #[tokio::test]
    async fn heartbeat_refreshes_shadow_contact_and_blocks_premature_promote() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FabricDaemon::start(DaemonConfig {
            state_dir: dir.path().to_path_buf(),
            node_name: "shadow-node".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir.path().join("shadow.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();

        let owner = HostId([1; 32]);
        let candidate = HostId([2; 32]);
        daemon.shadow_sessions.lock().await.insert(
            "vm-hb".into(),
            ShadowSessionState {
                vm_name: "vm-hb".into(),
                mig_id: "mig-1".into(),
                role: "shadow".into(),
                shadow_peer: "shadow-node".into(),
                primary_node: "primary-node".into(),
                ha_mode: HaMode::ShadowLive,
                committed_epoch: 1,
                fencing_token: 1,
                last_ack_boot_ms: 1,
                last_primary_contact_ms: 1,
                rtt_us: 100,
                t_max_shadow_ms: SHADOW_T_MAX_MS,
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
                stop_notify: Arc::new(Notify::new()),
                cancelled: Arc::new(AtomicBool::new(false)),
                epoch_in_flight: Arc::new(AsyncMutex::new(())),
            },
        );

        let hb_resp = daemon
            .handle_witness_lease_vote(WitnessVoteReq::Heartbeat {
                vm_name: "vm-hb".into(),
                owner_host_id: owner,
                owner_node: "primary-node".into(),
                epoch: 2,
                fencing_token: 2,
                t_max_shadow_ms: SHADOW_T_MAX_MS,
            })
            .await;
        assert!(hb_resp.granted);
        let refreshed = daemon
            .shadow_sessions
            .lock()
            .await
            .get("vm-hb")
            .unwrap()
            .last_primary_contact_ms;
        assert!(refreshed > 1);

        let promote_resp = daemon
            .handle_witness_lease_vote(WitnessVoteReq::RequestPromote {
                vm_name: "vm-hb".into(),
                candidate_host_id: candidate,
                proposed_fence: 3,
                t_max_shadow_ms: SHADOW_T_MAX_MS,
            })
            .await;
        assert!(!promote_resp.granted, "fresh heartbeat must block promote");
        daemon.shutdown();
    }
}


