//! Milestone M20 daemon methods:
//! - `core.kvm` live pre-copy RAM migration (`LiveMigBegin` / `LiveMigRamPages` / `LiveMigCutover`)
//! - Opt-in non-CVM `ha_mode = shadow_live` 1-to-1 Active/Shadow Remus-style micro-checkpointing
//! - Witness-fenced zero-reboot automated shadow crash-failover cutover (`RTO < 1 s`, `RPO = 0`)
//! - Resumable Layer 6 SSH/TCP proxy (`TcpDialResumable` + `STREAM_RESUME`)

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fabric_schema::clock::BootTime;
use fabric_schema::guest_rpc::{
    GuestAgentReq, GuestAgentResp, compute_stream_resume_mac,
};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::HaMode;
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::cloud_hypervisor::CloudHypervisorDriver;
use fabric_vmm::node_bound::MoveHold;
use minicbor::{Decode, Encode};
use overwire::derive_vm_vip;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use crate::daemon_m16::TcpStreamOrUnix;
use crate::node_bound::size_of_disk;
use tokio::sync::Mutex as AsyncMutex;

use crate::daemon::{
    DaemonControlResp, DaemonVmInfo, FabricDaemon, PeerEntry, PeerFrameEnvelope, PeerFrameOp,
    RemoteVmRoute, TrackedDaemonVm, compute_local_ws_hash, hex_encode, read_framed_bytes,
    sign_peer_frame, write_framed_bytes,
};
use crate::daemon_m16::ClusterLeaseSyncPayload;
use crate::failover::ClusterVmLease;
use crate::vm_slots::{SlotContent, SlotKind};
use crate::daemon_swap::{HandoverExtent, SwapHandover};
use crate::gpu_rpc::GpuLease;
use crate::host_scheduler::GuestRoom;
use crate::shadow_epoch::{EpochPart, Unacknowledged};
use crate::shadow_lease::{PrimaryLease, Stamp, TIMING};
use crate::shadow_live::{
    DivergenceDetector, ShadowLivePolicy, ShadowLiveStatus,
    evaluate_shadow_live_admission,
};
use crate::shadow_pacing::{EpochPacer, EpochSent};
use crate::shadow_votes::{ShadowVoters, WitnessVoteReq};
use crate::ssh_proxy::VmTcpProxyReq;
use crate::stop_signal::StopSignal;
use crate::workspace::{WorkspaceBundleManifest, WorkspaceState, owner_store};
use fabric_vmm::guest_owner::OwnerStore;

pub const RAM_PAGE_BYTES: usize = 4096;
pub const MIG_DISK_BLOCK_BYTES: usize = 1024 * 1024;
const RAM_PAGES_PER_BATCH: usize = 256;

static M20_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct RamPageEntry {
    #[n(0)]
    pub page_index: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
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
    /// The GPU session that the VM takes along.
    #[n(7)]
    pub gpu: Option<GpuLease>,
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
    #[n(16)]
    pub swap_extents: Vec<HandoverExtent>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ShadowEpochAckResp {
    #[n(0)]
    pub epoch: u64,
    #[n(1)]
    pub committed: bool,
    /// How many swap extents the committed epoch had. A shadow that knows nothing of swap does not answer this, and so cannot commit an epoch.
    #[n(2)]
    pub swap_extents: u64,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ShadowPromoteReq {
    #[n(0)]
    pub vm_name: String,
}

pub(crate) struct LiveMigStaging {
    /// The host that sends the VM, and the only one that may add to what is staged.
    pub source_host: HostId,
    /// Whether this is a shadow, which starts by the vote of a majority and not by a cutover.
    pub for_shadow: bool,
    pub dst_vm_id: [u8; 16],
    pub(crate) room: GuestRoom,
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
    /// The host that the VM runs on. Only it may add to the shadow.
    pub primary_host: HostId,
    pub ha_mode: HaMode,
    pub committed_epoch: u64,
    pub fencing_token: u64,
    pub last_ack_boot_ms: u64,
    /// When this host, as the shadow, last granted the lease of its primary.
    pub contact: Arc<Stamp>,
    /// The lease that this host, as the primary, has from the voters.
    pub lease: Option<Arc<PrimaryLease>>,
    pub rtt_us: u64,
    pub t_max_shadow_ms: u64,
    pub witness_quorum_ok: bool,
    pub lan_storage_domains: u32,
    pub writable_layer2: bool,
    pub local_exdev_scratch_disabled: bool,
    pub divergence: DivergenceDetector,
    pub degraded_reason: Option<String>,
    pub promoted: bool,
    pub rto_ms: Option<u64>,
    pub witness_nodes: Vec<String>,
    pub pending_epoch: u64,
    /// What this host, as the shadow, has of `pending_epoch` until it has all of it.
    pub pending: EpochPart,
    /// An epoch is being put in place, or could only be put in place in part.
    pub is_torn: bool,
    pub stop_notify: Arc<StopSignal>,
    pub cancelled: Arc<AtomicBool>,
    pub epoch_in_flight: Arc<AsyncMutex<()>>,
    /// What the operator asked for, so that the session can begin again after a suspension.
    pub epoch_ms: u64,
    pub bmc_pdu_fence: bool,
}

/// The name and id of a host.
pub(crate) type NamedHost<'a> = (&'a str, HostId);

impl ShadowSessionState {
    /// The start of session `mig_id`, in which this host has the part `role`.
    pub(crate) fn new(vm_name: &str, mig_id: &str, role: &str, primary: NamedHost<'_>, shadow_peer: &str) -> Self {
        let now = BootTime::now();
        Self {
            vm_name: vm_name.to_owned(),
            mig_id: mig_id.to_owned(),
            role: role.to_owned(),
            shadow_peer: shadow_peer.to_owned(),
            primary_node: primary.0.to_owned(),
            primary_host: primary.1,
            ha_mode: HaMode::ShadowLive,
            committed_epoch: 0,
            fencing_token: 0,
            last_ack_boot_ms: now.as_millis(),
            contact: Arc::new(Stamp::at(now)),
            lease: None,
            rtt_us: 0,
            t_max_shadow_ms: TIMING.t_max_shadow_ms,
            witness_quorum_ok: false,
            lan_storage_domains: 0,
            writable_layer2: false,
            local_exdev_scratch_disabled: true,
            divergence: DivergenceDetector::default(),
            degraded_reason: None,
            promoted: false,
            rto_ms: None,
            witness_nodes: Vec::new(),
            pending_epoch: 0,
            pending: EpochPart::default(),
            is_torn: false,
            stop_notify: Arc::new(StopSignal::default()),
            cancelled: Arc::new(AtomicBool::new(false)),
            epoch_in_flight: Arc::new(AsyncMutex::new(())),
            epoch_ms: 0,
            bmc_pdu_fence: false,
        }
    }

    /// Keep `part` of `epoch`. With the last part, returns all of the epoch, which the caller puts in place and then passes to [`Self::commit_epoch`].
    pub(crate) fn add_to_epoch(&mut self, epoch: u64, part: EpochPart, is_last: bool) -> Option<EpochPart> {
        if epoch != self.pending_epoch {
            self.pending = EpochPart::default();
            self.pending_epoch = epoch;
        }
        self.pending.append(part);
        self.is_torn |= is_last;
        is_last.then(|| std::mem::take(&mut self.pending))
    }

    /// All of `epoch` is in place here.
    pub(crate) fn commit_epoch(&mut self, epoch: u64) {
        self.is_torn = false;
        self.committed_epoch = epoch;
        self.last_ack_boot_ms = BootTime::now().as_millis();
    }

    /// Fail unless `sender` is the primary of this session.
    pub(crate) fn check_primary(&self, sender: HostId) -> FabricResult<()> {
        if sender == self.primary_host {
            return Ok(());
        }
        Err(FabricError::Denied(format!("another host is the primary of '{}'", self.vm_name)))
    }

    /// Whether another host than `sender` is the primary of this shadow, and renewed its lease here too lately for `sender` to have the VM.
    pub(crate) fn is_shadow_of_another(&self, sender: HostId, now: BootTime) -> bool {
        self.role == "shadow"
            && !self.promoted
            && !self.cancelled.load(Ordering::SeqCst)
            && self.primary_host != sender
            && !TIMING.witness_lease_is_stale(self.contact.get(), now)
    }

    /// Whether this host still renews its lease in session `mig_id`.
    pub(crate) fn is_renewed(&self, mig_id: &str) -> bool {
        self.mig_id == mig_id && self.role == "active" && self.degraded_reason.is_none()
    }

    /// The voters of a session of which this host is the primary.
    pub(crate) fn voters(&self) -> ShadowVoters {
        ShadowVoters {
            vm_name: self.vm_name.clone(),
            mig_id: self.mig_id.clone(),
            shadow: self.shadow_peer.clone(),
            witnesses: self.witness_nodes.clone(),
        }
    }

    /// End the tasks that serve this session, and the renewals of its lease.
    pub(crate) fn end(&self) {
        if let Some(lease) = &self.lease {
            lease.end();
        }
        self.cancelled.store(true, Ordering::SeqCst);
        self.stop_notify.stop();
    }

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
            buffered_outbound_count: self.lease.as_ref().map_or(0, |lease| lease.held_output()),
            dirty_rate_bps: self.divergence.dirty_rate_bps,
            degraded_reason: self.degraded_reason.clone(),
            promoted: self.promoted,
            rto_ms: self.rto_ms,
        }
    }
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
    /// Serve an operation that `sender` signed. What an earlier operation staged or began can only be continued by the host that sent that one.
    pub(crate) async fn handle_m20_peer_op(
        &self,
        sender: HostId,
        op: PeerFrameOp,
        payload: &[u8],
    ) -> Option<FabricResult<(PeerFrameOp, Vec<u8>)>> {
        match op {
            PeerFrameOp::LiveMigBegin => Some(
                async {
                    let req: LiveMigBeginReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode LiveMigBegin: {e}")))?;
                    let resp = self.handle_live_mig_begin(sender, req).await?;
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
                    self.handle_live_mig_ram_pages(sender, req).await?;
                    Ok((PeerFrameOp::Ack, Vec::new()))
                }
                .await,
            ),
            PeerFrameOp::LiveMigCutover => Some(
                async {
                    let req: LiveMigCutoverReq = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode LiveMigCutover: {e}")))?;
                    let resp = self.handle_live_mig_cutover(sender, req).await?;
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
                    let resp = self.handle_shadow_epoch_push(sender, req).await?;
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
                    let status = {
                        if let Some(st) = self.shadow_sessions.lock().await.get(&req.vm_name) {
                            st.check_primary(sender)?;
                        }
                        self.promote_shadow_by_vote(&req.vm_name, None).await?
                    };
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
                    let resp = self.handle_witness_lease_vote(sender, req).await?;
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
        let (vip6, _) = derive_vm_vip(self.identity.fabric_id, vm_name);
        let (lease, vip) = {
            let mut leases = self.cluster_leases.lock().await;
            let prev_ep = leases.get(vm_name).map_or(0, |(l, _)| l.epoch);
            let prev_tok = leases.get(vm_name).map_or(0, |(l, _)| l.fencing_token);
            let vip = self.vips.take_over(vm_name, &self.identity.node_name, prev_ep).await;
            let lease = ClusterVmLease {
                vm_name: vm_name.to_string(),
                wg_vip: vip.wg_vip.clone(),
                owner_host_id: self.identity.host_id,
                owner_node: self.identity.node_name.clone(),
                owner_arch: std::env::consts::ARCH.to_string(),
                epoch: vip.epoch,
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
            self.ssh_proxy
                .register_vm_endpoint(vm_name, vip6, self.identity.host_id);
            (lease, vip)
        };
        self.announce(&ClusterLeaseSyncPayload { leases: vec![lease], vips: vec![vip] }).await;
    }

    /// Makes this host the owner of the address of `vm_name`, a microVM without a lease that starts here, and tells the peers. An address that goes with the lease of another host stays with that host.
    pub(crate) async fn own_vip(&self, vm_name: &str) {
        let vip = {
            let leases = self.cluster_leases.lock().await;
            let lease = leases.get(vm_name).map(|(lease, _)| lease);
            if let Some(held) = lease.filter(|lease| lease.owner_host_id != self.identity.host_id && !lease.is_revoked()) {
                eprintln!("fabricd: the address of '{vm_name}' stays with {}, which has the lease", held.owner_node);
                return;
            }
            let epoch = lease.map_or(0, |lease| lease.epoch);
            self.vips.take_over(vm_name, &self.identity.node_name, epoch).await
        };
        self.announce(&ClusterLeaseSyncPayload { leases: Vec::new(), vips: vec![vip] }).await;
    }

    /// Sends `news` to every peer without waiting for it. One that does not get it learns it by gossip.
    async fn announce(&self, news: &ClusterLeaseSyncPayload) {
        if let Ok(enc) = minicbor::to_vec(news) {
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

    async fn handle_live_mig_begin(&self, sender: HostId, req: LiveMigBeginReq) -> FabricResult<LiveMigBeginResp> {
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
        self.drop_shadow(&req.vm_name, |_| true).await;
        let room = self
            .admit_guest(Some(&req.vm_name), req.vcpus.max(1), req.memory_bytes.max(64 * 1024 * 1024))
            .await?;
        let vm_id = self
            .slots
            .claim(
                SlotKind::CloudHypervisor,
                &SlotContent::Received {
                    vm_name: req.vm_name.clone(),
                },
                req.vcpus.max(1),
                req.memory_bytes.max(64 * 1024 * 1024),
            )
            .await?;
        let dst_vm_id_hex = hex_encode(&vm_id);
        let slot_dir = self.slots.cloud_hypervisor().slot_dir(vm_id).await?;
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
            if let Ok(sock) = self.slots.cloud_hypervisor().spawn_virtiofsd(vm_id, "workspace", &ws_dir).await {
                virtiofs_socks.push(sock);
            }
        }
        let vsock_socket = self.slots.cloud_hypervisor().vsock_socket_path(vm_id).await?;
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
        let net_taps = match self.slots.cloud_hypervisor().attach_bridge_tap(vm_id, &bridge).await {
            Ok(Some(pair)) => vec![pair],
            Ok(None) => Vec::new(),
            Err(e) => {
                eprintln!("fabricd: bridge tap skipped on {bridge}: {e}");
                Vec::new()
            }
        };

        // Pre-spawn idle cloud-hypervisor waiting for fast vm.restore (< 250 ms).
        let _ = self.slots.cloud_hypervisor().spawn_waiting_ch(vm_id, false).await?;
        let serial_log = slot_dir.join("serial.log");

        self.live_mig_staging.lock().await.insert(
            req.mig_id.clone(),
            LiveMigStaging {
                source_host: sender,
                for_shadow: req.for_shadow,
                dst_vm_id: vm_id,
                room,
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
            let primary = (req.shadow_peer_node.as_deref().unwrap_or_default(), sender);
            self.begin_shadow(&req.vm_name, &req.mig_id, primary).await?;
        }
        Ok(LiveMigBeginResp {
            dst_vm_id_hex,
            existing_disk_hashes,
        })
    }

    /// Watch over the shadow of `vm_name` that `primary` sends as `mig_id`, from what is staged here for it.
    ///
    /// # Errors
    ///
    /// `Denied` when another host has the lease of the VM.
    pub(crate) async fn begin_shadow(&self, vm_name: &str, mig_id: &str, primary: NamedHost<'_>) -> FabricResult<()> {
        let me = self.identity.host_id;
        let contact = self
            .witness_ledger()
            .announce(primary.1, (vm_name, mig_id), me, BootTime::now())
            .map_err(|why| FabricError::Denied(format!("no shadow of '{vm_name}': {why}")))?;
        let session = ShadowSessionState {
            contact,
            ..ShadowSessionState::new(vm_name, mig_id, "shadow", primary, &self.identity.node_name)
        };
        self.shadow_sessions.lock().await.insert(vm_name.to_owned(), session);
        self.liveness.save_decisions().await?;
        self.spawn_shadow_watcher(vm_name.to_owned());
        Ok(())
    }

    /// Fail if `sender` would take the place of another host by staging `vm_name` here as `mig_id`.
    pub(crate) async fn check_may_stage(&self, sender: HostId, mig_id: &str, vm_name: &str) -> FabricResult<()> {
        let kvm = self.live_mig_staging.lock().await.get(mig_id).map(|staged| staged.source_host);
        let core_vmm = self.core_vmm_mig_staging.lock().await.get(mig_id).map(|staged| staged.source_host);
        if kvm.or(core_vmm).is_some_and(|source| source != sender) {
            return Err(FabricError::Denied(format!("another host sends the migration {mig_id}")));
        }
        let sessions = self.shadow_sessions.lock().await;
        match sessions.get(vm_name).filter(|st| st.is_shadow_of_another(sender, BootTime::now())) {
            Some(st) => Err(FabricError::Denied(format!(
                "shadow session for '{vm_name}' already owned by active primary '{}'",
                st.primary_node
            ))),
            None => Ok(()),
        }
    }

    async fn handle_live_mig_ram_pages(&self, sender: HostId, req: LiveMigRamPagesReq) -> FabricResult<()> {
        let (ram_path, mem_bytes, disk_path_opt, disk_size) = {
            let guard = self.live_mig_staging.lock().await;
            let st = guard
                .get(&req.mig_id)
                .filter(|staged| staged.source_host == sender)
                .ok_or_else(|| FabricError::NotFound("this host sends no such live migration".into()))?;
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
        gpu: Option<GpuLease>,
        resume: bool,
    ) -> FabricResult<(DaemonVmInfo, u64)> {
        let t0 = Instant::now();
        let disk_paths: Vec<PathBuf> = st.disk_path.iter().cloned().collect();
        self.slots
            .cloud_hypervisor()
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

        let fleet_shutdown = Arc::new(StopSignal::default());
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
                room: st.room,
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
                binds: crate::daemon::VmBinds::default(),
                last_synced_ws_root: Arc::new(AsyncMutex::new(None)),
                last_local_ws_hash: Arc::new(AsyncMutex::new(last_local_ws_hash)),
            },
        );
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

    async fn handle_live_mig_cutover(&self, sender: HostId, req: LiveMigCutoverReq) -> FabricResult<LiveMigCutoverResp> {
        let st = {
            let mut staging = self.live_mig_staging.lock().await;
            let staged = staging
                .get(&req.mig_id)
                .filter(|staged| staged.source_host == sender)
                .ok_or_else(|| FabricError::NotFound("this host sends no such live migration".into()))?;
            if staged.for_shadow {
                return Err(FabricError::Denied("a shadow starts only by the vote of a majority".into()));
            }
            staging
                .remove(&req.mig_id)
                .ok_or_else(|| FabricError::NotFound("this host sends no such live migration".into()))?
        };
        let vm_id = st.dst_vm_id;
        let landed = self.land_kvm_vm(st, req).await;
        if landed.is_err() {
            // The VM runs on at its source, and nothing else names this slot.
            if let Err(e) = self.slots.release(vm_id).await {
                eprintln!("fabricd: release the slot of a VM that did not arrive: {e}");
            }
        }
        landed
    }

    /// Bring the last changes of a migration into `st` and run the VM. An error of any part leaves the VM to its source.
    async fn land_kvm_vm(&self, st: LiveMigStaging, req: LiveMigCutoverReq) -> FabricResult<LiveMigCutoverResp> {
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
            self.hydrate_workspace_dir(&st.workspace_dir, owner_store(true), ws).await?;
        }
        let (mut info, restore_ms) = self.finalize_restored_kvm_vm(st, req.gpu, true).await?;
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
        self.disarm_active_shadow_session(&vm_name, "planned-migration").await?;
        let disk_size = disk_path_opt.as_deref().map_or(Ok(0), size_of_disk)?;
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
        if let Ok(Some(pid)) = self.slots.cloud_hypervisor().child_pid(src_vm_id).await {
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
        let snap_dir = self.slots.cloud_hypervisor().slot_dir(src_vm_id).await?.join("mig-final");
        self.slots
            .cloud_hypervisor()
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
            let manifest = self.pack_workspace_to_move(src_vm_id_hex).await?;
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
                gpu: self.gpu_sessions.lease_of(src_vm_id_hex),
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
                if let Ok(c) = self.slots.cloud_hypervisor().api_client(src_vm_id).await {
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

    /// Give up a VM that was staged here and never started.
    pub(crate) async fn cleanup_live_mig_staging_entry(&self, staged: LiveMigStaging) {
        if let Err(e) = self.slots.release(staged.dst_vm_id).await {
            eprintln!("fabricd: release the slot of staged vm '{}': {e}", staged.dst_vm_id_hex);
        }
        if let Err(e) = self.release_swap(&staged.dst_vm_id_hex).await {
            eprintln!("fabricd: discard swap of staged vm '{}': {e}", staged.dst_vm_id_hex);
        }
    }

    /// What an epoch of the session of `vm_name` holds while it is in progress here.
    pub(crate) async fn epoch_in_flight(&self, vm_name: &str) -> FabricResult<Arc<AsyncMutex<()>>> {
        let sessions = self.shadow_sessions.lock().await;
        let session = sessions.get(vm_name).ok_or_else(|| FabricError::NotFound(format!("no shadow session for '{vm_name}'")))?;
        Ok(Arc::clone(&session.epoch_in_flight))
    }

    async fn handle_shadow_epoch_push(&self, sender: HostId, req: ShadowEpochPushReq) -> FabricResult<ShadowEpochAckResp> {
        // Held until the epoch is in place, so that a promotion finds all of it or nothing.
        let in_flight = self.epoch_in_flight(&req.vm_name).await?;
        let _in_flight = in_flight.lock().await;
        let part = EpochPart { ram_pages: req.ram_pages, disk_blocks: req.disk_blocks, swap_extents: req.swap_extents };
        let (mig_id, whole) = {
            let mut guard = self.shadow_sessions.lock().await;
            let st = guard
                .get_mut(&req.vm_name)
                .ok_or_else(|| FabricError::NotFound(format!("no shadow session for '{}'", req.vm_name)))?;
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
                return Ok(ShadowEpochAckResp { epoch: req.epoch, committed: false, swap_extents: 0 });
            };
            (st.mig_id.clone(), whole)
        };
        let EpochPart { ram_pages, disk_blocks, swap_extents } = whole;
        let swap_extent_count = swap_extents.len() as u64;

        let (dst_vm_id_hex, snap_dir, mem_bytes, disk_path_opt, disk_size, ws_dir) = {
            let guard = self.live_mig_staging.lock().await;
            let st = guard
                .get(&mig_id)
                .ok_or_else(|| FabricError::NotFound("shadow staging missing".into()))?;
            (
                st.dst_vm_id_hex.clone(),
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
        self.apply_swap(&dst_vm_id_hex, swap_extents).await?;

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
            st.commit_epoch(req.epoch);
        }
        Ok(ShadowEpochAckResp { epoch: req.epoch, committed: true, swap_extents: swap_extent_count })
    }

    /// Wait for the epoch that is being put in place here, and fail if the last one was only put in place in part. The epoch after it carries all of it again.
    pub(crate) async fn check_shadow_is_whole(&self, vm_name: &str) -> FabricResult<()> {
        let in_flight = self.epoch_in_flight(vm_name).await?;
        let _in_flight = in_flight.lock().await;
        let sessions = self.shadow_sessions.lock().await;
        if sessions.get(vm_name).is_some_and(|session| session.is_torn) {
            return Err(FabricError::Denied(format!("the shadow of '{vm_name}' has only a part of its last epoch")));
        }
        Ok(())
    }

    pub(crate) fn spawn_shadow_watcher(&self, vm_name: String) {
        let daemon = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let (silent, committed_epoch, last_contact) = {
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
                    let last_contact = st.contact.get();
                    (BootTime::now().saturating_sub_ms(last_contact), st.committed_epoch, last_contact.as_millis())
                };
                if committed_epoch == 0 || silent < TIMING.t_shadow_promote_ms {
                    continue;
                }
                match daemon.promote_shadow_by_vote(&vm_name, Some(last_contact)).await {
                    Ok(_) => {
                        eprintln!("fabricd: promoted the shadow of '{vm_name}' at epoch {committed_epoch}, {silent} ms after its primary was last heard of");
                        return;
                    }
                    Err(FabricError::Denied(why)) => {
                        eprintln!("fabricd: the shadow of '{vm_name}' is not promoted: {why}");
                    }
                    Err(e) => {
                        eprintln!("fabricd: promoting the shadow of '{vm_name}' failed: {e}");
                        return;
                    }
                }
            }
        });
    }

    /// Start the shadow of `vm_name` on this host. The caller holds the votes of a majority for it.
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
            self.drop_shadow(vm_name, |_| true).await;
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
        // An epoch that this host already has whole is put in place first. None begins any more.
        if let Err(torn) = self.check_shadow_is_whole(vm_name).await {
            if let Some(st) = self.shadow_sessions.lock().await.get_mut(vm_name) {
                st.promoted = false;
                st.role = "shadow".to_string();
            }
            return Err(torn);
        }
        let core_vmm_staging = self.core_vmm_mig_staging.lock().await.remove(&mig_id);
        // The shadow has older memory than what is on the GPU, so it starts without a GPU session.
        let (_info, restore_ms) = if let Some(cst) = core_vmm_staging {
            match self.finalize_restored_core_vmm(cst, None, true).await {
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
            match self.finalize_restored_kvm_vm(staging, None, true).await {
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
            st.stop_notify.stop();
            return Ok(st.to_status());
        }
        Err(FabricError::NotFound("shadow session disappeared".into()))
    }

    /// Hold the VM `vm_id_hex` against new devices, and say whether it already has one. It is only held when it has none.
    pub(crate) async fn node_bound_lease(&self, vm_id_hex: &str) -> FabricResult<(Option<MoveHold>, bool)> {
        match self.hold_vm_for_move(vm_id_hex).await {
            Ok(hold) => Ok((hold, false)),
            Err(FabricError::HeldNodeBound(_)) => Ok((None, true)),
            Err(e) => Err(e),
        }
    }

    /// Record that the VM `vm_id_hex` is copied to a standby from here on. The caller holds the VM.
    ///
    /// # Errors
    ///
    /// `InvalidState` when something of this host has been bound to the VM.
    pub(crate) async fn begin_active_session(&self, vm_id_hex: &str, session: ShadowSessionState) -> FabricResult<()> {
        // Whoever binds something looks for a session while it has this lock.
        let mut vms = self.vms.lock().await;
        let vm = vms
            .get_mut(vm_id_hex)
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        if !vm.binds.held.is_empty() {
            return Err(FabricError::InvalidState(format!("vm {vm_id_hex} has files of this host bound to it")));
        }
        vm.info.standby_shadow = Some(session.shadow_peer.clone());
        self.shadow_sessions.lock().await.insert(session.vm_name.clone(), session);
        Ok(())
    }

    /// Give up a session whose first epoch did not commit. Its shadow has nothing to be promoted from, whatever the voters answer.
    pub(crate) async fn abandon_shadow_start(&self, voters: &ShadowVoters, why: &FabricError) {
        self.drop_active_shadow_session(&voters.vm_name, &voters.mig_id).await;
        if let Err(refused) = self.end_shadow_lease(voters, &format!("epoch-1-failed: {why}")).await {
            eprintln!("fabricd: the voters did not end the session of '{}': {refused}", voters.vm_name);
        }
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
        self.check_can_leave_this_host(&src_vm_id_hex).await?;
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
        // An existing shadow stays armed when there is no link for its successor.
        let shadow_peer = self.resolve_target_peer(shadow_peer_name).await?;
        self.check_target(&shadow_peer.meta, src_info.vcpus, src_info.memory_bytes)?;
        let links = self.shadow_links(&shadow_peer).await?;
        if self.is_vm_migrating(&canonical_name) {
            return Err(FabricError::InvalidState(format!(
                "vm '{canonical_name}' is migrating; deferring shadow_live"
            )));
        }
        self.usage.refuse_throttled(src_vm_id)?;
        let (devices, node_bound_lease) = self.node_bound_lease(&src_vm_id_hex).await?;
        let confidential = self.slots.cloud_hypervisor().api_client(src_vm_id).await?.vm_is_confidential().await?;
        self.disarm_active_shadow_session(&canonical_name, "shadow-restart").await?;
        let lan_domains = (2 + links.witnesses.len()) as u32;
        let policy = ShadowLivePolicy {
            confidential,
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

        let disk_size = disk_path_opt.as_deref().map_or(Ok(0), size_of_disk)?;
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
        let stop_notify = Arc::new(StopSignal::default());
        let cancelled = Arc::new(AtomicBool::new(false));
        let epoch_in_flight = Arc::new(AsyncMutex::new(()));
        let vm = Arc::new(self.slots.cloud_hypervisor().api_client(src_vm_id).await?);
        let voters = ShadowVoters {
            vm_name: canonical_name.clone(),
            mig_id: mig_id.clone(),
            shadow: shadow_peer.meta.node_name.clone(),
            witnesses: links.witnesses.clone(),
        };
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
        self.begin_active_session(&src_vm_id_hex, session).await?;
        // Whoever plugs a device in from here on finds the session, and suspends it first.
        drop(devices);

        let start = async {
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

            // Before the first epoch, so that the voters know the lease from the start.
            self.hold_shadow_lease(&lease, &voting_peers, &src_vm_id_hex).await?;

            // Send epoch 1 synchronously so caller gets an immediately active committed shadow!
            let mut swap = SwapHandover::new(&shadow_peer, &src_vm_id_hex);
            swap.staged(&mig_id, &begin_resp.dst_vm_id_hex);
            self.precopy_swap(&mut swap).await?;
            let mut changes = Unacknowledged::after(swap);
            let mut prev_ram_hashes: Vec<Option<[u8; 32]>> = Vec::new();
            let mut prev_disk_hashes = begin_resp.existing_disk_hashes;
            let mut last_disk_meta: Option<(u64, std::time::SystemTime)> = None;
            self
                .push_one_shadow_epoch(
                    &canonical_name,
                    &src_vm_id_hex,
                    src_vm_id,
                    &mig_id,
                    &cancelled,
                    &epoch_in_flight,
                    &lease,
                    1,
                    1,
                    &shadow_peer,
                    &links.witnesses,
                    disk_path_opt.as_deref(),
                    &mut changes,
                    &mut prev_ram_hashes,
                    &mut prev_disk_hashes,
                    &mut last_disk_meta,
                    writable_layer2,
                    links.storage_domains,
                    policy.t_max_shadow_ms,
                    links.shadow.rtt_us,
                )
                .await?;
            FabricResult::Ok((changes, prev_ram_hashes, prev_disk_hashes, last_disk_meta))
        };
        let (mut changes, mut prev_ram_hashes, mut prev_disk_hashes, mut last_disk_meta) = match start.await {
            Ok(sent) => sent,
            Err(e) => {
                self.abandon_shadow_start(&voters, &e).await;
                return Err(e);
            }
        };

        // Continuous micro-checkpoint epoch loop.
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
                            .push_one_shadow_epoch(
                                &loop_name,
                                &loop_vid,
                                src_vm_id,
                                &mig_id,
                                &loop_cancelled,
                                &loop_in_flight,
                                &lease,
                                epoch,
                                fence,
                                &shadow_peer,
                                &links.witnesses,
                                disk_path_opt.as_deref(),
                                &mut changes,
                                &mut prev_ram_hashes,
                                &mut prev_disk_hashes,
                                &mut last_disk_meta,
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
                                eprintln!("fabricd: shadow epoch {epoch} for '{loop_name}' failed: {e}");
                                let fence = loop_daemon.fence_for_degrading(&voters, &e.to_string()).await;
                                if let Some(st) = loop_daemon.shadow_sessions.lock().await.get_mut(&loop_name) {
                                    if st.mig_id == mig_id && st.divergence.try_degrade_to_default(fence).is_ok() {
                                        st.degraded_reason = Some(e.to_string());
                                        st.ha_mode = HaMode::DefaultNonLockstep;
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

    /// Set the pace of the next epoch by the one that was just sent, and report how the link copes with it.
    pub(crate) async fn pace_shadow_epochs(&self, vm_name: &str, pacer: &mut EpochPacer, sent: EpochSent) {
        let pace = pacer.record(sent, Instant::now());
        if let Some(st) = self.shadow_sessions.lock().await.get_mut(vm_name) {
            st.divergence.record_epoch_transfer(sent.dirty_bytes, pace.period, pace.keeps_up);
        }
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
        lease: &PrimaryLease,
        epoch: u64,
        fencing_token: u64,
        shadow_peer: &PeerEntry,
        witness_nodes: &[String],
        disk_path: Option<&Path>,
        changes: &mut Unacknowledged,
        prev_ram_hashes: &mut Vec<Option<[u8; 32]>>,
        prev_disk_hashes: &mut Vec<Digest32>,
        last_disk_meta: &mut Option<(u64, std::time::SystemTime)>,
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
        let snap_dir = self.slots.cloud_hypervisor().slot_dir(vm_id).await?.join("shadow-snap");
        let taken = async {
            self.slots.cloud_hypervisor().pause_and_snapshot(vm_id, &snap_dir, false).await?;
            self.collect_swap(vm_id_hex, changes).await
        };
        lease.with_vm_stopped(epoch, taken).await?;

        let ram_path = snap_dir.join("memory-ranges");
        let mut ph = std::mem::take(prev_ram_hashes);
        let (ram_pages, ph_back) = tokio::task::spawn_blocking(move || {
            // Later than the first epoch, a page that is unknown here because a scan failed can hold something at the shadow.
            scan_ram_dirty_pages(&ram_path, &mut ph, epoch == 1).map(|d| (d, ph))
        })
        .await
        .map_err(|e| FabricError::Transport(format!("join shadow ram scan: {e}")))??;
        *prev_ram_hashes = ph_back;
        changes.add_ram_pages(ram_pages);

        if let Some(dp) = disk_path {
            let cur_meta = fs::metadata(dp)
                .ok()
                .and_then(|m| Some((m.len(), m.modified().ok()?)));
            if last_disk_meta.is_none() || cur_meta != *last_disk_meta {
                let dp_c = dp.to_path_buf();
                let mut dh = std::mem::take(prev_disk_hashes);
                let (d, dh_back) = tokio::task::spawn_blocking(move || {
                    read_dirty_disk_blocks_1mb(&dp_c, &mut dh).map(|b| (b, dh))
                })
                .await
                .map_err(|e| FabricError::Transport(format!("join shadow disk diff: {e}")))??;
                *prev_disk_hashes = dh_back;
                *last_disk_meta = cur_meta;
                changes.add_disk_blocks(d);
            }
        }

        // The memory of this epoch does not fit the state of an earlier one.
        let read = |name| fs::read(snap_dir.join(name)).map_err(|e| FabricError::Transport(format!("read {name} of a shadow epoch: {e}")));
        let (config_json, state_json) = (Some(read("config.json")?), Some(read("state.json")?));
        let manifest = self.pack_local_workspace(vm_id_hex).await.ok();
        if let Some(ref m) = manifest {
            for entry in &m.files {
                // Only saves the peer the fetch: it asks the cluster for what it lacks.
                let _ = self.replicate_object_to_peer(shadow_peer, entry.digest).await;
            }
        }

        let dirty_bytes = changes.bytes();
        let collecting = t0.elapsed();

        // The last frame goes with the state of the VM and commits the epoch.
        let mut last = EpochPart::default();
        let mut frames = changes.frames(RAM_PAGES_PER_BATCH).peekable();
        while let Some(part) = frames.next() {
            if cancelled.load(Ordering::SeqCst) {
                return Err(FabricError::InvalidState("shadow session cancelled".into()));
            }
            if frames.peek().is_none() {
                last = part;
                break;
            }
            let EpochPart { ram_pages, disk_blocks, swap_extents } = part;
            let frame = ShadowEpochPushReq {
                vm_name: vm_name.to_string(),
                mig_id: mig_id.to_string(),
                epoch,
                ram_pages,
                disk_blocks,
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
                swap_extents,
            };
            self.call_peer_entry(
                shadow_peer,
                PeerFrameOp::ShadowEpochPush,
                minicbor::to_vec(&frame)
                    .map_err(|e| FabricError::InvalidState(format!("encode shadow batch: {e}")))?,
            )
            .await?;
        }
        drop(frames);
        let EpochPart { ram_pages, disk_blocks, swap_extents } = last;

        if cancelled.load(Ordering::SeqCst) {
            return Err(FabricError::InvalidState("shadow session cancelled".into()));
        }
        let final_frame = ShadowEpochPushReq {
            vm_name: vm_name.to_string(),
            mig_id: mig_id.to_string(),
            epoch,
            ram_pages,
            disk_blocks,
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
            swap_extents,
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

        let sending = t0.elapsed().saturating_sub(collecting);
        if !ack.committed || ack.swap_extents != changes.swap_extent_count() {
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
        let mut guest = self.connect_guest(&resolved_id, &sock).await?;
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
                .vips
                .owner(vm_name_or_id)
                .await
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
            for addr in self.paths.candidates(&peer) {
                let Ok(Ok(mut s)) =
                    tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(&addr)).await
                else {
                    self.paths.record_failure(peer.meta.host_id, &addr);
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
        client: S,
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
        let resume_key = crate::resumable::new_resume_key();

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

        let reconnect = |received| async move {
            let deadline = Instant::now() + Duration::from_secs(45);
            let mut last_error = None;
            while Instant::now() < deadline {
                match self
                    .open_resumable_backend_once(vm_name_or_id, port, stream_id, resume_key, true, received)
                    .await
                {
                    Ok(backend) => return Some(backend),
                    Err(e) => last_error = Some(e.to_string()),
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            eprintln!("fabricd: stream to {vm_name_or_id}:{port} was lost and not resumed: {last_error:?}");
            None
        };
        crate::resumable::relay(client, first_backend, reconnect).await;
    }
}
