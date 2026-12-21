//! Long-running `fabricd` cluster daemon:
//! - Authenticated peer TCP server + outbound peer join (`Ed25519` signed CBOR frames)
//! - Distributed `LocalCasStore` chunk replication & peer fallback fetch (BLAKE3 verified)
//! - Sandboxed `ExecRemote` execution across cluster peers
//! - Unix domain control socket (`fabricd.sock`, mode `0600`) for `fabric` CLI

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use fabric_checkpoint::{CAS_CHUNK_BYTES, LocalCasStore};
use fabric_schema::clock::{BootTime, ClockSourceKind, LeaseTimingPolicy};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Notify};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

use crate::hw_identity::{HardwareKeyBackend, HostIdentityAnchor, load_or_create_host_identity};
use crate::roaming::{FLEET_INVITE_AAD, JoinPolicy, RoamingPhase, RoamingSessionManager};
use crate::workspace::{
    LocalHostCapabilities, WorkspaceBundleManifest, WorkspaceFileEntry, collect_workspace_files,
    compute_workspace_root_digest, validate_safe_rel_path,
};
use fabric_adopt::FabricAdoptBridge;
use fabric_sched::{
    FabricScheduler, HostCapacityProfile, SynchronicityClass, WorkloadPlacementRequest,
};
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::guest_rpc::{
    GUEST_AGENT_VSOCK_PORT, GuestAgentReq, GuestAgentResp, GuestFleetReq, GuestFleetResp,
    GuestPeerSummary, HOST_FLEET_VSOCK_PORT,
};
use fabric_schema::identity::{EntityId, FabricId, FaultDomainTuple};
use fabric_schema::runtime::{AttestationProfile, RuntimeId};
use fabric_traits::kvm_internal::VmmDriver;
use fabric_traits::{AdoptionPosture, HostAdoptionBridge};
use fabric_vmm::LocalSandboxVmmDriver;
use fabric_vmm::cloud_hypervisor::{CloudHypervisorDriver, LiveKvmVmSpec};

const MAX_DAEMON_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Upper bound on one live `core.vz` guest run: the driver stops the guest when it elapses.
#[cfg(target_os = "macos")]
const LIVE_VZ_TIMEOUT_SECS: u64 = 600;
const PEER_SIGN_DOMAIN: &[u8] = b"fabric/daemon-peer-rpc/v1";
const MANIFEST_MAGIC: [u8; 4] = *b"FM7C";

/// Configuration for starting a `FabricDaemon` instance.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub node_name: String,
    pub listen_addr: SocketAddr,
    pub socket_path: PathBuf,
    pub bootstrap_peers: Vec<String>,
}

/// Metadata exchanged during mutually-authenticated `PeerHello` / `PeerHelloAck`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PeerMeta {
    #[n(1)]
    pub node_name: String,
    #[n(2)]
    pub host_id: HostId,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub hw_pubkey: [u8; 32],
    #[n(4)]
    pub os: String,
    #[n(5)]
    pub arch: String,
    #[n(6)]
    pub clock_source: ClockSourceKind,
    #[n(7)]
    pub listen_addr: String,
    #[n(8)]
    pub runtimes: Option<Vec<String>>,
    #[n(9)]
    pub gpus: Option<Vec<String>>,
    #[n(10)]
    pub default_kernel: Option<String>,
    #[n(11)]
    pub default_initrd: Option<String>,
    #[n(12)]
    pub cpu_cores: Option<u32>,
    #[n(13)]
    pub mem_total_bytes: Option<u64>,
    #[n(14)]
    pub default_rootfs: Option<String>,
}

/// Live status snapshot returned by `DaemonControlReq::Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct DaemonStatusReport {
    #[n(1)]
    pub node_name: String,
    #[n(2)]
    pub host_id_hex: String,
    #[n(3)]
    pub fabric_id_hex: String,
    #[n(4)]
    pub os: String,
    #[n(5)]
    pub arch: String,
    #[n(6)]
    pub clock_source: ClockSourceKind,
    #[n(7)]
    pub boot_time_ms: u64,
    #[n(8)]
    pub persisted_gen: u64,
    #[n(9)]
    pub fsync_epoch: u64,
    #[n(10)]
    pub hardware_backend: HardwareKeyBackend,
    #[n(11)]
    pub hardware_backed: bool,
    #[n(12)]
    pub listen_addr: String,
    #[n(13)]
    pub socket_path: String,
    #[n(14)]
    pub peers: Vec<PeerMeta>,
}

/// Output of local or peer-routed `ExecRemote` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct RemoteExecOutcome {
    #[n(1)]
    pub exit_code: i32,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub stdout: Vec<u8>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub stderr: Vec<u8>,
    #[n(4)]
    pub executed_on_host_id: HostId,
    #[n(5)]
    pub executed_on_node: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct CasObjectManifest {
    #[cbor(n(1), with = "minicbor::bytes")]
    magic: [u8; 4],
    #[n(2)]
    total_bytes: u64,
    #[n(3)]
    payload_digest: Digest32,
    #[n(4)]
    chunks: Vec<Digest32>,
}

/// Operations on the `fabricd.sock` Unix control socket.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum DaemonControlReq {
    #[n(0)]
    Status,
    #[n(1)]
    Peers,
    #[n(2)]
    JoinPeer {
        #[n(0)]
        addr: String,
    },
    #[n(3)]
    CasPut {
        #[cbor(n(0), with = "minicbor::bytes")]
        data: Vec<u8>,
    },
    #[n(4)]
    CasGet {
        #[n(0)]
        digest: Digest32,
    },
    #[n(5)]
    ExecRemote {
        #[n(0)]
        target_peer: Option<String>,
        #[n(1)]
        command: Vec<String>,
        #[n(2)]
        timeout_secs: u64,
    },
    #[n(6)]
    Shutdown,
    #[n(7)]
    VmBoot {
        #[n(0)]
        kernel_path: String,
        #[n(1)]
        initrd_path: Option<String>,
        #[n(2)]
        cmdline: String,
        #[n(3)]
        vcpus: u32,
        #[n(4)]
        memory_bytes: u64,
        #[n(5)]
        runtime_id: Option<String>,
    },
    #[n(8)]
    VmList,
    #[n(9)]
    VmSnapshot {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        snap_name: String,
    },
    #[n(10)]
    VmStop {
        #[n(0)]
        vm_id_hex: String,
    },
    #[n(11)]
    RoamingUntether {
        #[n(0)]
        session_id: String,
        #[n(1)]
        hydration_dir: Option<String>,
        #[n(2)]
        offline_retention_ttl_ms: Option<u64>,
    },
    #[n(12)]
    RoamingTether {
        #[n(0)]
        session_id: String,
        #[n(1)]
        target_fabric_id_hex: String,
        #[n(2)]
        hydration_dir: Option<String>,
        #[n(3)]
        explicit_approval: bool,
    },
    #[n(13)]
    AdoptPath {
        #[n(0)]
        host_path: String,
        #[cbor(n(1), with = "minicbor::bytes")]
        grant_cbor: Vec<u8>,
    },
    #[n(14)]
    AdoptWatch {
        #[n(0)]
        host_path: String,
    },
    #[n(15)]
    HostPreemptPoll,
    /// Wait up to `timeout_ms` for a live guest to power off, then return its serial output.
    #[n(16)]
    VmWait {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        timeout_ms: u64,
    },
    /// Boot a persistent interactive microVM with `AF_VSOCK` guest agent and shared `/workspace`.
    #[n(17)]
    VmBootInteractive {
        #[n(0)]
        kernel_path: String,
        #[n(1)]
        initrd_path: Option<String>,
        #[n(2)]
        cmdline: String,
        #[n(3)]
        vcpus: u32,
        #[n(4)]
        memory_bytes: u64,
        #[n(5)]
        runtime_id: Option<String>,
        #[n(6)]
        workspace_dir: Option<String>,
        #[n(7)]
        enable_rosetta: bool,
        #[n(8)]
        vm_name: Option<String>,
        #[n(9)]
        rootfs_image: Option<String>,
        #[n(10)]
        persistent: Option<bool>,
    },
    /// Execute a command inside an interactive microVM over `AF_VSOCK`.
    #[n(18)]
    VmExec {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        argv: Vec<String>,
        #[n(2)]
        cwd: Option<String>,
        #[n(3)]
        env: Vec<(String, String)>,
        #[cbor(n(4), with = "minicbor::bytes")]
        stdin: Vec<u8>,
    },
    /// Upgrade control socket to a bidirectional `ShellFrame` stream against the guest `AF_VSOCK`.
    #[n(19)]
    VmShell {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        argv: Vec<String>,
        #[n(2)]
        cwd: Option<String>,
        #[n(3)]
        tty: Option<bool>,
        #[n(4)]
        rows: Option<u16>,
        #[n(5)]
        cols: Option<u16>,
    },
    /// Ping the guest `AF_VSOCK` agent inside a running interactive microVM.
    #[n(20)]
    VmPing {
        #[n(0)]
        vm_id_hex: String,
    },
    /// Place and boot an interactive microVM via `FabricScheduler` (local or remote peer).
    #[n(21)]
    VmBootFleet {
        #[n(0)]
        target_peer: Option<String>,
        #[n(1)]
        required_arch: Option<String>,
        #[n(2)]
        required_gpu: bool,
        #[n(3)]
        kernel_path: Option<String>,
        #[n(4)]
        initrd_path: Option<String>,
        #[n(5)]
        cmdline: String,
        #[n(6)]
        vcpus: u32,
        #[n(7)]
        memory_bytes: u64,
        #[n(8)]
        workspace_dir: Option<String>,
        #[n(9)]
        workspace_id: Option<String>,
        #[n(10)]
        enable_rosetta: bool,
        #[n(11)]
        vm_name: Option<String>,
        #[n(12)]
        rootfs_image: Option<String>,
        #[n(13)]
        persistent: Option<bool>,
    },
    /// Migrate a running interactive VM's `/workspace` and session to another fleet peer.
    #[n(22)]
    VmMigrate {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        target_peer: String,
    },
}

/// Live or warm microVM slot tracked by `fabricd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct DaemonVmInfo {
    #[n(1)]
    pub vm_id_hex: String,
    #[n(2)]
    pub runtime_id: String,
    #[n(3)]
    pub state: String,
    #[n(4)]
    pub vcpus: u32,
    #[n(5)]
    pub memory_bytes: u64,
    #[n(6)]
    pub started_at_boot_ms: u64,
    #[n(7)]
    pub last_snapshot_root: Option<Digest32>,
    #[n(8)]
    pub owner_node: Option<String>,
    #[n(9)]
    pub workspace_id: Option<String>,
    #[n(10)]
    pub vm_name: Option<String>,
    #[n(11)]
    pub rootfs_image: Option<String>,
    #[n(12)]
    pub persistent: Option<bool>,
}

/// Responses from `fabricd.sock` control socket.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum DaemonControlResp {
    #[n(0)]
    Status(#[n(0)] DaemonStatusReport),
    #[n(1)]
    Peers(#[n(0)] Vec<PeerMeta>),
    #[n(2)]
    Joined(#[n(0)] PeerMeta),
    #[n(3)]
    CasPutAck {
        #[n(0)]
        manifest_digest: Digest32,
        #[n(1)]
        payload_digest: Digest32,
        #[n(2)]
        replicated_peers: u32,
    },
    #[n(4)]
    CasData {
        #[cbor(n(0), with = "minicbor::bytes")]
        data: Vec<u8>,
    },
    #[n(5)]
    Exec(#[n(0)] RemoteExecOutcome),
    #[n(6)]
    Ack,
    #[n(7)]
    Error {
        #[n(0)]
        message: String,
    },
    #[n(8)]
    VmInfo(#[n(0)] DaemonVmInfo),
    #[n(9)]
    VmList(#[n(0)] Vec<DaemonVmInfo>),
    #[n(10)]
    VmSnapshotted {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        snapshot_root: Digest32,
    },
    #[n(11)]
    Untethered {
        #[n(0)]
        session_id: String,
        #[n(1)]
        hydrated_cas_root: Digest32,
        #[n(2)]
        stripped_secrets: Vec<String>,
    },
    #[n(12)]
    Tethered {
        #[n(0)]
        session_id: String,
        #[n(1)]
        standalone_deprecated: bool,
        #[n(2)]
        fleet_wg_vip: String,
        #[n(3)]
        new_key_epoch: u64,
        #[n(4)]
        merged_paths: Vec<String>,
        #[n(5)]
        conflict_paths: Vec<String>,
        #[n(6)]
        used_two_way_fallback: bool,
    },
    #[n(13)]
    Adopted {
        #[n(0)]
        host_path: String,
        #[n(1)]
        root_digest: Digest32,
    },
    #[n(14)]
    Mutations(#[n(0)] Vec<String>),
    #[n(15)]
    PreemptSignals(#[n(0)] Vec<String>),
    /// Guest console output so far; `exited` is false when the wait timed out first.
    #[n(16)]
    VmOutput {
        #[n(0)]
        exited: bool,
        #[n(1)]
        serial: String,
    },
    #[n(17)]
    VmPong {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        kernel: String,
        #[n(2)]
        arch: String,
        #[n(3)]
        workspace_mounted: bool,
    },
    #[n(18)]
    GuestExec {
        #[n(0)]
        exit_code: i32,
        #[cbor(n(1), with = "minicbor::bytes")]
        stdout: Vec<u8>,
        #[cbor(n(2), with = "minicbor::bytes")]
        stderr: Vec<u8>,
    },
    #[n(19)]
    StreamReady,
    #[n(20)]
    VmMigrated {
        #[n(0)]
        old_vm_id_hex: String,
        #[n(1)]
        new_vm_id_hex: String,
        #[n(2)]
        source_node: String,
        #[n(3)]
        target_node: String,
        #[n(4)]
        workspace_root_hex: String,
        #[n(5)]
        files_migrated: u32,
    },
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
enum PeerFrameOp {
    #[n(1)]
    PeerHello = 1,
    #[n(2)]
    PeerHelloAck = 2,
    #[n(3)]
    CasPutChunk = 3,
    #[n(4)]
    CasGetChunk = 4,
    #[n(5)]
    ExecRun = 5,
    #[n(6)]
    ExecResult = 6,
    #[n(7)]
    Ack = 7,
    #[n(8)]
    Error = 8,
    #[n(9)]
    VmBootRemote = 9,
    #[n(10)]
    VmListRemote = 10,
    #[n(11)]
    VmPingRemote = 11,
    #[n(12)]
    VmExecRemote = 12,
    #[n(13)]
    VmStopRemote = 13,
    #[n(14)]
    VmShellRemote = 14,
    #[n(15)]
    WorkspacePackRemote = 15,
    #[n(16)]
    WorkspaceHydrateRemote = 16,
    #[n(17)]
    PeerList = 17,
    #[n(18)]
    PeerTcpTunnel = 18,
    #[n(19)]
    WorkspaceSyncPush = 19,
    #[n(20)]
    GpuDispatchRemote = 20,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct PeerTcpTunnelReq {
    #[n(0)]
    vm_id: Option<String>,
    #[n(1)]
    addr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct WorkspaceSyncPushReq {
    #[n(0)]
    workspace_id: Option<String>,
    #[n(1)]
    manifest: WorkspaceBundleManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct GpuDispatchReq {
    #[n(0)]
    backend: Option<String>,
    #[n(1)]
    op: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct GpuDispatchResp {
    #[n(0)]
    executed_on_node: String,
    #[n(1)]
    backend: String,
    #[n(2)]
    device_name: String,
    #[n(3)]
    payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RemoteVmBootReq {
    #[n(0)]
    kernel_path: Option<String>,
    #[n(1)]
    initrd_path: Option<String>,
    #[n(2)]
    cmdline: String,
    #[n(3)]
    vcpus: u32,
    #[n(4)]
    memory_bytes: u64,
    #[n(5)]
    runtime_id: Option<String>,
    #[n(6)]
    workspace_dir: Option<String>,
    #[n(7)]
    workspace_id: Option<String>,
    #[n(8)]
    enable_rosetta: bool,
    #[n(9)]
    vm_name: Option<String>,
    #[n(10)]
    rootfs_image: Option<String>,
    #[n(11)]
    persistent: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RemoteVmExecReq {
    #[n(0)]
    vm_id_hex: String,
    #[n(1)]
    argv: Vec<String>,
    #[n(2)]
    cwd: Option<String>,
    #[n(3)]
    env: Vec<(String, String)>,
    #[cbor(n(4), with = "minicbor::bytes")]
    stdin: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RemoteVmShellReq {
    #[n(0)]
    vm_id_hex: String,
    #[n(1)]
    argv: Vec<String>,
    #[n(2)]
    cwd: Option<String>,
    #[n(3)]
    tty: Option<bool>,
    #[n(4)]
    rows: Option<u16>,
    #[n(5)]
    cols: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct WorkspaceHydrateReq {
    #[n(0)]
    vm_id_hex: String,
    #[n(1)]
    manifest: WorkspaceBundleManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct PeerFrameEnvelope {
    #[n(1)]
    request_id: u64,
    #[n(2)]
    sender_host_id: HostId,
    #[cbor(n(3), with = "minicbor::bytes")]
    sender_pubkey: [u8; 32],
    #[n(4)]
    op: PeerFrameOp,
    #[cbor(n(5), with = "minicbor::bytes")]
    payload: Vec<u8>,
    #[cbor(n(6), with = "minicbor::bytes")]
    signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct CasPutChunkPayload {
    #[n(1)]
    digest: Digest32,
    #[cbor(n(2), with = "minicbor::bytes")]
    data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct ExecRunPayload {
    #[n(1)]
    command: Vec<String>,
    #[n(2)]
    timeout_secs: u64,
    #[n(3)]
    workspace_manifest: Option<WorkspaceBundleManifest>,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn peer_frame_signing_digest(
    request_id: u64,
    sender_host_id: &HostId,
    sender_pubkey: &[u8; 32],
    op: PeerFrameOp,
    payload: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(PEER_SIGN_DOMAIN);
    h.update(&request_id.to_be_bytes());
    h.update(&sender_host_id.0);
    h.update(sender_pubkey);
    h.update(&[op as u8]);
    let len_u64 = u64::try_from(payload.len()).unwrap_or(u64::MAX);
    h.update(&len_u64.to_be_bytes());
    h.update(payload);
    *h.finalize().as_bytes()
}

fn sign_peer_frame(
    identity: &HostIdentityAnchor,
    request_id: u64,
    op: PeerFrameOp,
    payload: Vec<u8>,
) -> PeerFrameEnvelope {
    let sk = identity.signing_key();
    let digest = peer_frame_signing_digest(
        request_id,
        &identity.host_id,
        &identity.hw_pubkey,
        op,
        &payload,
    );
    let sig = sk.sign(&digest);
    PeerFrameEnvelope {
        request_id,
        sender_host_id: identity.host_id,
        sender_pubkey: identity.hw_pubkey,
        op,
        payload,
        signature: sig.to_bytes(),
    }
}

fn verify_peer_frame(env: &PeerFrameEnvelope) -> FabricResult<()> {
    if HostId(env.sender_pubkey) != env.sender_host_id {
        return Err(FabricError::Denied(
            "peer frame sender_host_id does not match sender_pubkey".into(),
        ));
    }
    let vk = VerifyingKey::from_bytes(&env.sender_pubkey)
        .map_err(|e| FabricError::Denied(format!("invalid peer ed25519 pubkey: {e}")))?;
    let digest = peer_frame_signing_digest(
        env.request_id,
        &env.sender_host_id,
        &env.sender_pubkey,
        env.op,
        &env.payload,
    );
    let sig = Signature::from_bytes(&env.signature);
    vk.verify(&digest, &sig)
        .map_err(|e| FabricError::Denied(format!("invalid peer frame signature: {e}")))
}

async fn write_framed_bytes<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> FabricResult<()> {
    if bytes.len() > MAX_DAEMON_FRAME_LEN {
        return Err(FabricError::InvalidState(format!(
            "frame size {} exceeds limit {MAX_DAEMON_FRAME_LEN}",
            bytes.len()
        )));
    }
    let len_u32 = u32::try_from(bytes.len())
        .map_err(|_| FabricError::InvalidState("frame length overflow".into()))?;
    writer
        .write_all(&len_u32.to_be_bytes())
        .await
        .map_err(|e| FabricError::Transport(format!("write frame len: {e}")))?;
    writer
        .write_all(bytes)
        .await
        .map_err(|e| FabricError::Transport(format!("write frame body: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| FabricError::Transport(format!("flush frame: {e}")))
}

async fn read_framed_bytes<R: AsyncReadExt + Unpin>(reader: &mut R) -> FabricResult<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| FabricError::Transport(format!("read frame len: {e}")))?;
    let body_len = u32::from_be_bytes(len_buf) as usize;
    if body_len == 0 || body_len > MAX_DAEMON_FRAME_LEN {
        return Err(FabricError::InvalidState(format!(
            "invalid frame length {body_len}"
        )));
    }
    let mut buf = vec![0u8; body_len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| FabricError::Transport(format!("read frame body: {e}")))?;
    Ok(buf)
}

#[derive(Debug, Clone)]
pub struct PeerEntry {
    pub meta: PeerMeta,
    pub connect_addr: String,
}

/// Final result of a blocking `core.vz` boot: the guest's serial output, or the driver error.
type VzOutcome = Result<String, String>;

#[derive(Debug, Clone)]
struct RemoteVmRoute {
    owner_node: String,
    connect_addr: String,
    info: DaemonVmInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistentVmRecord {
    vm_name: String,
    kernel_path: String,
    initrd_path: Option<String>,
    rootfs_image: Option<String>,
    cmdline: String,
    vcpus: u32,
    memory_bytes: u64,
    workspace_dir: Option<String>,
    workspace_id: Option<String>,
    enable_rosetta: bool,
}

enum VmLocation {
    Local(String),
    Remote(Box<RemoteVmRoute>),
}

#[derive(Debug, Clone)]
struct TrackedDaemonVm {
    vm_id: [u8; 16],
    info: DaemonVmInfo,
    live_ch: bool,
    /// Present for a live `core.vz` batch guest; carries the outcome once the guest powers off.
    vz_outcome: Option<tokio::sync::watch::Receiver<Option<VzOutcome>>>,
    /// Present for a live interactive `core.vz` guest on macOS.
    live_vz: Option<Arc<fabric_macos_ffi::vz_driver::LiveVzVmHandle>>,
    /// Host `AF_UNIX` vsock proxy socket speaking Cloud Hypervisor `CONNECT <port>\n` handshake.
    vsock_socket: Option<PathBuf>,
    /// Host `AF_UNIX` listener socket (`{vsock_socket}_5001`) serving guest-to-host fleet RPCs.
    fleet_socket: Option<PathBuf>,
    /// Shutdown signal stopping the per-VM `HOST_FLEET_VSOCK_PORT` accept task.
    fleet_shutdown: Option<Arc<Notify>>,
    /// Shared host workspace directory mounted at `/workspace` inside the guest.
    workspace_dir: Option<PathBuf>,
    /// Temporary cloned ext4 rootfs image removed on stop (never set for persistent disks).
    ephemeral_rootfs: Option<PathBuf>,
    interactive: bool,
}

/// Long-running cluster daemon owning CAS storage, identity anchor, peer TCP RPC,
/// live/warm microVM drivers, and the local Unix control socket (`fabricd.sock`).
#[derive(Clone)]
pub struct FabricDaemon {
    config: DaemonConfig,
    identity: HostIdentityAnchor,
    host_caps: Arc<LocalHostCapabilities>,
    cas: Arc<LocalCasStore>,
    peers: Arc<AsyncMutex<BTreeMap<HostId, PeerEntry>>>,
    remote_vms: Arc<AsyncMutex<BTreeMap<String, RemoteVmRoute>>>,
    ch_driver: Arc<CloudHypervisorDriver>,
    sandbox_driver: Arc<LocalSandboxVmmDriver>,
    vms: Arc<AsyncMutex<BTreeMap<String, TrackedDaemonVm>>>,
    roaming: Arc<RoamingSessionManager>,
    adopt: Arc<FabricAdoptBridge>,
    req_seq: Arc<AtomicU64>,
    listen_addr: SocketAddr,
    advertise_addr: String,
    shutdown_notify: Arc<Notify>,
}

impl std::fmt::Debug for FabricDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FabricDaemon")
            .field("node_name", &self.identity.node_name)
            .field("host_id", &self.identity.host_id)
            .field("listen_addr", &self.listen_addr)
            .field("socket_path", &self.config.socket_path)
            .finish()
    }
}

impl FabricDaemon {
    /// Start `FabricDaemon`, bind TCP + Unix sockets, join bootstrap peers, and spawn accept loops.
    pub async fn start(config: DaemonConfig) -> FabricResult<Self> {
        Self::start_with_advertise(config, std::env::var("FABRIC_ADVERTISE_ADDR").ok()).await
    }

    /// Start `FabricDaemon` advertising an explicit public `host:port` peer address in `PeerHello`/`PeerList`.
    pub async fn start_with_advertise(
        config: DaemonConfig,
        advertise_addr: Option<String>,
    ) -> FabricResult<Self> {
        fs::create_dir_all(&config.state_dir)
            .map_err(|e| FabricError::Transport(format!("create state_dir: {e}")))?;
        fs::create_dir_all(config.state_dir.join("exec-work"))
            .map_err(|e| FabricError::Transport(format!("create exec-work dir: {e}")))?;
        fs::create_dir_all(config.state_dir.join("roaming"))
            .map_err(|e| FabricError::Transport(format!("create roaming dir: {e}")))?;

        let identity = load_or_create_host_identity(&config.state_dir, &config.node_name)?;
        let cas = Arc::new(LocalCasStore::open(
            &config.state_dir,
            LeaseTimingPolicy::default(),
        )?);

        let tcp_listener = TcpListener::bind(config.listen_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("bind fabricd tcp: {e}")))?;
        let bound_addr = tcp_listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("fabricd local_addr: {e}")))?;

        #[cfg(unix)]
        let unix_listener = {
            if let Some(parent) = config.socket_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| FabricError::Transport(format!("mkdir socket parent: {e}")))?;
            }
            if config.socket_path.exists() {
                let _ = fs::remove_file(&config.socket_path);
            }
            let ul = UnixListener::bind(&config.socket_path)
                .map_err(|e| FabricError::Transport(format!("bind fabricd.sock: {e}")))?;
            fs::set_permissions(&config.socket_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| FabricError::Transport(format!("chmod fabricd.sock: {e}")))?;
            ul
        };

        let ch_bin = if Path::new("/usr/local/bin/cloud-hypervisor").is_file() {
            PathBuf::from("/usr/local/bin/cloud-hypervisor")
        } else {
            PathBuf::from("cloud-hypervisor")
        };
        let ch_driver = Arc::new(CloudHypervisorDriver::open(&config.state_dir, ch_bin)?);
        let sandbox_driver = Arc::new(LocalSandboxVmmDriver::open(&config.state_dir, 4, 4096)?);

        let roaming = Arc::new(RoamingSessionManager::default());
        let adopt = Arc::new(FabricAdoptBridge::default());

        let daemon = Self {
            config: config.clone(),
            identity,
            host_caps: Arc::new(LocalHostCapabilities::probe()),
            cas,
            peers: Arc::new(AsyncMutex::new(BTreeMap::new())),
            remote_vms: Arc::new(AsyncMutex::new(BTreeMap::new())),
            ch_driver,
            sandbox_driver,
            vms: Arc::new(AsyncMutex::new(BTreeMap::new())),
            roaming,
            adopt,
            req_seq: Arc::new(AtomicU64::new(1)),
            listen_addr: bound_addr,
            advertise_addr: advertise_addr
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| bound_addr.to_string()),
            shutdown_notify: Arc::new(Notify::new()),
        };

        let tcp_daemon = daemon.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = tcp_daemon.shutdown_notify.notified() => break,
                    res = tcp_listener.accept() => {
                        let Ok((stream, _)) = res else { break; };
                        let d = tcp_daemon.clone();
                        tokio::spawn(async move {
                            let _ = stream.set_nodelay(true);
                            let _ = d.serve_peer_stream(stream).await;
                        });
                    }
                }
            }
        });

        #[cfg(unix)]
        {
            let unix_daemon = daemon.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = unix_daemon.shutdown_notify.notified() => break,
                        res = unix_listener.accept() => {
                            let Ok((stream, _)) = res else { break; };
                            let d = unix_daemon.clone();
                            tokio::spawn(async move {
                                let _ = d.serve_unix_control(stream).await;
                            });
                        }
                    }
                }
            });
        }

        for peer_addr in &config.bootstrap_peers {
            if let Err(e) = daemon.join_peer(peer_addr).await {
                eprintln!("fabricd: initial join to {peer_addr} deferred: {e}");
            }
        }

        let gossip_daemon = daemon.clone();
        tokio::spawn(async move {
            let mut first = true;
            loop {
                let wait = if first {
                    first = false;
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(5)
                };
                tokio::select! {
                    () = gossip_daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(wait) => {
                        gossip_daemon.reconcile_peers_once().await;
                    }
                }
            }
        });

        let reconcile_daemon = daemon.clone();
        tokio::spawn(async move {
            let records = reconcile_daemon.load_persistent_vm_records();
            for rec in records {
                eprintln!(
                    "fabricd: auto-reconciling persistent vm '{}' (rootfs={:?})",
                    rec.vm_name, rec.rootfs_image
                );
                if let Err(e) = reconcile_daemon
                    .vm_boot_interactive(
                        rec.kernel_path,
                        rec.initrd_path,
                        rec.cmdline,
                        rec.vcpus,
                        rec.memory_bytes,
                        None,
                        rec.workspace_dir,
                        rec.workspace_id,
                        rec.enable_rosetta,
                        Some(rec.vm_name.clone()),
                        rec.rootfs_image,
                        true,
                    )
                    .await
                {
                    eprintln!(
                        "fabricd: failed to auto-reconcile persistent vm '{}': {e}",
                        rec.vm_name
                    );
                }
            }
        });

        Ok(daemon)
    }

    /// Re-join missing bootstrap peers and discover transitive peers via `PeerFrameOp::PeerList`.
    pub async fn reconcile_peers_once(&self) {
        let local_ip_is_loopback = self.listen_addr.ip().is_loopback();
        let known_addrs: Vec<String> = self
            .peers
            .lock()
            .await
            .values()
            .map(|p| p.connect_addr.clone())
            .collect();
        for addr in &self.config.bootstrap_peers {
            if !known_addrs.iter().any(|k| k == addr) {
                let _ = self.join_peer(addr).await;
            }
        }
        let snapshot: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        for peer in snapshot {
            let Ok(resp) = self
                .call_peer_addr(&peer.connect_addr, PeerFrameOp::PeerList, Vec::new())
                .await
            else {
                continue;
            };
            let Ok(listed) = minicbor::decode::<Vec<PeerMeta>>(&resp.payload) else {
                continue;
            };
            for candidate in listed {
                if candidate.host_id == self.identity.host_id {
                    continue;
                }
                if candidate.listen_addr.is_empty()
                    || !candidate.listen_addr.contains(':')
                    || candidate.listen_addr == self.advertise_addr
                    || candidate.listen_addr == self.listen_addr.to_string()
                    || candidate.listen_addr.starts_with("0.0.0.0:")
                    || candidate.listen_addr.starts_with("[::]:")
                {
                    continue;
                }
                if let Ok(parsed) = candidate.listen_addr.parse::<SocketAddr>() {
                    if parsed.ip().is_unspecified()
                        || (!local_ip_is_loopback && parsed.ip().is_loopback())
                        || parsed == self.listen_addr
                    {
                        continue;
                    }
                }
                let already = self.peers.lock().await.contains_key(&candidate.host_id);
                if !already {
                    let _ = self.join_peer(&candidate.listen_addr).await;
                }
            }
        }
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    pub fn identity(&self) -> &HostIdentityAnchor {
        &self.identity
    }

    pub fn local_meta(&self) -> PeerMeta {
        PeerMeta {
            node_name: self.identity.node_name.clone(),
            host_id: self.identity.host_id,
            hw_pubkey: self.identity.hw_pubkey,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            clock_source: ClockSourceKind::host_default(),
            listen_addr: self.advertise_addr.clone(),
            runtimes: Some(self.host_caps.runtimes.clone()),
            gpus: Some(self.host_caps.gpus.clone()),
            default_kernel: self.host_caps.default_kernel.clone(),
            default_initrd: self.host_caps.default_initrd.clone(),
            cpu_cores: Some(self.host_caps.cpu_cores),
            mem_total_bytes: Some(self.host_caps.mem_total_bytes),
            default_rootfs: self.host_caps.default_rootfs.clone(),
        }
    }

    /// Wait until shutdown is triggered via control RPC or external signal.
    pub async fn wait_shutdown(&self) {
        self.shutdown_notify.notified().await;
    }

    /// Signal clean daemon shutdown and remove `fabricd.sock`.
    pub fn shutdown(&self) {
        self.shutdown_notify.notify_waiters();
        #[cfg(unix)]
        if self.config.socket_path.exists() {
            let _ = fs::remove_file(&self.config.socket_path);
        }
    }

    /// Return current daemon status including clock source, hardware backend, and joined peers.
    pub async fn status(&self) -> DaemonStatusReport {
        let peers = self
            .peers
            .lock()
            .await
            .values()
            .map(|p| p.meta.clone())
            .collect();
        DaemonStatusReport {
            node_name: self.identity.node_name.clone(),
            host_id_hex: hex_encode(&self.identity.host_id.0),
            fabric_id_hex: self.identity.fabric_id.to_hex(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            clock_source: ClockSourceKind::host_default(),
            boot_time_ms: BootTime::now().as_millis(),
            persisted_gen: self.cas.persisted_gen().await,
            fsync_epoch: self.cas.latest_fsync_epoch().await,
            hardware_backend: self.identity.backend,
            hardware_backed: self.identity.hardware_backed,
            listen_addr: self.advertise_addr.clone(),
            socket_path: self.config.socket_path.display().to_string(),
            peers,
        }
    }

    /// Connect to a remote peer TCP address and complete authenticated `PeerHello` exchange.
    pub async fn join_peer(&self, addr: &str) -> FabricResult<PeerMeta> {
        let hello_bytes = minicbor::to_vec(self.local_meta())
            .map_err(|e| FabricError::InvalidState(format!("encode hello: {e}")))?;
        let resp = self
            .call_peer_addr(addr, PeerFrameOp::PeerHello, hello_bytes)
            .await?;
        let peer_meta: PeerMeta = minicbor::decode(&resp.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode hello ack: {e}")))?;
        if peer_meta.host_id != resp.sender_host_id || peer_meta.hw_pubkey != resp.sender_pubkey {
            return Err(FabricError::Denied("peer metadata identity mismatch".into()));
        }
        self.peers.lock().await.insert(
            peer_meta.host_id,
            PeerEntry {
                meta: peer_meta.clone(),
                connect_addr: addr.to_string(),
            },
        );
        Ok(peer_meta)
    }

    /// Store payload as `4 KB` BLAKE3 chunks + manifest locally and replicate to connected peers.
    pub async fn cas_put(&self, data: &[u8]) -> FabricResult<(Digest32, Digest32, u32)> {
        let payload_digest = Digest32(*blake3::hash(data).as_bytes());
        let mut chunks = Vec::new();
        for slice in data.chunks(CAS_CHUNK_BYTES) {
            chunks.push(self.cas.put_chunk(slice)?);
        }
        if chunks.is_empty() {
            chunks.push(self.cas.put_chunk(&[])?);
        }
        let manifest = CasObjectManifest {
            magic: MANIFEST_MAGIC,
            total_bytes: u64::try_from(data.len())
                .map_err(|_| FabricError::InvalidState("cas payload overflow".into()))?,
            payload_digest,
            chunks: chunks.clone(),
        };
        let manifest_bytes = minicbor::to_vec(&manifest)
            .map_err(|e| FabricError::InvalidState(format!("encode cas manifest: {e}")))?;
        let manifest_digest = self.cas.put_chunk(&manifest_bytes)?;
        self.cas.bump_fsync_epoch().await?;

        let peers_snapshot: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        let mut replicated_peers = 0u32;
        for peer in peers_snapshot {
            let mut peer_ok = true;
            for ch in &chunks {
                let raw = self.cas.get_chunk(*ch)?;
                if self.push_chunk_to_addr(&peer.connect_addr, *ch, raw).await.is_err() {
                    peer_ok = false;
                    break;
                }
            }
            if peer_ok
                && self
                    .push_chunk_to_addr(&peer.connect_addr, manifest_digest, manifest_bytes.clone())
                    .await
                    .is_ok()
            {
                replicated_peers = replicated_peers.saturating_add(1);
            }
        }
        Ok((manifest_digest, payload_digest, replicated_peers))
    }

    async fn push_chunk_to_addr(
        &self,
        addr: &str,
        digest: Digest32,
        data: Vec<u8>,
    ) -> FabricResult<()> {
        let req = CasPutChunkPayload { digest, data };
        let req_bytes = minicbor::to_vec(&req)
            .map_err(|e| FabricError::InvalidState(format!("encode CasPutChunk: {e}")))?;
        let resp = self
            .call_peer_addr(addr, PeerFrameOp::CasPutChunk, req_bytes)
            .await?;
        if resp.op != PeerFrameOp::Ack {
            return Err(FabricError::Transport("unexpected chunk put reply".into()));
        }
        Ok(())
    }

    async fn fetch_verified_chunk(&self, digest: Digest32) -> FabricResult<Vec<u8>> {
        if let Ok(local) = self.cas.get_chunk(digest) {
            if *blake3::hash(&local).as_bytes() == digest.0 {
                return Ok(local);
            }
            return Err(FabricError::InvalidState(format!(
                "local CAS chunk corrupt for {}",
                hex_encode(&digest.0)
            )));
        }

        let peers_snapshot: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        let req_bytes = minicbor::to_vec(digest)
            .map_err(|e| FabricError::InvalidState(format!("encode CasGetChunk: {e}")))?;
        for peer in peers_snapshot {
            if let Ok(resp) = self
                .call_peer_addr(&peer.connect_addr, PeerFrameOp::CasGetChunk, req_bytes.clone())
                .await
            {
                if *blake3::hash(&resp.payload).as_bytes() != digest.0 {
                    return Err(FabricError::Denied(format!(
                        "peer {} returned corrupted chunk for {}",
                        peer.meta.node_name,
                        hex_encode(&digest.0)
                    )));
                }
                let _ = self.cas.put_chunk(&resp.payload);
                return Ok(resp.payload);
            }
        }
        Err(FabricError::NotFound(format!(
            "chunk {} missing locally and on {} peer(s)",
            hex_encode(&digest.0),
            self.peers.lock().await.len()
        )))
    }

    /// Retrieve a CAS object or raw verified chunk locally or via connected cluster peers.
    pub async fn cas_get(&self, digest: Digest32) -> FabricResult<Vec<u8>> {
        let root_bytes = self.fetch_verified_chunk(digest).await?;
        if let Ok(manifest) = minicbor::decode::<CasObjectManifest>(&root_bytes) {
            if manifest.magic == MANIFEST_MAGIC {
                let cap = usize::try_from(manifest.total_bytes).unwrap_or(0);
                let mut assembled = Vec::with_capacity(cap);
                for ch in &manifest.chunks {
                    let part = self.fetch_verified_chunk(*ch).await?;
                    assembled.extend_from_slice(&part);
                }
                if *blake3::hash(&assembled).as_bytes() != manifest.payload_digest.0 {
                    return Err(FabricError::Denied(
                        "assembled CAS object failed BLAKE3 payload_digest check".into(),
                    ));
                }
                return Ok(assembled);
            }
        }
        Ok(root_bytes)
    }

    async fn resolve_target_peer(&self, target: &str) -> FabricResult<PeerEntry> {
        let peers = self.peers.lock().await;
        for entry in peers.values() {
            let hex_id = hex_encode(&entry.meta.host_id.0);
            if entry.meta.node_name == target || hex_id.starts_with(target) {
                return Ok(entry.clone());
            }
        }
        Err(FabricError::NotFound(format!("unknown peer target '{target}'")))
    }

    async fn run_local_sandboxed_exec(
        &self,
        command: &[String],
        timeout_secs: u64,
        workspace_manifest: Option<&WorkspaceBundleManifest>,
    ) -> FabricResult<RemoteExecOutcome> {
        if command.is_empty() {
            return Err(FabricError::InvalidState(
                "remote exec command must not be empty".into(),
            ));
        }
        let work_root = self.config.state_dir.join("exec-work");
        fs::create_dir_all(&work_root)
            .map_err(|e| FabricError::Transport(format!("create exec-work: {e}")))?;

        let temp_run_dir = if let Some(manifest) = workspace_manifest {
            let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
            let run_dir = work_root.join(format!("ws-{seq}"));
            let _ = fs::remove_dir_all(&run_dir);
            fs::create_dir_all(&run_dir)
                .map_err(|e| FabricError::Transport(format!("create exec workspace: {e}")))?;
            for entry in &manifest.files {
                let safe_rel = validate_safe_rel_path(&entry.rel_path)?;
                let target = run_dir.join(safe_rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        FabricError::Transport(format!("mkdir exec parent: {e}"))
                    })?;
                }
                let data = self.cas_get(entry.digest).await?;
                fs::write(&target, &data).map_err(|e| {
                    FabricError::Transport(format!("write {}: {e}", target.display()))
                })?;
                #[cfg(unix)]
                {
                    let _ = fs::set_permissions(
                        &target,
                        std::fs::Permissions::from_mode(entry.mode & 0o777),
                    );
                }
            }
            Some(run_dir)
        } else {
            None
        };

        let work_dir = temp_run_dir.as_deref().unwrap_or(&work_root);
        let mut cmd = tokio::process::Command::new(&command[0]);
        cmd.args(&command[1..]);
        cmd.current_dir(work_dir);
        cmd.env_clear();
        cmd.env(
            "PATH",
            std::env::var_os("PATH")
                .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into()),
        );
        cmd.env("HOME", &self.config.state_dir);
        cmd.env("TMPDIR", std::env::temp_dir());

        let dur = Duration::from_secs(timeout_secs.clamp(1, 300));
        let res = tokio::time::timeout(dur, cmd.output()).await;
        if let Some(ref run_dir) = temp_run_dir {
            let _ = fs::remove_dir_all(run_dir);
        }
        let output = res
            .map_err(|_| FabricError::Transport("sandboxed remote exec timed out".into()))?
            .map_err(|e| FabricError::Transport(format!("spawn '{}': {e}", command[0])))?;

        Ok(RemoteExecOutcome {
            exit_code: output.status.code().unwrap_or(1),
            stdout: output.stdout,
            stderr: output.stderr,
            executed_on_host_id: self.identity.host_id,
            executed_on_node: self.identity.node_name.clone(),
        })
    }

    /// Execute a command locally or on a target peer with an optional synced workspace manifest.
    pub async fn exec_remote_with_workspace(
        &self,
        target_peer: Option<String>,
        command: Vec<String>,
        timeout_secs: u64,
        workspace_manifest: Option<WorkspaceBundleManifest>,
    ) -> FabricResult<RemoteExecOutcome> {
        let local_hex = hex_encode(&self.identity.host_id.0);
        match target_peer {
            None => {
                self.run_local_sandboxed_exec(
                    &command,
                    timeout_secs,
                    workspace_manifest.as_ref(),
                )
                .await
            }
            Some(ref target)
                if target == &self.identity.node_name || local_hex.starts_with(target) =>
            {
                self.run_local_sandboxed_exec(
                    &command,
                    timeout_secs,
                    workspace_manifest.as_ref(),
                )
                .await
            }
            Some(target) => {
                let peer = self.resolve_target_peer(&target).await?;
                let payload = minicbor::to_vec(ExecRunPayload {
                    command,
                    timeout_secs,
                    workspace_manifest,
                })
                .map_err(|e| FabricError::InvalidState(format!("encode ExecRun: {e}")))?;
                let resp = self
                    .call_peer_addr(&peer.connect_addr, PeerFrameOp::ExecRun, payload)
                    .await?;
                minicbor::decode(&resp.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode ExecResult: {e}")))
            }
        }
    }

    /// Execute a command locally or forward over authenticated TCP RPC to a target peer.
    pub async fn exec_remote(
        &self,
        target_peer: Option<String>,
        command: Vec<String>,
        timeout_secs: u64,
    ) -> FabricResult<RemoteExecOutcome> {
        self.exec_remote_with_workspace(target_peer, command, timeout_secs, None)
            .await
    }

    async fn call_peer_addr(
        &self,
        addr: &str,
        op: PeerFrameOp,
        payload: Vec<u8>,
    ) -> FabricResult<PeerFrameEnvelope> {
        let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .map_err(|_| {
                FabricError::Transport(format!("connect peer {addr}: timed out after 5s"))
            })?
            .map_err(|e| FabricError::Transport(format!("connect peer {addr}: {e}")))?;
        let _ = stream.set_nodelay(true);
        let req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let env = sign_peer_frame(&self.identity, req_id, op, payload);
        let raw = minicbor::to_vec(&env)
            .map_err(|e| FabricError::InvalidState(format!("encode peer env: {e}")))?;
        write_framed_bytes(&mut stream, &raw).await?;

        let reply_raw = read_framed_bytes(&mut stream).await?;
        let reply: PeerFrameEnvelope = minicbor::decode(&reply_raw)
            .map_err(|e| FabricError::InvalidState(format!("decode peer reply: {e}")))?;
        verify_peer_frame(&reply)?;
        if reply.op == PeerFrameOp::Error {
            return Err(FabricError::Denied(
                String::from_utf8_lossy(&reply.payload).into_owned(),
            ));
        }
        Ok(reply)
    }

    async fn serve_peer_stream(&self, mut stream: TcpStream) -> FabricResult<()> {
        loop {
            let raw = match read_framed_bytes(&mut stream).await {
                Ok(r) => r,
                Err(_) => return Ok(()),
            };
            let env: PeerFrameEnvelope = match minicbor::decode(&raw) {
                Ok(e) => e,
                Err(e) => {
                    let err_env = sign_peer_frame(
                        &self.identity,
                        0,
                        PeerFrameOp::Error,
                        format!("decode peer envelope: {e}").into_bytes(),
                    );
                    if let Ok(bytes) = minicbor::to_vec(&err_env) {
                        let _ = write_framed_bytes(&mut stream, &bytes).await;
                    }
                    return Ok(());
                }
            };
            let req_id = env.request_id;
            if env.op == PeerFrameOp::VmShellRemote {
                let _ = self.serve_remote_vm_shell_upgrade(stream, env).await;
                return Ok(());
            }
            if env.op == PeerFrameOp::PeerTcpTunnel {
                let _ = self.serve_remote_tcp_tunnel_upgrade(stream, env).await;
                return Ok(());
            }
            let resp_env = match self.handle_peer_envelope(env).await {
                Ok((op, payload)) => sign_peer_frame(&self.identity, req_id, op, payload),
                Err(e) => {
                    sign_peer_frame(&self.identity, req_id, PeerFrameOp::Error, e.to_string().into_bytes())
                }
            };
            let out_bytes = minicbor::to_vec(&resp_env)
                .map_err(|e| FabricError::InvalidState(format!("encode peer resp: {e}")))?;
            write_framed_bytes(&mut stream, &out_bytes).await?;
        }
    }

    async fn handle_peer_envelope(
        &self,
        env: PeerFrameEnvelope,
    ) -> FabricResult<(PeerFrameOp, Vec<u8>)> {
        verify_peer_frame(&env)?;
        match env.op {
            PeerFrameOp::PeerHello => {
                let remote: PeerMeta = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode PeerHello: {e}")))?;
                if remote.host_id != env.sender_host_id || remote.hw_pubkey != env.sender_pubkey {
                    return Err(FabricError::Denied("PeerHello identity mismatch".into()));
                }
                let connect_addr = remote.listen_addr.clone();
                self.peers.lock().await.insert(
                    remote.host_id,
                    PeerEntry {
                        meta: remote,
                        connect_addr,
                    },
                );
                let ack = minicbor::to_vec(self.local_meta())
                    .map_err(|e| FabricError::InvalidState(format!("encode PeerHelloAck: {e}")))?;
                Ok((PeerFrameOp::PeerHelloAck, ack))
            }
            PeerFrameOp::CasPutChunk => {
                let put: CasPutChunkPayload = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode CasPutChunk: {e}")))?;
                let actual = *blake3::hash(&put.data).as_bytes();
                if actual != put.digest.0 {
                    return Err(FabricError::Denied("CAS chunk BLAKE3 digest mismatch".into()));
                }
                let _ = self.cas.put_chunk(&put.data)?;
                let _ = self.cas.bump_fsync_epoch().await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::CasGetChunk => {
                let digest: Digest32 = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode CasGetChunk: {e}")))?;
                let data = self.cas.get_chunk(digest)?;
                Ok((PeerFrameOp::CasGetChunk, data))
            }
            PeerFrameOp::ExecRun => {
                let req: ExecRunPayload = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode ExecRun: {e}")))?;
                let outcome = self
                    .run_local_sandboxed_exec(
                        &req.command,
                        req.timeout_secs,
                        req.workspace_manifest.as_ref(),
                    )
                    .await?;
                let bytes = minicbor::to_vec(&outcome)
                    .map_err(|e| FabricError::InvalidState(format!("encode ExecResult: {e}")))?;
                Ok((PeerFrameOp::ExecResult, bytes))
            }
            PeerFrameOp::WorkspaceSyncPush => {
                let req: WorkspaceSyncPushReq = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode WorkspaceSyncPush: {e}"))
                })?;
                let targets: Vec<String> = self
                    .vms
                    .lock()
                    .await
                    .iter()
                    .filter(|(_, v)| {
                        v.workspace_dir.is_some()
                            && (req.workspace_id.is_none()
                                || v.info.workspace_id == req.workspace_id)
                    })
                    .map(|(id, _)| id.clone())
                    .collect();
                let mut total = 0u64;
                for vid in targets {
                    let count = self.hydrate_local_workspace(&vid, &req.manifest).await?;
                    total = total.saturating_add(u64::from(count));
                }
                let bytes = minicbor::to_vec(total)
                    .map_err(|e| FabricError::InvalidState(format!("encode sync count: {e}")))?;
                Ok((PeerFrameOp::WorkspaceSyncPush, bytes))
            }
            PeerFrameOp::GpuDispatchRemote => {
                let req: GpuDispatchReq = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode GpuDispatchRemote: {e}"))
                })?;
                let (backend, device_name, payload) = self
                    .execute_local_gpu_dispatch(req.backend.as_deref(), &req.op)
                    .await?;
                let resp = GpuDispatchResp {
                    executed_on_node: self.identity.node_name.clone(),
                    backend,
                    device_name,
                    payload,
                };
                let bytes = minicbor::to_vec(&resp)
                    .map_err(|e| FabricError::InvalidState(format!("encode GpuDispatchResp: {e}")))?;
                Ok((PeerFrameOp::GpuDispatchRemote, bytes))
            }
            PeerFrameOp::PeerList => {
                let mut list: Vec<PeerMeta> = self
                    .peers
                    .lock()
                    .await
                    .values()
                    .map(|p| p.meta.clone())
                    .collect();
                list.push(self.local_meta());
                let bytes = minicbor::to_vec(&list)
                    .map_err(|e| FabricError::InvalidState(format!("encode PeerList: {e}")))?;
                Ok((PeerFrameOp::PeerList, bytes))
            }
            PeerFrameOp::VmBootRemote => {
                let req: RemoteVmBootReq = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmBootRemote: {e}")))?;
                let kernel = req
                    .kernel_path
                    .or_else(|| self.host_caps.default_kernel.clone())
                    .ok_or_else(|| {
                        FabricError::NotFound(format!(
                            "no default kernel configured on {}",
                            self.identity.node_name
                        ))
                    })?;
                let initrd = req
                    .initrd_path
                    .or_else(|| self.host_caps.default_initrd.clone());
                let info = self
                    .vm_boot_interactive(
                        kernel,
                        initrd,
                        req.cmdline,
                        req.vcpus,
                        req.memory_bytes,
                        req.runtime_id,
                        req.workspace_dir,
                        req.workspace_id,
                        req.enable_rosetta,
                        req.vm_name,
                        req.rootfs_image,
                        req.persistent.unwrap_or(false),
                    )
                    .await?;
                let bytes = minicbor::to_vec(&info)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmInfo: {e}")))?;
                Ok((PeerFrameOp::VmBootRemote, bytes))
            }
            PeerFrameOp::VmListRemote => {
                let list: Vec<DaemonVmInfo> = self
                    .vms
                    .lock()
                    .await
                    .values()
                    .map(|v| {
                        let mut info = v.info.clone();
                        info.owner_node = Some(self.identity.node_name.clone());
                        info
                    })
                    .collect();
                let bytes = minicbor::to_vec(&list)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmList: {e}")))?;
                Ok((PeerFrameOp::VmListRemote, bytes))
            }
            PeerFrameOp::VmPingRemote => {
                let vm_id_hex: String = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmPingRemote: {e}")))?;
                let res = self.vm_ping_local(&vm_id_hex).await?;
                let bytes = minicbor::to_vec(&res)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmPing resp: {e}")))?;
                Ok((PeerFrameOp::VmPingRemote, bytes))
            }
            PeerFrameOp::VmExecRemote => {
                let req: RemoteVmExecReq = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmExecRemote: {e}")))?;
                let res = self
                    .vm_exec_local(&req.vm_id_hex, req.argv, req.cwd, req.env, req.stdin)
                    .await?;
                let bytes = minicbor::to_vec(&res)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmExec resp: {e}")))?;
                Ok((PeerFrameOp::VmExecRemote, bytes))
            }
            PeerFrameOp::VmStopRemote => {
                let vm_id_hex: String = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmStopRemote: {e}")))?;
                self.vm_stop_local(&vm_id_hex).await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::WorkspacePackRemote => {
                let vm_id_hex: String = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode WorkspacePackRemote: {e}"))
                })?;
                let manifest = self.pack_local_workspace(&vm_id_hex).await?;
                let bytes = minicbor::to_vec(&manifest).map_err(|e| {
                    FabricError::InvalidState(format!("encode WorkspaceBundleManifest: {e}"))
                })?;
                Ok((PeerFrameOp::WorkspacePackRemote, bytes))
            }
            PeerFrameOp::WorkspaceHydrateRemote => {
                let req: WorkspaceHydrateReq = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode WorkspaceHydrateRemote: {e}"))
                })?;
                let count = self
                    .hydrate_local_workspace(&req.vm_id_hex, &req.manifest)
                    .await?;
                let bytes = minicbor::to_vec(count)
                    .map_err(|e| FabricError::InvalidState(format!("encode hydrate count: {e}")))?;
                Ok((PeerFrameOp::WorkspaceHydrateRemote, bytes))
            }
            other => Err(FabricError::Unsupported(format!(
                "unsupported inbound peer frame op {other:?}"
            ))),
        }
    }

    #[cfg(unix)]
    async fn serve_unix_control(&self, mut stream: UnixStream) -> FabricResult<()> {
        loop {
            let raw = match read_framed_bytes(&mut stream).await {
                Ok(r) => r,
                Err(_) => return Ok(()),
            };
            let req: DaemonControlReq = match minicbor::decode(&raw) {
                Ok(r) => r,
                Err(e) => {
                    let err = DaemonControlResp::Error {
                        message: format!("decode control request: {e}"),
                    };
                    if let Ok(bytes) = minicbor::to_vec(&err) {
                        let _ = write_framed_bytes(&mut stream, &bytes).await;
                    }
                    return Ok(());
                }
            };
            let shutdown_after = matches!(req, DaemonControlReq::Shutdown);
            if let DaemonControlReq::VmShell {
                vm_id_hex,
                argv,
                cwd,
                tty,
                rows,
                cols,
            } = req
            {
                let _ = self
                    .serve_vm_shell_upgrade(stream, &vm_id_hex, argv, cwd, tty, rows, cols)
                    .await;
                return Ok(());
            }
            let resp = self.handle_control_req(req).await;
            let bytes = minicbor::to_vec(&resp)
                .map_err(|e| FabricError::InvalidState(format!("encode control resp: {e}")))?;
            write_framed_bytes(&mut stream, &bytes).await?;
            if shutdown_after {
                self.shutdown();
                return Ok(());
            }
        }
    }

    async fn handle_control_req(&self, req: DaemonControlReq) -> DaemonControlResp {
        match req {
            DaemonControlReq::Status => DaemonControlResp::Status(self.status().await),
            DaemonControlReq::Peers => {
                let peers = self
                    .peers
                    .lock()
                    .await
                    .values()
                    .map(|p| p.meta.clone())
                    .collect();
                DaemonControlResp::Peers(peers)
            }
            DaemonControlReq::JoinPeer { addr } => match self.join_peer(&addr).await {
                Ok(meta) => DaemonControlResp::Joined(meta),
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::CasPut { data } => match self.cas_put(&data).await {
                Ok((manifest_digest, payload_digest, replicated_peers)) => {
                    DaemonControlResp::CasPutAck {
                        manifest_digest,
                        payload_digest,
                        replicated_peers,
                    }
                }
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::CasGet { digest } => match self.cas_get(digest).await {
                Ok(data) => DaemonControlResp::CasData { data },
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::ExecRemote {
                target_peer,
                command,
                timeout_secs,
            } => match self.exec_remote(target_peer, command, timeout_secs).await {
                Ok(outcome) => DaemonControlResp::Exec(outcome),
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::Shutdown => DaemonControlResp::Ack,
            DaemonControlReq::VmBoot {
                kernel_path,
                initrd_path,
                cmdline,
                vcpus,
                memory_bytes,
                runtime_id,
            } => match self
                .vm_boot(kernel_path, initrd_path, cmdline, vcpus, memory_bytes, runtime_id)
                .await
            {
                Ok(info) => DaemonControlResp::VmInfo(info),
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmList => DaemonControlResp::VmList(self.vm_list_fleet().await),
            DaemonControlReq::VmSnapshot {
                vm_id_hex,
                snap_name,
            } => match self.vm_snapshot(&vm_id_hex, &snap_name).await {
                Ok(snapshot_root) => DaemonControlResp::VmSnapshotted {
                    vm_id_hex,
                    snapshot_root,
                },
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmWait {
                vm_id_hex,
                timeout_ms,
            } => match self.vm_wait(&vm_id_hex, timeout_ms).await {
                Ok((exited, serial)) => DaemonControlResp::VmOutput { exited, serial },
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmStop { vm_id_hex } => match self.vm_stop(&vm_id_hex).await {
                Ok(()) => DaemonControlResp::Ack,
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmBootInteractive {
                kernel_path,
                initrd_path,
                cmdline,
                vcpus,
                memory_bytes,
                runtime_id,
                workspace_dir,
                enable_rosetta,
                vm_name,
                rootfs_image,
                persistent,
            } => match self
                .vm_boot_interactive(
                    kernel_path,
                    initrd_path,
                    cmdline,
                    vcpus,
                    memory_bytes,
                    runtime_id,
                    workspace_dir,
                    None,
                    enable_rosetta,
                    vm_name,
                    rootfs_image,
                    persistent.unwrap_or(false),
                )
                .await
            {
                Ok(info) => DaemonControlResp::VmInfo(info),
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmBootFleet {
                target_peer,
                required_arch,
                required_gpu,
                kernel_path,
                initrd_path,
                cmdline,
                vcpus,
                memory_bytes,
                workspace_dir,
                workspace_id,
                enable_rosetta,
                vm_name,
                rootfs_image,
                persistent,
            } => match self
                .vm_boot_fleet(
                    target_peer,
                    required_arch,
                    required_gpu,
                    kernel_path,
                    initrd_path,
                    cmdline,
                    vcpus,
                    memory_bytes,
                    workspace_dir,
                    workspace_id,
                    enable_rosetta,
                    vm_name,
                    rootfs_image,
                    persistent.unwrap_or(false),
                )
                .await
            {
                Ok(info) => DaemonControlResp::VmInfo(info),
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmMigrate {
                vm_id_hex,
                target_peer,
            } => match self.vm_migrate(&vm_id_hex, &target_peer).await {
                Ok(resp) => resp,
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmPing { vm_id_hex } => match self.vm_ping(&vm_id_hex).await {
                Ok((kernel, arch, workspace_mounted)) => DaemonControlResp::VmPong {
                    vm_id_hex,
                    kernel,
                    arch,
                    workspace_mounted,
                },
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmExec {
                vm_id_hex,
                argv,
                cwd,
                env,
                stdin,
            } => match self.vm_exec(&vm_id_hex, argv, cwd, env, stdin).await {
                Ok((exit_code, stdout, stderr)) => DaemonControlResp::GuestExec {
                    exit_code,
                    stdout,
                    stderr,
                },
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmShell { .. } => DaemonControlResp::Error {
                message: "VmShell must be handled as a streaming upgrade".into(),
            },
            DaemonControlReq::RoamingUntether {
                session_id,
                hydration_dir,
                offline_retention_ttl_ms,
            } => match self
                .daemon_roaming_untether(&session_id, hydration_dir.as_deref(), offline_retention_ttl_ms)
            {
                Ok((hydrated_cas_root, stripped_secrets)) => DaemonControlResp::Untethered {
                    session_id,
                    hydrated_cas_root,
                    stripped_secrets,
                },
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::RoamingTether {
                session_id,
                target_fabric_id_hex,
                hydration_dir,
                explicit_approval,
            } => match self.daemon_roaming_tether(
                &session_id,
                &target_fabric_id_hex,
                hydration_dir.as_deref(),
                explicit_approval,
            ) {
                Ok(resp) => resp,
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::AdoptPath {
                host_path,
                grant_cbor,
            } => match self.daemon_adopt_path(&host_path, &grant_cbor).await {
                Ok(root_digest) => DaemonControlResp::Adopted {
                    host_path,
                    root_digest,
                },
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::AdoptWatch { host_path } => {
                match self.adopt.watch_external_mutations(&host_path).await {
                    Ok(mutated) => DaemonControlResp::Mutations(mutated),
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonControlReq::HostPreemptPoll => {
                match self.adopt.poll_live_host_preempt_signals() {
                    Ok(signals) => DaemonControlResp::PreemptSignals(
                        signals.into_iter().map(|s| format!("{s:?}")).collect(),
                    ),
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
        }
    }

    async fn vm_boot(
        &self,
        kernel_path: String,
        initrd_path: Option<String>,
        cmdline: String,
        vcpus: u32,
        memory_bytes: u64,
        runtime_id: Option<String>,
    ) -> FabricResult<DaemonVmInfo> {
        let rt = runtime_id.unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                RuntimeId::CORE_VZ.to_string()
            } else {
                RuntimeId::CORE_KVM.to_string()
            }
        });
        let kpath = PathBuf::from(&kernel_path);
        let use_live_ch = rt == "core.kvm"
            && kpath.is_file()
            && self.ch_driver.is_binary_available()
            && Path::new("/dev/kvm").exists();

        let use_live_vz = rt == RuntimeId::CORE_VZ && kpath.is_file();
        if use_live_vz && !cfg!(target_os = "macos") {
            return Err(FabricError::Unsupported(
                "core.vz requires Virtualization.framework on a macOS host".into(),
            ));
        }

        let mut vz_outcome = None;
        let (vm_id, live_ch, state) = if use_live_vz {
            let id = self
                .sandbox_driver
                .claim_warm_vm(vcpus.max(1), memory_bytes.max(16 * 1024 * 1024))
                .await?;
            vz_outcome = Some(Self::spawn_live_vz(
                kpath,
                initrd_path.map(PathBuf::from),
                cmdline,
                vcpus.max(1),
                memory_bytes.max(64 * 1024 * 1024),
            ));
            (id, false, "Running (VZ)".to_string())
        } else if use_live_ch {
            let id = self.ch_driver.claim_warm_vm(vcpus, memory_bytes).await?;
            let spec = LiveKvmVmSpec {
                kernel_path: kpath,
                initrd_path: initrd_path.map(PathBuf::from),
                cmdline,
                vcpus: vcpus.max(1),
                memory_bytes: memory_bytes.max(64 * 1024 * 1024),
                seccomp: true,
                enable_vsock: true,
                disks: Vec::new(),
                pmem_files: Vec::new(),
                virtiofs_sockets: Vec::new(),
            };
            self.ch_driver.boot_live_vm(id, &spec).await?;
            (id, true, "Running (KVM)".to_string())
        } else {
            let id = self
                .sandbox_driver
                .claim_warm_vm(vcpus.max(1), memory_bytes.max(16 * 1024 * 1024))
                .await?;
            (id, false, "Claimed (WarmSlot)".to_string())
        };

        let vm_id_hex = hex_encode(&vm_id);
        let info = DaemonVmInfo {
            vm_id_hex: vm_id_hex.clone(),
            runtime_id: rt,
            state,
            vcpus: vcpus.max(1),
            memory_bytes: memory_bytes.max(16 * 1024 * 1024),
            started_at_boot_ms: BootTime::now().as_millis(),
            last_snapshot_root: None,
            owner_node: Some(self.identity.node_name.clone()),
            workspace_id: None,
            vm_name: None,
            rootfs_image: None,
            persistent: Some(false),
        };
        self.vms.lock().await.insert(
            vm_id_hex,
            TrackedDaemonVm {
                vm_id,
                info: info.clone(),
                live_ch,
                vz_outcome,
                live_vz: None,
                vsock_socket: None,
                fleet_socket: None,
                fleet_shutdown: None,
                workspace_dir: None,
                ephemeral_rootfs: None,
                interactive: false,
            },
        );
        Ok(info)
    }

    /// Boot a Linux guest under `Virtualization.framework` on a blocking thread; the returned
    /// channel yields the serial output once the guest powers off or the driver gives up.
    #[cfg(target_os = "macos")]
    fn spawn_live_vz(
        kernel_path: PathBuf,
        initrd_path: Option<PathBuf>,
        cmdline: String,
        vcpus: u32,
        memory_bytes: u64,
    ) -> tokio::sync::watch::Receiver<Option<VzOutcome>> {
        use fabric_macos_ffi::vz_driver::{AppleVirtualizationDriver, VzVmConfig};
        let (tx, rx) = tokio::sync::watch::channel(None);
        let cfg = VzVmConfig {
            kernel_path,
            initrd_path,
            cmdline,
            vcpus,
            memory_bytes,
            virtiofs_shares: Vec::new(),
            disk_images: Vec::new(),
            enable_rosetta: false,
            enable_vsock: true,
            enable_nested_virt: false,
            timeout_secs: LIVE_VZ_TIMEOUT_SECS,
        };
        tokio::task::spawn_blocking(move || {
            let outcome = AppleVirtualizationDriver::boot_and_collect_serial(&cfg, None)
                .map(|report| report.serial_output);
            let _ = tx.send(Some(outcome));
        });
        rx
    }

    #[cfg(not(target_os = "macos"))]
    fn spawn_live_vz(
        _kernel_path: PathBuf,
        _initrd_path: Option<PathBuf>,
        _cmdline: String,
        _vcpus: u32,
        _memory_bytes: u64,
    ) -> tokio::sync::watch::Receiver<Option<VzOutcome>> {
        unreachable!("vm_boot rejects core.vz on non-macOS hosts before spawning")
    }

    /// Wait for a live guest to power off (bounded by `timeout_ms`) and return its serial output.
    async fn vm_wait(&self, vm_id_hex: &str, timeout_ms: u64) -> FabricResult<(bool, String)> {
        let (vm_id, live_ch, vz_outcome) = {
            let vms = self.vms.lock().await;
            let vm = vms
                .get(vm_id_hex)
                .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
            (vm.vm_id, vm.live_ch, vm.vz_outcome.clone())
        };
        let timeout = Duration::from_millis(timeout_ms);
        if live_ch {
            let exited = self.ch_driver.wait_exit(vm_id, timeout).await?;
            let serial = self.ch_driver.read_serial_log(vm_id).await?;
            return Ok((exited, serial));
        }
        let Some(mut rx) = vz_outcome else {
            return Err(FabricError::Unsupported(format!(
                "vm {vm_id_hex} is a warm slot with no live guest console"
            )));
        };
        let wait = async {
            loop {
                if let Some(outcome) = rx.borrow().clone() {
                    return outcome;
                }
                if rx.changed().await.is_err() {
                    return Err("core.vz boot task ended without a result".to_string());
                }
            }
        };
        match tokio::time::timeout(timeout, wait).await {
            Ok(Ok(serial)) => Ok((true, serial)),
            Ok(Err(e)) => Err(FabricError::Transport(format!("core.vz boot: {e}"))),
            Err(_) => Ok((false, String::new())),
        }
    }

    fn persistent_vms_path(&self) -> PathBuf {
        self.config.state_dir.join("persistent-vms.json")
    }

    fn load_persistent_vm_records(&self) -> Vec<PersistentVmRecord> {
        let path = self.persistent_vms_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return Vec::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn save_persistent_vm_records(&self, records: &[PersistentVmRecord]) -> FabricResult<()> {
        let path = self.persistent_vms_path();
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(records)
            .map_err(|e| FabricError::InvalidState(format!("serialize persistent-vms: {e}")))?;
        fs::write(&tmp, &data)
            .map_err(|e| FabricError::Transport(format!("write {}: {e}", tmp.display())))?;
        fs::rename(&tmp, &path)
            .map_err(|e| FabricError::Transport(format!("rename {}: {e}", path.display())))
    }

    fn upsert_persistent_vm_record(&self, rec: PersistentVmRecord) -> FabricResult<()> {
        let mut records = self.load_persistent_vm_records();
        records.retain(|r| r.vm_name != rec.vm_name);
        records.push(rec);
        self.save_persistent_vm_records(&records)
    }

    fn remove_persistent_vm_record(&self, vm_name: &str) {
        let mut records = self.load_persistent_vm_records();
        let before = records.len();
        records.retain(|r| r.vm_name != vm_name);
        if records.len() != before {
            let _ = self.save_persistent_vm_records(&records);
        }
    }

    fn validate_safe_vm_name(name: &str) -> FabricResult<()> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || name.starts_with('.')
        {
            return Err(FabricError::InvalidState(format!(
                "invalid vm name '{name}' (allowed: [A-Za-z0-9._-], max 64 chars)"
            )));
        }
        Ok(())
    }

    fn prepare_rootfs_disk(
        &self,
        vm_id_hex: &str,
        vm_name: Option<&str>,
        rootfs_image: Option<&str>,
        persistent: bool,
    ) -> FabricResult<(Option<PathBuf>, Option<PathBuf>)> {
        if rootfs_image == Some("none") {
            return Ok((None, None));
        }
        if let Some(spec) = rootfs_image {
            if spec != "auto" {
                let p = PathBuf::from(spec);
                if !p.is_file() {
                    return Err(FabricError::NotFound(format!(
                        "missing rootfs image: {}",
                        p.display()
                    )));
                }
                return Ok((Some(p), None));
            }
        }
        if !persistent && rootfs_image != Some("auto") {
            return Ok((None, None));
        }
        let default_src = self
            .host_caps
            .default_rootfs
            .as_deref()
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .ok_or_else(|| {
                FabricError::NotFound(format!(
                    "no default ext4 rootfs configured on {} (set FABRIC_DEFAULT_ROOTFS or install ~/.local/share/fabric/rootfs.ext4)",
                    self.identity.node_name
                ))
            })?;
        let disks_dir = self.config.state_dir.join("disks");
        fs::create_dir_all(&disks_dir).map_err(|e| {
            FabricError::Transport(format!("mkdir disks {}: {e}", disks_dir.display()))
        })?;
        if persistent {
            if let Some(name) = vm_name {
                Self::validate_safe_vm_name(name)?;
                let dst = disks_dir.join(format!("{name}.ext4"));
                if dst.is_file() {
                    return Ok((Some(dst), None));
                }
                let tmp = disks_dir.join(format!("{name}.ext4.tmp"));
                fs::copy(&default_src, &tmp).map_err(|e| {
                    FabricError::Transport(format!(
                        "copy rootfs {} -> {}: {e}",
                        default_src.display(),
                        tmp.display()
                    ))
                })?;
                fs::rename(&tmp, &dst).map_err(|e| {
                    FabricError::Transport(format!("rename {}: {e}", dst.display()))
                })?;
                return Ok((Some(dst), None));
            }
        }
        let dst = disks_dir.join(format!("ephemeral-{vm_id_hex}.ext4"));
        fs::copy(&default_src, &dst).map_err(|e| {
            FabricError::Transport(format!(
                "copy ephemeral rootfs {} -> {}: {e}",
                default_src.display(),
                dst.display()
            ))
        })?;
        Ok((Some(dst.clone()), Some(dst)))
    }

    async fn resolve_local_vm_id(&self, id_or_name: &str) -> Option<String> {
        let vms = self.vms.lock().await;
        if vms.contains_key(id_or_name) {
            return Some(id_or_name.to_string());
        }
        vms.iter()
            .find(|(_, v)| v.info.vm_name.as_deref() == Some(id_or_name))
            .map(|(k, _)| k.clone())
    }

    async fn vm_snapshot(&self, vm_id_hex: &str, snap_name: &str) -> FabricResult<Digest32> {
        let resolved_id = self
            .resolve_local_vm_id(vm_id_hex)
            .await
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        let (vm_id, live_ch) = {
            let vms = self.vms.lock().await;
            let vm = vms
                .get(&resolved_id)
                .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
            (vm.vm_id, vm.live_ch)
        };
        let digest = if live_ch {
            let (_dir, manifest) = self.ch_driver.snapshot_to_4kb_cas(vm_id, snap_name).await?;
            manifest.snapshot_root
        } else {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"fabric/warm-vm-snap/v1");
            hasher.update(&vm_id);
            hasher.update(snap_name.as_bytes());
            let d = Digest32(*hasher.finalize().as_bytes());
            let _ = self.cas.put_chunk(&d.0)?;
            d
        };
        if let Some(vm) = self.vms.lock().await.get_mut(&resolved_id) {
            vm.info.last_snapshot_root = Some(digest);
        }
        Ok(digest)
    }

    #[cfg(unix)]
    async fn vsock_connect_stream(
        vsock_sock: &Path,
        port: u32,
    ) -> FabricResult<UnixStream> {
        let mut stream = UnixStream::connect(vsock_sock).await.map_err(|e| {
            FabricError::Transport(format!("connect vsock proxy {}: {e}", vsock_sock.display()))
        })?;
        let req = format!("CONNECT {port}\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| FabricError::Transport(format!("write vsock CONNECT: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| FabricError::Transport(format!("flush vsock CONNECT: {e}")))?;

        let mut line = Vec::with_capacity(32);
        let mut byte = [0u8; 1];
        loop {
            stream
                .read_exact(&mut byte)
                .await
                .map_err(|e| FabricError::Transport(format!("read vsock handshake: {e}")))?;
            if byte[0] == b'\n' {
                break;
            }
            if line.len() > 256 {
                return Err(FabricError::Transport("vsock handshake line too long".into()));
            }
            line.push(byte[0]);
        }
        let reply = String::from_utf8_lossy(&line);
        if !reply.starts_with("OK") {
            return Err(FabricError::Transport(format!(
                "vsock CONNECT {port} rejected: {reply}"
            )));
        }
        Ok(stream)
    }

    #[cfg(unix)]
    async fn send_guest_agent_rpc(
        &self,
        vm_id_hex: &str,
        req: &GuestAgentReq,
    ) -> FabricResult<GuestAgentResp> {
        let sock = self
            .vms
            .lock()
            .await
            .get(vm_id_hex)
            .and_then(|v| v.vsock_socket.clone())
            .ok_or_else(|| {
                FabricError::Unsupported(format!(
                    "vm {vm_id_hex} has no interactive AF_VSOCK agent socket"
                ))
            })?;
        let mut stream = Self::vsock_connect_stream(&sock, GUEST_AGENT_VSOCK_PORT).await?;
        let encoded = minicbor::to_vec(req)
            .map_err(|e| FabricError::InvalidState(format!("encode guest rpc: {e}")))?;
        write_framed_bytes(&mut stream, &encoded).await?;
        let raw = read_framed_bytes(&mut stream).await?;
        minicbor::decode(&raw)
            .map_err(|e| FabricError::InvalidState(format!("decode guest rpc resp: {e}")))
    }

    #[allow(clippy::too_many_arguments)]
    async fn vm_boot_interactive(
        &self,
        kernel_path: String,
        initrd_path: Option<String>,
        cmdline: String,
        vcpus: u32,
        memory_bytes: u64,
        runtime_id: Option<String>,
        workspace_dir: Option<String>,
        workspace_id: Option<String>,
        enable_rosetta: bool,
        vm_name: Option<String>,
        rootfs_image: Option<String>,
        persistent: bool,
    ) -> FabricResult<DaemonVmInfo> {
        if let Some(ref name) = vm_name {
            Self::validate_safe_vm_name(name)?;
            if self
                .vms
                .lock()
                .await
                .values()
                .any(|v| v.info.vm_name.as_deref() == Some(name.as_str()))
            {
                return Err(FabricError::InvalidState(format!(
                    "vm named '{name}' is already running on {}",
                    self.identity.node_name
                )));
            }
        }

        let rt = runtime_id.unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                RuntimeId::CORE_VZ.to_string()
            } else {
                RuntimeId::CORE_KVM.to_string()
            }
        });
        let kpath = PathBuf::from(&kernel_path);
        if !kpath.is_file() {
            return Err(FabricError::NotFound(format!(
                "missing kernel file: {}",
                kpath.display()
            )));
        }

        let orig_cmdline = cmdline.clone();
        let mut full_cmdline = cmdline;
        if !full_cmdline.contains("console=") {
            let console = if cfg!(target_os = "macos") {
                "console=hvc0"
            } else if cfg!(target_arch = "aarch64") {
                "console=ttyAMA0"
            } else {
                "console=ttyS0"
            };
            full_cmdline = format!("{full_cmdline} {console}").trim().to_string();
        }
        if !full_cmdline.contains("fabric.mode=") {
            full_cmdline.push_str(" fabric.mode=daemon");
        }
        if !full_cmdline.contains("fabric.workspace_tag=") {
            full_cmdline.push_str(" fabric.workspace_tag=workspace");
        }

        let eff_vcpus = vcpus.max(1);
        let requested_rootfs_hint = rootfs_image.is_some() && rootfs_image.as_deref() != Some("none");
        let eff_mem = if persistent || requested_rootfs_hint {
            memory_bytes.max(512 * 1024 * 1024)
        } else {
            memory_bytes.max(128 * 1024 * 1024)
        };
        let persistent_ws_dir = if persistent {
            workspace_dir.clone().or_else(|| {
                vm_name.as_deref().map(|n| {
                    self.config
                        .state_dir
                        .join("workspaces")
                        .join(n)
                        .display()
                        .to_string()
                })
            })
        } else {
            workspace_dir.clone()
        };

        let (
            vm_id,
            vm_id_hex,
            live_ch,
            live_vz,
            vsock_sock,
            fleet_sock,
            fleet_listener,
            ws_dir,
            attached_rootfs,
            ephemeral_rootfs,
            state,
        ) = if cfg!(target_os = "macos") && rt == RuntimeId::CORE_VZ {
            let id = self
                .sandbox_driver
                .claim_warm_vm(eff_vcpus, eff_mem)
                .await?;
            let id_hex = hex_encode(&id);
            let (attached_disk, eph_disk) = match self.prepare_rootfs_disk(
                &id_hex,
                vm_name.as_deref(),
                rootfs_image.as_deref(),
                persistent,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = self.sandbox_driver.quiesce(id).await;
                    return Err(e);
                }
            };
            if attached_disk.is_some() && !full_cmdline.contains("fabric.rootfs=") {
                full_cmdline.push_str(" fabric.rootfs=/dev/vda");
            }
            let ws_dir = persistent_ws_dir
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| self.config.state_dir.join("workspaces").join(&id_hex));
            fs::create_dir_all(&ws_dir).map_err(|e| {
                FabricError::Transport(format!("mkdir workspace {}: {e}", ws_dir.display()))
            })?;
            let short_id = &id_hex[..id_hex.len().min(16)];
            let sock_dir = self.config.state_dir.join("vz");
            fs::create_dir_all(&sock_dir).map_err(|e| {
                FabricError::Transport(format!("mkdir vz slot {}: {e}", sock_dir.display()))
            })?;
            let candidate = sock_dir.join(format!("{short_id}.sock"));
            let vsock_path = if candidate.as_os_str().len() <= 90 {
                candidate
            } else {
                PathBuf::from(format!("/tmp/fbv-{short_id}.sock"))
            };
            #[cfg(unix)]
            let (fleet_path, fleet_listener) = match Self::bind_guest_fleet_listener(&vsock_path) {
                Ok(pair) => pair,
                Err(e) => {
                    if let Some(ref p) = eph_disk {
                        let _ = fs::remove_file(p);
                    }
                    let _ = self.sandbox_driver.quiesce(id).await;
                    return Err(e);
                }
            };
            let disk_images = attached_disk
                .iter()
                .map(|p| (p.clone(), false))
                .collect();
            let vz_cfg = fabric_macos_ffi::vz_driver::VzVmConfig {
                kernel_path: kpath,
                initrd_path: initrd_path.clone().map(PathBuf::from),
                cmdline: full_cmdline,
                vcpus: eff_vcpus,
                memory_bytes: eff_mem,
                virtiofs_shares: vec![("workspace".to_string(), ws_dir.clone(), false)],
                disk_images,
                enable_rosetta,
                enable_vsock: true,
                enable_nested_virt: false,
                timeout_secs: 86_400,
            };
            let vsock_clone = vsock_path.clone();
            let handle = tokio::task::spawn_blocking(move || {
                fabric_macos_ffi::vz_driver::AppleVirtualizationDriver::start_live_vm(
                    &vz_cfg,
                    &vsock_clone,
                    &[HOST_FLEET_VSOCK_PORT],
                )
            })
            .await
            .map_err(|e| FabricError::Transport(format!("join vz start: {e}")))?;
            let handle = match handle {
                Ok(h) => h,
                Err(e) => {
                    #[cfg(unix)]
                    let _ = fs::remove_file(&fleet_path);
                    if let Some(ref p) = eph_disk {
                        let _ = fs::remove_file(p);
                    }
                    let _ = self.sandbox_driver.quiesce(id).await;
                    return Err(FabricError::Transport(e));
                }
            };
            (
                id,
                id_hex,
                false,
                Some(Arc::new(handle)),
                vsock_path,
                Some(fleet_path),
                Some(fleet_listener),
                ws_dir,
                attached_disk,
                eph_disk,
                "Running (VZ-Interactive)".to_string(),
            )
        } else if rt == RuntimeId::CORE_KVM
            && self.ch_driver.is_binary_available()
            && Path::new("/dev/kvm").exists()
        {
            let id = self.ch_driver.claim_warm_vm(eff_vcpus, eff_mem).await?;
            let id_hex = hex_encode(&id);
            let (attached_disk, eph_disk) = match self.prepare_rootfs_disk(
                &id_hex,
                vm_name.as_deref(),
                rootfs_image.as_deref(),
                persistent,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = self.ch_driver.quiesce(id).await;
                    return Err(e);
                }
            };
            if attached_disk.is_some() && !full_cmdline.contains("fabric.rootfs=") {
                full_cmdline.push_str(" fabric.rootfs=/dev/vda");
            }
            let ws_dir = persistent_ws_dir
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| self.config.state_dir.join("workspaces").join(&id_hex));
            fs::create_dir_all(&ws_dir).map_err(|e| {
                FabricError::Transport(format!("mkdir workspace {}: {e}", ws_dir.display()))
            })?;
            let mut virtiofs_sockets = Vec::new();
            if CloudHypervisorDriver::find_virtiofsd().is_some() {
                let fs_sock = self
                    .ch_driver
                    .spawn_virtiofsd(id, "workspace", &ws_dir)
                    .await?;
                virtiofs_sockets.push(("workspace".to_string(), fs_sock));
            }
            let vsock_pre = self.ch_driver.vsock_socket_path(id).await?;
            #[cfg(unix)]
            let (fleet_path, fleet_listener) = match Self::bind_guest_fleet_listener(&vsock_pre) {
                Ok(pair) => pair,
                Err(e) => {
                    if let Some(ref p) = eph_disk {
                        let _ = fs::remove_file(p);
                    }
                    let _ = self.ch_driver.quiesce(id).await;
                    return Err(e);
                }
            };
            let disks = attached_disk
                .iter()
                .map(|p| (p.clone(), false))
                .collect();
            let spec = LiveKvmVmSpec {
                kernel_path: kpath,
                initrd_path: initrd_path.clone().map(PathBuf::from),
                cmdline: full_cmdline,
                vcpus: eff_vcpus,
                memory_bytes: eff_mem,
                seccomp: true,
                enable_vsock: true,
                disks,
                pmem_files: Vec::new(),
                virtiofs_sockets,
            };
            if let Err(e) = self.ch_driver.boot_live_vm(id, &spec).await {
                #[cfg(unix)]
                let _ = fs::remove_file(&fleet_path);
                if let Some(ref p) = eph_disk {
                    let _ = fs::remove_file(p);
                }
                let _ = self.ch_driver.quiesce(id).await;
                return Err(e);
            }
            let vsock_path = self.ch_driver.vsock_socket_path(id).await?;
            (
                id,
                id_hex,
                true,
                None,
                vsock_path,
                Some(fleet_path),
                Some(fleet_listener),
                ws_dir,
                attached_disk,
                eph_disk,
                "Running (KVM-Interactive)".to_string(),
            )
        } else {
            return Err(FabricError::Unsupported(format!(
                "interactive microVM runtime '{rt}' unavailable on {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )));
        };

        let fleet_shutdown = Arc::new(Notify::new());
        let info = DaemonVmInfo {
            vm_id_hex: vm_id_hex.clone(),
            runtime_id: rt,
            state,
            vcpus: eff_vcpus,
            memory_bytes: eff_mem,
            started_at_boot_ms: BootTime::now().as_millis(),
            last_snapshot_root: None,
            owner_node: Some(self.identity.node_name.clone()),
            workspace_id: workspace_id.clone(),
            vm_name: vm_name.clone(),
            rootfs_image: attached_rootfs.as_ref().map(|p| p.display().to_string()),
            persistent: Some(persistent),
        };
        self.vms.lock().await.insert(
            vm_id_hex.clone(),
            TrackedDaemonVm {
                vm_id,
                info: info.clone(),
                live_ch,
                vz_outcome: None,
                live_vz,
                vsock_socket: Some(vsock_sock),
                fleet_socket: fleet_sock,
                fleet_shutdown: Some(Arc::clone(&fleet_shutdown)),
                workspace_dir: Some(ws_dir.clone()),
                ephemeral_rootfs,
                interactive: true,
            },
        );
        #[cfg(unix)]
        if let Some(listener) = fleet_listener {
            self.spawn_guest_fleet_proxy(vm_id_hex.clone(), listener, fleet_shutdown);
        }

        // Wait up to 40s for the guest AF_VSOCK agent (plus optional ext4 rootfs mount) to answer Ping.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
        let mut last_err = String::new();
        while tokio::time::Instant::now() < deadline {
            match self.vm_ping_local(&vm_id_hex).await {
                Ok(_) => {
                    if persistent {
                        let rec = PersistentVmRecord {
                            vm_name: vm_name.clone().unwrap_or_else(|| vm_id_hex.clone()),
                            kernel_path,
                            initrd_path,
                            rootfs_image,
                            cmdline: orig_cmdline,
                            vcpus: eff_vcpus,
                            memory_bytes: eff_mem,
                            workspace_dir: Some(ws_dir.display().to_string()),
                            workspace_id,
                            enable_rosetta,
                        };
                        let _ = self.upsert_persistent_vm_record(rec);
                    }
                    return Ok(info);
                }
                Err(e) => {
                    last_err = e.to_string();
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }

        let serial_tail = if live_ch {
            self.ch_driver
                .read_serial_log(vm_id)
                .await
                .unwrap_or_default()
        } else {
            self.vms
                .lock()
                .await
                .get(&vm_id_hex)
                .and_then(|v| v.live_vz.as_ref().map(|h| h.serial_output()))
                .unwrap_or_default()
        };
        let _ = self.stop_local_vm_internal(&vm_id_hex, false).await;
        let tail: String = serial_tail
            .chars()
            .rev()
            .take(1500)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        Err(FabricError::Transport(format!(
            "timed out waiting for guest AF_VSOCK agent on {vm_id_hex}: {last_err}; serial_tail={tail}"
        )))
    }

    fn build_host_capacity_profile(
        meta: &PeerMeta,
        override_arch_any: bool,
    ) -> HostCapacityProfile {
        let mut supported_runtimes = Vec::new();
        if let Some(rts) = &meta.runtimes {
            for r in rts {
                if let Ok(id) = RuntimeId::new(r) {
                    supported_runtimes.push(id);
                }
            }
        }
        if supported_runtimes.is_empty() {
            if let Ok(id) = RuntimeId::new("core.vm") {
                supported_runtimes.push(id);
            }
        }
        let cores = u64::from(meta.cpu_cores.unwrap_or(2).max(1));
        let mem = meta.mem_total_bytes.unwrap_or(8 << 30).max(512 << 20);
        let arch = if override_arch_any {
            "any".to_string()
        } else {
            meta.arch.clone()
        };
        HostCapacityProfile {
            host_id: meta.host_id,
            supported_runtimes,
            arch: arch.clone(),
            cpu_abi_profile: arch,
            region: "fleet".to_string(),
            fault_domain: FaultDomainTuple {
                site: "fleet".to_string(),
                host: meta.node_name.clone(),
                rack_or_switch: None,
                shared_domain_id: None,
                asn: None,
            },
            cpu_total_millis: cores.saturating_mul(1_000),
            cpu_free_millis: cores.saturating_mul(1_000),
            mem_total_bytes: mem,
            mem_free_bytes: mem,
            storage_free_bytes: 100 << 30,
            tier_ceiling_pct: 100,
            net_credit_balance: 0,
            max_debit: 1_000,
            peer_link_tiers: BTreeMap::new(),
        }
    }

    /// Select a placement target using `FabricScheduler` (returning `None` for local host).
    pub async fn select_placement_peer(
        &self,
        target_peer: Option<&str>,
        required_arch: Option<&str>,
        required_gpu: bool,
        vcpus: u32,
        memory_bytes: u64,
    ) -> FabricResult<Option<PeerEntry>> {
        let local_meta = self.local_meta();
        let local_hex = hex_encode(&local_meta.host_id.0);
        if let Some(target) = target_peer {
            if target == local_meta.node_name || local_hex.starts_with(target) {
                return Ok(None);
            }
            return Ok(Some(self.resolve_target_peer(target).await?));
        }

        let peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        let override_any = required_arch.is_none();
        let req_arch = required_arch.unwrap_or("any").to_string();

        let runtime_candidates: Vec<&str> = if required_gpu {
            vec!["ext.nvidia/cuda-rpc", "ext.apple/metal-objc2"]
        } else {
            vec!["core.vm"]
        };

        let mut last_err = None;
        let now = BootTime::now();
        for rt_str in runtime_candidates {
            let Ok(rt_id) = RuntimeId::new(rt_str) else {
                continue;
            };
            let mut sched = FabricScheduler::new();
            sched.upsert_host(Self::build_host_capacity_profile(&local_meta, override_any));
            for p in &peers {
                sched.upsert_host(Self::build_host_capacity_profile(&p.meta, override_any));
            }
            let req = WorkloadPlacementRequest {
                entity_id: EntityId(local_meta.host_id.0),
                tenant_id: "fleet-vm".to_string(),
                runtime_id: rt_id,
                synchronicity: SynchronicityClass::RealTimeInteractive,
                required_arch: req_arch.clone(),
                required_abi: req_arch.clone(),
                cpu_millis: u64::from(vcpus.max(1)).saturating_mul(1_000),
                mem_bytes: memory_bytes.max(128 << 20),
                storage_bytes: 0,
                residency_allow: Vec::new(),
                anti_affinity_sites: Vec::new(),
                preferred_peer: None,
                queued_since_boot: now,
            };
            match sched.place_workload(&req, now) {
                Ok(decision) => {
                    if decision.host_id == local_meta.host_id {
                        return Ok(None);
                    }
                    if let Some(peer) = peers.iter().find(|p| p.meta.host_id == decision.host_id).cloned()
                    {
                        return Ok(Some(peer));
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            FabricError::Denied("no fleet host matched scheduling constraints".into())
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn vm_boot_fleet(
        &self,
        target_peer: Option<String>,
        required_arch: Option<String>,
        required_gpu: bool,
        kernel_path: Option<String>,
        initrd_path: Option<String>,
        cmdline: String,
        vcpus: u32,
        memory_bytes: u64,
        workspace_dir: Option<String>,
        workspace_id: Option<String>,
        enable_rosetta: bool,
        vm_name: Option<String>,
        rootfs_image: Option<String>,
        persistent: bool,
    ) -> FabricResult<DaemonVmInfo> {
        let target = self
            .select_placement_peer(
                target_peer.as_deref(),
                required_arch.as_deref(),
                required_gpu,
                vcpus,
                memory_bytes,
            )
            .await?;
        match target {
            None => {
                let kpath = kernel_path
                    .or_else(|| self.host_caps.default_kernel.clone())
                    .ok_or_else(|| {
                        FabricError::NotFound(format!(
                            "no default kernel configured on {}",
                            self.identity.node_name
                        ))
                    })?;
                let ipath = initrd_path.or_else(|| self.host_caps.default_initrd.clone());
                self.vm_boot_interactive(
                    kpath,
                    ipath,
                    cmdline,
                    vcpus,
                    memory_bytes,
                    None,
                    workspace_dir,
                    workspace_id,
                    enable_rosetta,
                    vm_name,
                    rootfs_image,
                    persistent,
                )
                .await
            }
            Some(peer) => {
                let req = RemoteVmBootReq {
                    kernel_path,
                    initrd_path,
                    cmdline,
                    vcpus,
                    memory_bytes,
                    runtime_id: None,
                    workspace_dir,
                    workspace_id,
                    enable_rosetta,
                    vm_name,
                    rootfs_image,
                    persistent: Some(persistent),
                };
                let payload = minicbor::to_vec(&req)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmBootRemote: {e}")))?;
                let resp = self
                    .call_peer_addr(&peer.connect_addr, PeerFrameOp::VmBootRemote, payload)
                    .await?;
                let mut info: DaemonVmInfo = minicbor::decode(&resp.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmInfo: {e}")))?;
                info.owner_node = Some(peer.meta.node_name.clone());
                self.remote_vms.lock().await.insert(
                    info.vm_id_hex.clone(),
                    RemoteVmRoute {
                        owner_node: peer.meta.node_name,
                        connect_addr: peer.connect_addr,
                        info: info.clone(),
                    },
                );
                Ok(info)
            }
        }
    }

    async fn vm_list_fleet(&self) -> Vec<DaemonVmInfo> {
        let mut all: Vec<DaemonVmInfo> = self
            .vms
            .lock()
            .await
            .values()
            .map(|v| {
                let mut info = v.info.clone();
                info.owner_node = Some(self.identity.node_name.clone());
                info
            })
            .collect();

        let peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        let mut refreshed = BTreeMap::new();
        for peer in peers {
            if let Ok(resp) = self
                .call_peer_addr(&peer.connect_addr, PeerFrameOp::VmListRemote, Vec::new())
                .await
            {
                if let Ok(list) = minicbor::decode::<Vec<DaemonVmInfo>>(&resp.payload) {
                    for mut info in list {
                        info.owner_node = Some(peer.meta.node_name.clone());
                        refreshed.insert(
                            info.vm_id_hex.clone(),
                            RemoteVmRoute {
                                owner_node: peer.meta.node_name.clone(),
                                connect_addr: peer.connect_addr.clone(),
                                info: info.clone(),
                            },
                        );
                        all.push(info);
                    }
                }
            }
        }
        *self.remote_vms.lock().await = refreshed;
        all
    }

    async fn resolve_vm_owner(&self, id_or_name: &str) -> FabricResult<VmLocation> {
        if let Some(id) = self.resolve_local_vm_id(id_or_name).await {
            return Ok(VmLocation::Local(id));
        }
        {
            let remote = self.remote_vms.lock().await;
            if let Some(route) = remote.get(id_or_name).cloned() {
                return Ok(VmLocation::Remote(Box::new(route)));
            }
            if let Some(route) = remote
                .values()
                .find(|r| r.info.vm_name.as_deref() == Some(id_or_name))
                .cloned()
            {
                return Ok(VmLocation::Remote(Box::new(route)));
            }
        }
        let _ = self.vm_list_fleet().await;
        {
            let remote = self.remote_vms.lock().await;
            if let Some(route) = remote.get(id_or_name).cloned() {
                return Ok(VmLocation::Remote(Box::new(route)));
            }
            if let Some(route) = remote
                .values()
                .find(|r| r.info.vm_name.as_deref() == Some(id_or_name))
                .cloned()
            {
                return Ok(VmLocation::Remote(Box::new(route)));
            }
        }
        Err(FabricError::NotFound(format!(
            "vm '{id_or_name}' not found on fleet"
        )))
    }

    async fn vm_ping(&self, vm_id_hex: &str) -> FabricResult<(String, String, bool)> {
        match self.resolve_vm_owner(vm_id_hex).await? {
            VmLocation::Local(id) => self.vm_ping_local(&id).await,
            VmLocation::Remote(route) => {
                let payload = minicbor::to_vec(&route.info.vm_id_hex)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmPingRemote: {e}")))?;
                let resp = self
                    .call_peer_addr(&route.connect_addr, PeerFrameOp::VmPingRemote, payload)
                    .await?;
                minicbor::decode(&resp.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmPing resp: {e}")))
            }
        }
    }

    async fn vm_ping_local(&self, vm_id_hex: &str) -> FabricResult<(String, String, bool)> {
        #[cfg(unix)]
        {
            match self
                .send_guest_agent_rpc(vm_id_hex, &GuestAgentReq::Ping)
                .await?
            {
                GuestAgentResp::Pong {
                    kernel,
                    arch,
                    workspace_mounted,
                    ..
                } => Ok((kernel, arch, workspace_mounted)),
                GuestAgentResp::Error { message } => Err(FabricError::Transport(message)),
                other => Err(FabricError::Transport(format!(
                    "unexpected guest ping resp: {other:?}"
                ))),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = vm_id_hex;
            Err(FabricError::Unsupported("vsock ping requires Unix".into()))
        }
    }

    async fn vm_exec(
        &self,
        vm_id_hex: &str,
        argv: Vec<String>,
        cwd: Option<String>,
        env: Vec<(String, String)>,
        stdin: Vec<u8>,
    ) -> FabricResult<(i32, Vec<u8>, Vec<u8>)> {
        match self.resolve_vm_owner(vm_id_hex).await? {
            VmLocation::Local(id) => self.vm_exec_local(&id, argv, cwd, env, stdin).await,
            VmLocation::Remote(route) => {
                let payload = minicbor::to_vec(&RemoteVmExecReq {
                    vm_id_hex: route.info.vm_id_hex.clone(),
                    argv,
                    cwd,
                    env,
                    stdin,
                })
                .map_err(|e| FabricError::InvalidState(format!("encode VmExecRemote: {e}")))?;
                let resp = self
                    .call_peer_addr(&route.connect_addr, PeerFrameOp::VmExecRemote, payload)
                    .await?;
                minicbor::decode(&resp.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmExec resp: {e}")))
            }
        }
    }

    async fn vm_exec_local(
        &self,
        vm_id_hex: &str,
        argv: Vec<String>,
        cwd: Option<String>,
        env: Vec<(String, String)>,
        stdin: Vec<u8>,
    ) -> FabricResult<(i32, Vec<u8>, Vec<u8>)> {
        #[cfg(unix)]
        {
            match self
                .send_guest_agent_rpc(
                    vm_id_hex,
                    &GuestAgentReq::Exec {
                        argv,
                        cwd,
                        env,
                        stdin,
                    },
                )
                .await?
            {
                GuestAgentResp::ExecResult {
                    exit_code,
                    stdout,
                    stderr,
                } => Ok((exit_code, stdout, stderr)),
                GuestAgentResp::Error { message } => Err(FabricError::Transport(message)),
                other => Err(FabricError::Transport(format!(
                    "unexpected guest exec resp: {other:?}"
                ))),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (vm_id_hex, argv, cwd, env, stdin);
            Err(FabricError::Unsupported("vsock exec requires Unix".into()))
        }
    }

    /// Pack a local VM's `/workspace` files into replicated CAS and return its manifest.
    pub async fn pack_local_workspace(
        &self,
        vm_id_hex: &str,
    ) -> FabricResult<WorkspaceBundleManifest> {
        let (ws_dir, ws_id) = {
            let vms = self.vms.lock().await;
            let vm = vms
                .get(vm_id_hex)
                .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
            (
                vm.workspace_dir.clone().ok_or_else(|| {
                    FabricError::Unsupported(format!("vm {vm_id_hex} has no workspace_dir"))
                })?,
                vm.info.workspace_id.clone(),
            )
        };
        let raw_files = collect_workspace_files(&ws_dir)?;
        let mut entries = Vec::with_capacity(raw_files.len());
        for (rel_path, mode, data) in raw_files {
            let (manifest_digest, _, _) = self.cas_put(&data).await?;
            entries.push(WorkspaceFileEntry {
                rel_path,
                mode,
                digest: manifest_digest,
                size_bytes: u64::try_from(data.len()).unwrap_or(u64::MAX),
            });
        }
        let root_digest = compute_workspace_root_digest(&entries);
        Ok(WorkspaceBundleManifest {
            workspace_id: ws_id,
            root_digest,
            files: entries,
        })
    }

    /// Hydrate a `WorkspaceBundleManifest` into a local VM's `/workspace` directory via CAS.
    pub async fn hydrate_local_workspace(
        &self,
        vm_id_hex: &str,
        manifest: &WorkspaceBundleManifest,
    ) -> FabricResult<u32> {
        let ws_dir = self
            .vms
            .lock()
            .await
            .get(vm_id_hex)
            .and_then(|v| v.workspace_dir.clone())
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} workspace missing")))?;
        fs::create_dir_all(&ws_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir workspace: {e}")))?;
        let mut written = 0u32;
        for entry in &manifest.files {
            let safe_rel = validate_safe_rel_path(&entry.rel_path)?;
            let target = ws_dir.join(safe_rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| FabricError::Transport(format!("mkdir parent: {e}")))?;
            }
            let data = self.cas_get(entry.digest).await?;
            fs::write(&target, &data)
                .map_err(|e| FabricError::Transport(format!("write {}: {e}", target.display())))?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(
                    &target,
                    std::fs::Permissions::from_mode(entry.mode & 0o777),
                );
            }
            written = written.saturating_add(1);
        }
        Ok(written)
    }

    async fn vm_migrate(&self, vm_id_hex: &str, target_peer: &str) -> FabricResult<DaemonControlResp> {
        let src_loc = self.resolve_vm_owner(vm_id_hex).await?;
        let local_name = self.identity.node_name.clone();
        let local_hex = hex_encode(&self.identity.host_id.0);
        let dst_peer = if target_peer == local_name || local_hex.starts_with(target_peer) {
            None
        } else {
            Some(self.resolve_target_peer(target_peer).await?)
        };

        let (src_vm_id_hex, src_node, src_info) = match &src_loc {
            VmLocation::Local(id) => {
                let info = self
                    .vms
                    .lock()
                    .await
                    .get(id)
                    .map(|v| v.info.clone())
                    .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
                (id.clone(), local_name.clone(), info)
            }
            VmLocation::Remote(r) => (
                r.info.vm_id_hex.clone(),
                r.owner_node.clone(),
                r.info.clone(),
            ),
        };

        let dst_node = dst_peer
            .as_ref()
            .map(|p| p.meta.node_name.clone())
            .unwrap_or_else(|| local_name.clone());
        if src_node == dst_node {
            return Err(FabricError::InvalidState(format!(
                "vm {src_vm_id_hex} is already running on {dst_node}"
            )));
        }

        // 1. Pack source workspace into CAS.
        let manifest = match &src_loc {
            VmLocation::Local(_) => self.pack_local_workspace(&src_vm_id_hex).await?,
            VmLocation::Remote(r) => {
                let payload = minicbor::to_vec(&src_vm_id_hex).map_err(|e| {
                    FabricError::InvalidState(format!("encode WorkspacePackRemote: {e}"))
                })?;
                let resp = self
                    .call_peer_addr(&r.connect_addr, PeerFrameOp::WorkspacePackRemote, payload)
                    .await?;
                minicbor::decode(&resp.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode WorkspaceBundleManifest: {e}"))
                })?
            }
        };

        // 2. Ensure target peer holds every workspace file object if source wasn't local.
        if let Some(ref peer) = dst_peer {
            for entry in &manifest.files {
                let data = self.cas_get(entry.digest).await?;
                let _ = self.cas_put(&data).await?;
                let _ = self
                    .push_chunk_to_addr(&peer.connect_addr, entry.digest, {
                        self.cas.get_chunk(entry.digest).unwrap_or(data)
                    })
                    .await;
            }
        }

        // 3. Boot new interactive VM on destination (preserving name, persistent disk policy, and workspace_id).
        let dst_persistent = src_info.persistent.unwrap_or(false);
        let dst_rootfs = if dst_persistent || src_info.rootfs_image.is_some() {
            Some("auto".to_string())
        } else {
            None
        };
        let new_info = self
            .vm_boot_fleet(
                Some(dst_node.clone()),
                None,
                false,
                None,
                None,
                "quiet".to_string(),
                src_info.vcpus,
                src_info.memory_bytes,
                None,
                manifest.workspace_id.clone().or(src_info.workspace_id),
                false,
                src_info.vm_name.clone(),
                dst_rootfs,
                dst_persistent,
            )
            .await?;

        // 4. Hydrate workspace into new VM.
        let files_migrated = match &dst_peer {
            None => self.hydrate_local_workspace(&new_info.vm_id_hex, &manifest).await?,
            Some(peer) => {
                let req = WorkspaceHydrateReq {
                    vm_id_hex: new_info.vm_id_hex.clone(),
                    manifest: manifest.clone(),
                };
                let payload = minicbor::to_vec(&req).map_err(|e| {
                    FabricError::InvalidState(format!("encode WorkspaceHydrateRemote: {e}"))
                })?;
                let resp = self
                    .call_peer_addr(&peer.connect_addr, PeerFrameOp::WorkspaceHydrateRemote, payload)
                    .await?;
                minicbor::decode(&resp.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode hydrate count: {e}")))?
            }
        };

        // 5. Stop exact old VM on source host.
        let _ = self.vm_stop_by_location(&src_loc, &src_vm_id_hex).await;

        Ok(DaemonControlResp::VmMigrated {
            old_vm_id_hex: src_vm_id_hex,
            new_vm_id_hex: new_info.vm_id_hex,
            source_node: src_node,
            target_node: dst_node,
            workspace_root_hex: hex_encode(&manifest.root_digest.0),
            files_migrated,
        })
    }

    /// Execute a live `devlease`-backed GPU/accelerator probe or claim locally.
    pub async fn execute_local_gpu_dispatch(
        &self,
        backend: Option<&str>,
        op: &str,
    ) -> FabricResult<(String, String, String)> {
        let req_backend = backend.map(|s| s.to_ascii_lowercase());
        #[cfg(target_os = "macos")]
        {
            use fabric_schema::runtime::{
                ArtifactRoot, LivenessAndIdleSource, MediaType, StatePresenterKind,
            };
            use fabric_traits::{ExecutionRuntime, RuntimeClaimSpec};

            if matches!(
                req_backend.as_deref(),
                Some("cuda" | "nvidia" | "rocm" | "amd")
            ) {
                return Err(FabricError::Unsupported(format!(
                    "backend {:?} unavailable on macOS host {}",
                    backend, self.identity.node_name
                )));
            }
            let metal = devlease::probe_metal_device().ok_or_else(|| {
                FabricError::NotFound(format!(
                    "no Metal GPU detected on {}",
                    self.identity.node_name
                ))
            })?;
            let preempt = devlease::probe_apple_owner_preempt();
            let gate = Arc::new(devlease::ApplePreemptGate::default());
            let runtime = devlease::AppleAcceleratorRuntime::new(
                devlease::AppleBackendKind::MetalObjc2,
                self.identity.host_id,
                Some(metal.clone()),
                gate,
                4,
            )?;
            if op == "gated-claim" {
                let _ = runtime.apply_preempt_snapshot(&preempt)?;
            }
            let mut session_id = [0u8; 16];
            session_id[..8].copy_from_slice(&BootTime::now().as_millis().to_le_bytes());
            let rt_id = RuntimeId::new(devlease::APPLE_METAL_RUNTIME_ID)?;
            let claim = RuntimeClaimSpec {
                session_id,
                entity_id: EntityId(self.identity.host_id.0),
                runtime_id: rt_id,
                artifact_root: ArtifactRoot {
                    root_hash: [0u8; 32],
                    media_type: MediaType(
                        devlease::AppleBackendKind::MetalObjc2
                            .media_type_str()
                            .to_string(),
                    ),
                    size_bytes: 0,
                    manifest_cbor: vec![0xa0],
                    boot_payload: None,
                    extra: BTreeMap::new(),
                },
                presenter_kind: StatePresenterKind::CasDirect,
                liveness_source: LivenessAndIdleSource::RuntimeReported,
                attestation_profile: AttestationProfile::SignedWorkerQuote,
                vcpus: 1,
                memory_bytes: 128 << 20,
                extra: BTreeMap::new(),
            };
            let handle = runtime.claim(claim).await?;
            let ckpt = runtime.checkpoint(&handle).await?;
            runtime.quiesce(&handle).await?;
            let max_mib = metal.recommended_max_working_set_bytes / (1024 * 1024);
            let payload = format!(
                "registry_id=0x{:x},unified_memory={},max_working_set_mib={},thermal={:?},on_battery={},owner_hid_active={},ckpt={}",
                metal.registry_id,
                metal.unified_memory,
                max_mib,
                preempt.thermal_state,
                preempt.on_battery,
                preempt.owner_hid_active,
                &hex_encode(&ckpt.cas_root.0)[..16],
            );
            Ok((
                devlease::APPLE_METAL_RUNTIME_ID.to_string(),
                metal.name,
                payload,
            ))
        }
        #[cfg(target_os = "linux")]
        {
            if matches!(
                req_backend.as_deref(),
                Some("metal" | "apple" | "mlx" | "ane")
            ) {
                return Err(FabricError::Unsupported(format!(
                    "backend {:?} unavailable on Linux host {}",
                    backend, self.identity.node_name
                )));
            }
            let _ = op;
            let inv = devlease::scan_linux_host_devices()?;
            let nv_pci = inv.accelerators().into_iter().find(|d| d.is_nvidia()).cloned();
            let amd_pci = inv.accelerators().into_iter().find(|d| d.is_amd()).cloned();
            let want_rocm = matches!(req_backend.as_deref(), Some("rocm" | "amd"));
            let want_cuda = matches!(req_backend.as_deref(), Some("cuda" | "nvidia"));

            if !want_rocm && (!inv.nvidia_nodes.is_empty() || nv_pci.is_some()) {
                let smi_out = tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::process::Command::new("nvidia-smi")
                        .args([
                            "--query-gpu=name,driver_version,memory.total,temperature.gpu,utilization.gpu",
                            "--format=csv,noheader",
                        ])
                        .output(),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
                let first_line = smi_out.lines().next().unwrap_or("");
                let parts: Vec<&str> = first_line.split(',').map(str::trim).collect();
                let gpu_name = parts
                    .first()
                    .filter(|s| !s.is_empty())
                    .copied()
                    .unwrap_or("NVIDIA GPU")
                    .to_string();
                let driver_ver = parts
                    .get(1)
                    .filter(|s| !s.is_empty())
                    .copied()
                    .unwrap_or("unknown");
                let temp_c = parts
                    .get(3)
                    .filter(|s| !s.is_empty())
                    .copied()
                    .unwrap_or("N/A");
                let util = parts
                    .get(4)
                    .filter(|s| !s.is_empty())
                    .copied()
                    .unwrap_or("N/A");
                let pci_info = nv_pci.unwrap_or(devlease::PciDeviceInfo {
                    bdf: "0000:00:00.0".into(),
                    vendor_id: "0x10de".into(),
                    device_id: "0x0000".into(),
                    class_code: "0x030200".into(),
                    driver: Some("nvidia".into()),
                    iommu_group: None,
                    sys_path: "/dev/nvidia0".into(),
                });
                let desc = devlease::build_cuda_descriptor(
                    "gpu/cuda-0",
                    &pci_info,
                    0,
                    Some(driver_ver.to_string()),
                    inv.nvidia_nodes.clone(),
                )?;
                let mut seccomp = devlease::SeccompIoctlPolicy::default();
                seccomp.deny_pointer_ioctl(0xC020_4620);
                let seccomp_fail_closed = matches!(
                    seccomp.evaluate_ioctl("gpu/cuda-0", 0xC020_4620),
                    devlease::IoctlAction::FailClosedNodeBound { .. }
                );
                let payload = format!(
                    "driver={driver_ver},nvidia_nodes={},temp_c={temp_c},util={util},pointer_ioctl_fallback_vfio={},seccomp_fail_closed={seccomp_fail_closed}",
                    inv.nvidia_nodes.join("+"),
                    desc.pointer_ioctl_fallback_vfio,
                );
                Ok(("ext.nvidia/cuda-rpc".to_string(), gpu_name, payload))
            } else if !want_cuda {
                if let Some(pci) = amd_pci {
                    let desc = devlease::build_rocm_descriptor(
                        "gpu/rocm-0",
                        &pci,
                        0,
                        None,
                        inv.dri_render_nodes.clone(),
                    )?;
                    let payload = format!(
                        "bdf={},render_nodes={},pointer_ioctl_fallback_vfio={}",
                        pci.bdf,
                        inv.dri_render_nodes.join("+"),
                        desc.pointer_ioctl_fallback_vfio
                    );
                    Ok((
                        "ext.amd/rocm-rpc".to_string(),
                        format!("AMD ROCm ({})", pci.device_id),
                        payload,
                    ))
                } else {
                    Err(FabricError::NotFound(format!(
                        "no supported GPU accelerator on {}",
                        self.identity.node_name
                    )))
                }
            } else {
                Err(FabricError::NotFound(format!(
                    "no supported GPU accelerator on {}",
                    self.identity.node_name
                )))
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (req_backend, op);
            Err(FabricError::Unsupported(
                "GPU dispatch requires macOS or Linux".into(),
            ))
        }
    }

    #[cfg(unix)]
    fn bind_guest_fleet_listener(vsock_sock: &Path) -> FabricResult<(PathBuf, UnixListener)> {
        let fleet_path = PathBuf::from(format!("{}_{HOST_FLEET_VSOCK_PORT}", vsock_sock.display()));
        if fleet_path.exists() {
            let _ = fs::remove_file(&fleet_path);
        }
        let listener = UnixListener::bind(&fleet_path).map_err(|e| {
            FabricError::Transport(format!("bind guest fleet sock {}: {e}", fleet_path.display()))
        })?;
        fs::set_permissions(&fleet_path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            FabricError::Transport(format!(
                "chmod guest fleet sock {}: {e}",
                fleet_path.display()
            ))
        })?;
        Ok((fleet_path, listener))
    }

    #[cfg(unix)]
    fn spawn_guest_fleet_proxy(
        &self,
        vm_id_hex: String,
        listener: UnixListener,
        shutdown: Arc<Notify>,
    ) {
        let daemon = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.notified() => break,
                    () = daemon.shutdown_notify.notified() => break,
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { break; };
                        let d = daemon.clone();
                        let vid = vm_id_hex.clone();
                        tokio::spawn(async move {
                            let _ = d.serve_guest_fleet_unix_stream(Some(&vid), stream).await;
                        });
                    }
                }
            }
        });
    }

    /// Serve one guest-initiated `GuestFleetReq` connection from `HOST_FLEET_VSOCK_PORT`.
    #[cfg(unix)]
    pub async fn serve_guest_fleet_unix_stream(
        &self,
        vm_id_hex: Option<&str>,
        mut stream: UnixStream,
    ) -> FabricResult<()> {
        let raw = read_framed_bytes(&mut stream).await?;
        let req: GuestFleetReq = match minicbor::decode(&raw) {
            Ok(r) => r,
            Err(e) => {
                let err = GuestFleetResp::Error {
                    message: format!("decode GuestFleetReq: {e}"),
                };
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
                return Ok(());
            }
        };

        let send_resp = |resp: GuestFleetResp| minicbor::to_vec(&resp);
        match req {
            GuestFleetReq::FleetStatus => {
                let mut summaries = Vec::new();
                let local = self.local_meta();
                summaries.push(GuestPeerSummary {
                    node_name: local.node_name,
                    os: local.os,
                    arch: local.arch,
                    listen_addr: local.listen_addr,
                    gpus: local.gpus.unwrap_or_default(),
                });
                for p in self.peers.lock().await.values() {
                    summaries.push(GuestPeerSummary {
                        node_name: p.meta.node_name.clone(),
                        os: p.meta.os.clone(),
                        arch: p.meta.arch.clone(),
                        listen_addr: p.meta.listen_addr.clone(),
                        gpus: p.meta.gpus.clone().unwrap_or_default(),
                    });
                }
                if let Ok(b) = send_resp(GuestFleetResp::Peers(summaries)) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::FleetExec {
                peer,
                arch,
                argv,
                sync_workspace,
            } => {
                let target_res: FabricResult<Option<String>> = if let Some(p) = peer {
                    Ok(Some(p))
                } else if let Some(a) = arch {
                    let peers: Vec<PeerEntry> =
                        self.peers.lock().await.values().cloned().collect();
                    let found = peers
                        .iter()
                        .find(|p| p.meta.arch == a && p.meta.os == "linux")
                        .or_else(|| peers.iter().find(|p| p.meta.arch == a));
                    if let Some(p) = found {
                        Ok(Some(p.meta.node_name.clone()))
                    } else if std::env::consts::ARCH == a {
                        Ok(None)
                    } else {
                        Err(FabricError::NotFound(format!(
                            "no fleet peer found for arch '{a}'"
                        )))
                    }
                } else {
                    let first = self
                        .peers
                        .lock()
                        .await
                        .values()
                        .next()
                        .map(|p| p.meta.node_name.clone());
                    Ok(first)
                };
                let resp = match target_res {
                    Ok(target) => {
                        let manifest = if sync_workspace {
                            if let Some(vid) = vm_id_hex {
                                match self.pack_local_workspace(vid).await {
                                    Ok(m) => Some(m),
                                    Err(e) => {
                                        if let Ok(b) = send_resp(GuestFleetResp::Error {
                                            message: e.to_string(),
                                        }) {
                                            let _ = write_framed_bytes(&mut stream, &b).await;
                                        }
                                        return Ok(());
                                    }
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        match self
                            .exec_remote_with_workspace(target, argv, 60, manifest)
                            .await
                        {
                            Ok(outcome) => GuestFleetResp::ExecResult {
                                executed_on_node: outcome.executed_on_node,
                                exit_code: outcome.exit_code,
                                stdout: outcome.stdout,
                                stderr: outcome.stderr,
                            },
                            Err(e) => GuestFleetResp::Error {
                                message: e.to_string(),
                            },
                        }
                    }
                    Err(e) => GuestFleetResp::Error {
                        message: e.to_string(),
                    },
                };
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::WorkspaceSync { target_peer } => {
                let Some(vid) = vm_id_hex else {
                    if let Ok(b) = send_resp(GuestFleetResp::Error {
                        message: "workspace sync requires a source VM id".into(),
                    }) {
                        let _ = write_framed_bytes(&mut stream, &b).await;
                    }
                    return Ok(());
                };
                let manifest = match self.pack_local_workspace(vid).await {
                    Ok(m) => m,
                    Err(e) => {
                        if let Ok(b) = send_resp(GuestFleetResp::Error {
                            message: e.to_string(),
                        }) {
                            let _ = write_framed_bytes(&mut stream, &b).await;
                        }
                        return Ok(());
                    }
                };
                let root_hex = hex_encode(&manifest.root_digest.0);
                let local_name = self.identity.node_name.clone();
                let local_hex = hex_encode(&self.identity.host_id.0);
                let target_is_local = target_peer.as_deref().is_none_or(|t| {
                    t == local_name || local_hex.starts_with(t) || t == "local" || t == "self"
                });
                let mut total_synced = 0u64;
                if target_is_local {
                    let siblings: Vec<String> = self
                        .vms
                        .lock()
                        .await
                        .iter()
                        .filter(|(id, v)| {
                            id.as_str() != vid
                                && v.workspace_dir.is_some()
                                && (manifest.workspace_id.is_none()
                                    || v.info.workspace_id == manifest.workspace_id)
                        })
                        .map(|(id, _)| id.clone())
                        .collect();
                    for sib in siblings {
                        if let Ok(n) = self.hydrate_local_workspace(&sib, &manifest).await {
                            total_synced = total_synced.saturating_add(u64::from(n));
                        }
                    }
                }
                let push_targets: Vec<PeerEntry> = match target_peer.as_deref() {
                    Some(t) if t == local_name || local_hex.starts_with(t) || t == "local" || t == "self" => {
                        Vec::new()
                    }
                    Some(t) => match self.resolve_target_peer(t).await {
                        Ok(p) => vec![p],
                        Err(e) => {
                            if let Ok(b) = send_resp(GuestFleetResp::Error {
                                message: e.to_string(),
                            }) {
                                let _ = write_framed_bytes(&mut stream, &b).await;
                            }
                            return Ok(());
                        }
                    },
                    None => self.peers.lock().await.values().cloned().collect(),
                };
                let push_req = WorkspaceSyncPushReq {
                    workspace_id: manifest.workspace_id.clone(),
                    manifest,
                };
                let payload = match minicbor::to_vec(&push_req) {
                    Ok(p) => p,
                    Err(e) => {
                        if let Ok(b) = send_resp(GuestFleetResp::Error {
                            message: format!("encode WorkspaceSyncPush: {e}"),
                        }) {
                            let _ = write_framed_bytes(&mut stream, &b).await;
                        }
                        return Ok(());
                    }
                };
                for peer in push_targets {
                    match self
                        .call_peer_addr(
                            &peer.connect_addr,
                            PeerFrameOp::WorkspaceSyncPush,
                            payload.clone(),
                        )
                        .await
                    {
                        Ok(reply) => {
                            if let Ok(n) = minicbor::decode::<u64>(&reply.payload) {
                                total_synced = total_synced.saturating_add(n);
                            }
                        }
                        Err(e) => {
                            if let Ok(b) = send_resp(GuestFleetResp::Error {
                                message: format!(
                                    "workspace sync to {} failed: {e}",
                                    peer.meta.node_name
                                ),
                            }) {
                                let _ = write_framed_bytes(&mut stream, &b).await;
                            }
                            return Ok(());
                        }
                    }
                }
                if let Ok(b) = send_resp(GuestFleetResp::WorkspaceSynced {
                    files_synced: total_synced,
                    root_digest_hex: root_hex,
                }) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::GpuDispatch { peer, backend, op } => {
                let local_meta = self.local_meta();
                let local_hex = hex_encode(&local_meta.host_id.0);
                let target_peer_opt: FabricResult<Option<PeerEntry>> = if let Some(ref p) = peer {
                    if p == &local_meta.node_name || local_hex.starts_with(p) || p == "local" || p == "self" {
                        Ok(None)
                    } else {
                        self.resolve_target_peer(p).await.map(Some)
                    }
                } else {
                    let want_rt = match backend.as_deref().map(str::to_ascii_lowercase).as_deref() {
                        Some("cuda" | "nvidia") => Some("ext.nvidia/cuda-rpc"),
                        Some("metal" | "apple" | "mlx" | "ane") => Some("ext.apple/metal-objc2"),
                        Some("rocm" | "amd") => Some("ext.amd/rocm-rpc"),
                        _ => None,
                    };
                    let local_matches = match want_rt {
                        Some(rt) => local_meta
                            .runtimes
                            .as_ref()
                            .is_some_and(|rts| rts.iter().any(|r| r == rt)),
                        None => local_meta.gpus.as_ref().is_some_and(|g| !g.is_empty()),
                    };
                    if local_matches {
                        Ok(None)
                    } else {
                        let peers: Vec<PeerEntry> =
                            self.peers.lock().await.values().cloned().collect();
                        let found = peers.into_iter().find(|entry| match want_rt {
                            Some(rt) => entry
                                .meta
                                .runtimes
                                .as_ref()
                                .is_some_and(|rts| rts.iter().any(|r| r == rt)),
                            None => entry.meta.gpus.as_ref().is_some_and(|g| !g.is_empty()),
                        });
                        match found {
                            Some(p) => Ok(Some(p)),
                            None => Err(FabricError::NotFound(format!(
                                "no fleet node exposes GPU backend {:?}",
                                backend
                            ))),
                        }
                    }
                };
                let resp = match target_peer_opt {
                    Ok(None) => match self
                        .execute_local_gpu_dispatch(backend.as_deref(), &op)
                        .await
                    {
                        Ok((b_id, device_name, payload)) => GuestFleetResp::GpuResult {
                            executed_on_node: local_meta.node_name,
                            backend: b_id,
                            device_name,
                            payload,
                        },
                        Err(e) => GuestFleetResp::Error {
                            message: e.to_string(),
                        },
                    },
                    Ok(Some(target)) => {
                        let payload = minicbor::to_vec(&GpuDispatchReq { backend, op }).unwrap_or_default();
                        match self
                            .call_peer_addr(
                                &target.connect_addr,
                                PeerFrameOp::GpuDispatchRemote,
                                payload,
                            )
                            .await
                        {
                            Ok(reply) => match minicbor::decode::<GpuDispatchResp>(&reply.payload) {
                                Ok(r) => GuestFleetResp::GpuResult {
                                    executed_on_node: r.executed_on_node,
                                    backend: r.backend,
                                    device_name: r.device_name,
                                    payload: r.payload,
                                },
                                Err(e) => GuestFleetResp::Error {
                                    message: format!("decode GpuDispatchResp: {e}"),
                                },
                            },
                            Err(e) => GuestFleetResp::Error {
                                message: e.to_string(),
                            },
                        }
                    }
                    Err(e) => GuestFleetResp::Error {
                        message: e.to_string(),
                    },
                };
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::FleetTcpConnect { peer, vm_id, addr } => {
                let local_name = self.identity.node_name.clone();
                let local_hex = hex_encode(&self.identity.host_id.0);
                let is_local =
                    peer == local_name || local_hex.starts_with(&peer) || peer == "local" || peer == "self";
                if is_local {
                    if let Some(vid) = vm_id {
                        let sock = self
                            .vms
                            .lock()
                            .await
                            .get(&vid)
                            .and_then(|v| v.vsock_socket.clone());
                        let Some(sock) = sock else {
                            if let Ok(b) = send_resp(GuestFleetResp::Error {
                                message: format!("vm {vid} has no interactive AF_VSOCK socket"),
                            }) {
                                let _ = write_framed_bytes(&mut stream, &b).await;
                            }
                            return Ok(());
                        };
                        let mut guest = match Self::vsock_connect_stream(&sock, GUEST_AGENT_VSOCK_PORT).await {
                            Ok(g) => g,
                            Err(e) => {
                                if let Ok(b) = send_resp(GuestFleetResp::Error {
                                    message: e.to_string(),
                                }) {
                                    let _ = write_framed_bytes(&mut stream, &b).await;
                                }
                                return Ok(());
                            }
                        };
                        let dial_bytes = minicbor::to_vec(&GuestAgentReq::TcpDial { addr })
                            .map_err(|e| FabricError::InvalidState(format!("encode TcpDial: {e}")))?;
                        write_framed_bytes(&mut guest, &dial_bytes).await?;
                        let resp_raw = read_framed_bytes(&mut guest).await?;
                        let resp: GuestAgentResp = minicbor::decode(&resp_raw)
                            .map_err(|e| FabricError::InvalidState(format!("decode TcpDial resp: {e}")))?;
                        if !matches!(resp, GuestAgentResp::StreamReady) {
                            if let Ok(b) = send_resp(GuestFleetResp::Error {
                                message: format!("guest TcpDial rejected: {resp:?}"),
                            }) {
                                let _ = write_framed_bytes(&mut stream, &b).await;
                            }
                            return Ok(());
                        }
                        if let Ok(b) = send_resp(GuestFleetResp::StreamReady) {
                            write_framed_bytes(&mut stream, &b).await?;
                        }
                        let (mut sr, mut sw) = stream.into_split();
                        let (mut gr, mut gw) = guest.into_split();
                        let t1 = tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut sr, &mut gw).await;
                            let _ = gw.shutdown().await;
                        });
                        let _ = tokio::io::copy(&mut gr, &mut sw).await;
                        let _ = sw.shutdown().await;
                        let _ = t1.await;
                    } else {
                        let target = match tokio::time::timeout(
                            Duration::from_secs(5),
                            TcpStream::connect(&addr),
                        )
                        .await
                        {
                            Ok(Ok(t)) => t,
                            Ok(Err(e)) => {
                                if let Ok(b) = send_resp(GuestFleetResp::Error {
                                    message: format!("connect {addr}: {e}"),
                                }) {
                                    let _ = write_framed_bytes(&mut stream, &b).await;
                                }
                                return Ok(());
                            }
                            Err(_) => {
                                if let Ok(b) = send_resp(GuestFleetResp::Error {
                                    message: format!("connect {addr}: timed out after 5s"),
                                }) {
                                    let _ = write_framed_bytes(&mut stream, &b).await;
                                }
                                return Ok(());
                            }
                        };
                        let _ = target.set_nodelay(true);
                        if let Ok(b) = send_resp(GuestFleetResp::StreamReady) {
                            write_framed_bytes(&mut stream, &b).await?;
                        }
                        let (mut sr, mut sw) = stream.into_split();
                        let (mut tr, mut tw) = target.into_split();
                        let t1 = tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut sr, &mut tw).await;
                            let _ = tw.shutdown().await;
                        });
                        let _ = tokio::io::copy(&mut tr, &mut sw).await;
                        let _ = sw.shutdown().await;
                        let _ = t1.await;
                    }
                } else {
                    let target_peer = match self.resolve_target_peer(&peer).await {
                        Ok(p) => p,
                        Err(e) => {
                            if let Ok(b) = send_resp(GuestFleetResp::Error {
                                message: e.to_string(),
                            }) {
                                let _ = write_framed_bytes(&mut stream, &b).await;
                            }
                            return Ok(());
                        }
                    };
                    let mut peer_tcp = match tokio::time::timeout(
                        Duration::from_secs(5),
                        TcpStream::connect(&target_peer.connect_addr),
                    )
                    .await
                    {
                        Ok(Ok(t)) => t,
                        Ok(Err(e)) => {
                            if let Ok(b) = send_resp(GuestFleetResp::Error {
                                message: format!("connect peer {}: {e}", target_peer.connect_addr),
                            }) {
                                let _ = write_framed_bytes(&mut stream, &b).await;
                            }
                            return Ok(());
                        }
                        Err(_) => {
                            if let Ok(b) = send_resp(GuestFleetResp::Error {
                                message: format!(
                                    "connect peer {}: timed out after 5s",
                                    target_peer.connect_addr
                                ),
                            }) {
                                let _ = write_framed_bytes(&mut stream, &b).await;
                            }
                            return Ok(());
                        }
                    };
                    let _ = peer_tcp.set_nodelay(true);
                    let req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
                    let payload = minicbor::to_vec(&PeerTcpTunnelReq { vm_id, addr })
                        .map_err(|e| FabricError::InvalidState(format!("encode PeerTcpTunnel: {e}")))?;
                    let env = sign_peer_frame(&self.identity, req_id, PeerFrameOp::PeerTcpTunnel, payload);
                    let raw_env = minicbor::to_vec(&env)
                        .map_err(|e| FabricError::InvalidState(format!("encode peer env: {e}")))?;
                    write_framed_bytes(&mut peer_tcp, &raw_env).await?;
                    let reply_raw = read_framed_bytes(&mut peer_tcp).await?;
                    let reply: PeerFrameEnvelope = minicbor::decode(&reply_raw)
                        .map_err(|e| FabricError::InvalidState(format!("decode tunnel ack: {e}")))?;
                    if let Err(e) = verify_peer_frame(&reply) {
                        if let Ok(b) = send_resp(GuestFleetResp::Error {
                            message: e.to_string(),
                        }) {
                            let _ = write_framed_bytes(&mut stream, &b).await;
                        }
                        return Ok(());
                    }
                    if reply.op != PeerFrameOp::Ack {
                        if let Ok(b) = send_resp(GuestFleetResp::Error {
                            message: String::from_utf8_lossy(&reply.payload).into_owned(),
                        }) {
                            let _ = write_framed_bytes(&mut stream, &b).await;
                        }
                        return Ok(());
                    }
                    if let Ok(b) = send_resp(GuestFleetResp::StreamReady) {
                        write_framed_bytes(&mut stream, &b).await?;
                    }
                    let (mut sr, mut sw) = stream.into_split();
                    let (mut pr, mut pw) = peer_tcp.into_split();
                    let t1 = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut sr, &mut pw).await;
                        let _ = pw.shutdown().await;
                    });
                    let _ = tokio::io::copy(&mut pr, &mut sw).await;
                    let _ = sw.shutdown().await;
                    let _ = t1.await;
                }
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    async fn serve_remote_tcp_tunnel_upgrade(
        &self,
        mut peer_stream: TcpStream,
        env: PeerFrameEnvelope,
    ) -> FabricResult<()> {
        if let Err(e) = verify_peer_frame(&env) {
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
        let req: PeerTcpTunnelReq = match minicbor::decode(&env.payload) {
            Ok(r) => r,
            Err(e) => {
                let err = sign_peer_frame(
                    &self.identity,
                    env.request_id,
                    PeerFrameOp::Error,
                    format!("decode PeerTcpTunnel: {e}").into_bytes(),
                );
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut peer_stream, &b).await;
                }
                return Ok(());
            }
        };
        if let Some(vid) = req.vm_id {
            let sock = self
                .vms
                .lock()
                .await
                .get(&vid)
                .and_then(|v| v.vsock_socket.clone());
            let Some(sock) = sock else {
                let err = sign_peer_frame(
                    &self.identity,
                    env.request_id,
                    PeerFrameOp::Error,
                    format!("vm {vid} has no interactive AF_VSOCK socket").into_bytes(),
                );
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut peer_stream, &b).await;
                }
                return Ok(());
            };
            let mut guest = match Self::vsock_connect_stream(&sock, GUEST_AGENT_VSOCK_PORT).await {
                Ok(g) => g,
                Err(e) => {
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
            };
            let dial_bytes = minicbor::to_vec(&GuestAgentReq::TcpDial { addr: req.addr })
                .map_err(|e| FabricError::InvalidState(format!("encode TcpDial: {e}")))?;
            write_framed_bytes(&mut guest, &dial_bytes).await?;
            let resp_raw = read_framed_bytes(&mut guest).await?;
            let resp: GuestAgentResp = minicbor::decode(&resp_raw)
                .map_err(|e| FabricError::InvalidState(format!("decode TcpDial resp: {e}")))?;
            if !matches!(resp, GuestAgentResp::StreamReady) {
                let err = sign_peer_frame(
                    &self.identity,
                    env.request_id,
                    PeerFrameOp::Error,
                    format!("unexpected guest TcpDial resp: {resp:?}").into_bytes(),
                );
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut peer_stream, &b).await;
                }
                return Ok(());
            }
            let ack = sign_peer_frame(&self.identity, env.request_id, PeerFrameOp::Ack, Vec::new());
            let ack_bytes = minicbor::to_vec(&ack)
                .map_err(|e| FabricError::InvalidState(format!("encode Ack: {e}")))?;
            write_framed_bytes(&mut peer_stream, &ack_bytes).await?;

            let (mut pr, mut pw) = peer_stream.into_split();
            let (mut gr, mut gw) = guest.into_split();
            let t1 = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut pr, &mut gw).await;
                let _ = gw.shutdown().await;
            });
            let _ = tokio::io::copy(&mut gr, &mut pw).await;
            let _ = pw.shutdown().await;
            let _ = t1.await;
        } else {
            let target = match tokio::time::timeout(
                Duration::from_secs(5),
                TcpStream::connect(&req.addr),
            )
            .await
            {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => {
                    let err = sign_peer_frame(
                        &self.identity,
                        env.request_id,
                        PeerFrameOp::Error,
                        format!("connect {}: {e}", req.addr).into_bytes(),
                    );
                    if let Ok(b) = minicbor::to_vec(&err) {
                        let _ = write_framed_bytes(&mut peer_stream, &b).await;
                    }
                    return Ok(());
                }
                Err(_) => {
                    let err = sign_peer_frame(
                        &self.identity,
                        env.request_id,
                        PeerFrameOp::Error,
                        format!("connect {}: timed out after 5s", req.addr).into_bytes(),
                    );
                    if let Ok(b) = minicbor::to_vec(&err) {
                        let _ = write_framed_bytes(&mut peer_stream, &b).await;
                    }
                    return Ok(());
                }
            };
            let _ = target.set_nodelay(true);
            let ack = sign_peer_frame(&self.identity, env.request_id, PeerFrameOp::Ack, Vec::new());
            let ack_bytes = minicbor::to_vec(&ack)
                .map_err(|e| FabricError::InvalidState(format!("encode Ack: {e}")))?;
            write_framed_bytes(&mut peer_stream, &ack_bytes).await?;

            let (mut pr, mut pw) = peer_stream.into_split();
            let (mut tr, mut tw) = target.into_split();
            let t1 = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut pr, &mut tw).await;
                let _ = tw.shutdown().await;
            });
            let _ = tokio::io::copy(&mut tr, &mut pw).await;
            let _ = pw.shutdown().await;
            let _ = t1.await;
        }
        Ok(())
    }

    #[cfg(unix)]
    async fn serve_remote_vm_shell_upgrade(
        &self,
        mut peer_stream: TcpStream,
        env: PeerFrameEnvelope,
    ) -> FabricResult<()> {
        if let Err(e) = verify_peer_frame(&env) {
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
        let req: RemoteVmShellReq = match minicbor::decode(&env.payload) {
            Ok(r) => r,
            Err(e) => {
                let err = sign_peer_frame(
                    &self.identity,
                    env.request_id,
                    PeerFrameOp::Error,
                    format!("decode VmShellRemote: {e}").into_bytes(),
                );
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut peer_stream, &b).await;
                }
                return Ok(());
            }
        };
        let sock = match self
            .vms
            .lock()
            .await
            .get(&req.vm_id_hex)
            .and_then(|v| v.vsock_socket.clone())
        {
            Some(s) => s,
            None => {
                let err = sign_peer_frame(
                    &self.identity,
                    env.request_id,
                    PeerFrameOp::Error,
                    format!("vm {} has no interactive AF_VSOCK socket", req.vm_id_hex).into_bytes(),
                );
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut peer_stream, &b).await;
                }
                return Ok(());
            }
        };
        let mut guest = match Self::vsock_connect_stream(&sock, GUEST_AGENT_VSOCK_PORT).await {
            Ok(g) => g,
            Err(e) => {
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
        };
        let start_bytes = minicbor::to_vec(&GuestAgentReq::ShellStart {
            argv: req.argv,
            cwd: req.cwd,
            tty: req.tty,
            rows: req.rows,
            cols: req.cols,
        })
        .map_err(|e| FabricError::InvalidState(format!("encode ShellStart: {e}")))?;
        write_framed_bytes(&mut guest, &start_bytes).await?;
        let resp_raw = read_framed_bytes(&mut guest).await?;
        let resp: GuestAgentResp = minicbor::decode(&resp_raw)
            .map_err(|e| FabricError::InvalidState(format!("decode ShellStart resp: {e}")))?;
        if !matches!(resp, GuestAgentResp::StreamReady) {
            let err = sign_peer_frame(
                &self.identity,
                env.request_id,
                PeerFrameOp::Error,
                format!("unexpected guest ShellStart resp: {resp:?}").into_bytes(),
            );
            if let Ok(b) = minicbor::to_vec(&err) {
                let _ = write_framed_bytes(&mut peer_stream, &b).await;
            }
            return Ok(());
        }
        let ack = sign_peer_frame(&self.identity, env.request_id, PeerFrameOp::Ack, Vec::new());
        let ack_bytes = minicbor::to_vec(&ack)
            .map_err(|e| FabricError::InvalidState(format!("encode Ack: {e}")))?;
        write_framed_bytes(&mut peer_stream, &ack_bytes).await?;

        let (mut pr, mut pw) = peer_stream.into_split();
        let (mut gr, mut gw) = guest.into_split();
        let t1 = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut pr, &mut gw).await;
            let _ = gw.shutdown().await;
        });
        let _ = tokio::io::copy(&mut gr, &mut pw).await;
        let _ = pw.shutdown().await;
        let _ = t1.await;
        Ok(())
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    async fn serve_vm_shell_upgrade(
        &self,
        mut client: UnixStream,
        vm_id_hex: &str,
        argv: Vec<String>,
        cwd: Option<String>,
        tty: Option<bool>,
        rows: Option<u16>,
        cols: Option<u16>,
    ) -> FabricResult<()> {
        let loc = match self.resolve_vm_owner(vm_id_hex).await {
            Ok(l) => l,
            Err(e) => {
                let err = DaemonControlResp::Error {
                    message: e.to_string(),
                };
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut client, &b).await;
                }
                return Ok(());
            }
        };
        let local_id = match loc {
            VmLocation::Remote(route) => {
                let mut peer_tcp = match tokio::time::timeout(
                    Duration::from_secs(5),
                    TcpStream::connect(&route.connect_addr),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        let err = DaemonControlResp::Error {
                            message: format!("connect peer {}: {e}", route.connect_addr),
                        };
                        if let Ok(b) = minicbor::to_vec(&err) {
                            let _ = write_framed_bytes(&mut client, &b).await;
                        }
                        return Ok(());
                    }
                    Err(_) => {
                        let err = DaemonControlResp::Error {
                            message: format!(
                                "connect peer {}: timed out after 5s",
                                route.connect_addr
                            ),
                        };
                        if let Ok(b) = minicbor::to_vec(&err) {
                            let _ = write_framed_bytes(&mut client, &b).await;
                        }
                        return Ok(());
                    }
                };
                let _ = peer_tcp.set_nodelay(true);
                let req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
                let payload = minicbor::to_vec(&RemoteVmShellReq {
                    vm_id_hex: route.info.vm_id_hex.clone(),
                    argv,
                    cwd,
                    tty,
                    rows,
                    cols,
                })
                .map_err(|e| FabricError::InvalidState(format!("encode VmShellRemote: {e}")))?;
                let env = sign_peer_frame(&self.identity, req_id, PeerFrameOp::VmShellRemote, payload);
                let raw = minicbor::to_vec(&env)
                    .map_err(|e| FabricError::InvalidState(format!("encode env: {e}")))?;
                write_framed_bytes(&mut peer_tcp, &raw).await?;
                let reply_raw = read_framed_bytes(&mut peer_tcp).await?;
                let reply: PeerFrameEnvelope = minicbor::decode(&reply_raw)
                    .map_err(|e| FabricError::InvalidState(format!("decode shell ack: {e}")))?;
                if let Err(e) = verify_peer_frame(&reply) {
                    let err = DaemonControlResp::Error {
                        message: e.to_string(),
                    };
                    if let Ok(b) = minicbor::to_vec(&err) {
                        let _ = write_framed_bytes(&mut client, &b).await;
                    }
                    return Ok(());
                }
                if reply.op != PeerFrameOp::Ack {
                    let err = DaemonControlResp::Error {
                        message: String::from_utf8_lossy(&reply.payload).into_owned(),
                    };
                    if let Ok(b) = minicbor::to_vec(&err) {
                        let _ = write_framed_bytes(&mut client, &b).await;
                    }
                    return Ok(());
                }
                let ready = minicbor::to_vec(&DaemonControlResp::StreamReady)
                    .map_err(|e| FabricError::InvalidState(format!("encode StreamReady: {e}")))?;
                write_framed_bytes(&mut client, &ready).await?;
                let (mut cli_r, mut cli_w) = client.into_split();
                let (mut pr, mut pw) = peer_tcp.into_split();
                let t1 = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut cli_r, &mut pw).await;
                    let _ = pw.shutdown().await;
                });
                let _ = tokio::io::copy(&mut pr, &mut cli_w).await;
                let _ = cli_w.shutdown().await;
                let _ = t1.await;
                return Ok(());
            }
            VmLocation::Local(id) => id,
        };

        let sock = match self
            .vms
            .lock()
            .await
            .get(&local_id)
            .and_then(|v| v.vsock_socket.clone())
        {
            Some(s) => s,
            None => {
                let err = DaemonControlResp::Error {
                    message: format!("vm {vm_id_hex} has no interactive AF_VSOCK agent socket"),
                };
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut client, &b).await;
                }
                return Ok(());
            }
        };
        let mut guest = match Self::vsock_connect_stream(&sock, GUEST_AGENT_VSOCK_PORT).await {
            Ok(g) => g,
            Err(e) => {
                let err = DaemonControlResp::Error {
                    message: e.to_string(),
                };
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut client, &b).await;
                }
                return Ok(());
            }
        };
        let req_bytes = minicbor::to_vec(&GuestAgentReq::ShellStart {
            argv,
            cwd,
            tty,
            rows,
            cols,
        })
            .map_err(|e| FabricError::InvalidState(format!("encode ShellStart: {e}")))?;
        write_framed_bytes(&mut guest, &req_bytes).await?;
        let resp_raw = read_framed_bytes(&mut guest).await?;
        let resp: GuestAgentResp = minicbor::decode(&resp_raw)
            .map_err(|e| FabricError::InvalidState(format!("decode ShellStart resp: {e}")))?;
        match resp {
            GuestAgentResp::StreamReady => {
                let ready = minicbor::to_vec(&DaemonControlResp::StreamReady)
                    .map_err(|e| FabricError::InvalidState(format!("encode StreamReady: {e}")))?;
                write_framed_bytes(&mut client, &ready).await?;
            }
            GuestAgentResp::Error { message } => {
                let err = DaemonControlResp::Error { message };
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut client, &b).await;
                }
                return Ok(());
            }
            other => {
                let err = DaemonControlResp::Error {
                    message: format!("unexpected ShellStart resp: {other:?}"),
                };
                if let Ok(b) = minicbor::to_vec(&err) {
                    let _ = write_framed_bytes(&mut client, &b).await;
                }
                return Ok(());
            }
        }

        let (mut cli_r, mut cli_w) = client.into_split();
        let (mut gst_r, mut gst_w) = guest.into_split();
        let t1 = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut cli_r, &mut gst_w).await;
            let _ = gst_w.shutdown().await;
        });
        let _ = tokio::io::copy(&mut gst_r, &mut cli_w).await;
        let _ = cli_w.shutdown().await;
        let _ = t1.await;
        Ok(())
    }

    async fn vm_stop_by_location(&self, loc: &VmLocation, exact_id: &str) -> FabricResult<()> {
        match loc {
            VmLocation::Local(id) => self.stop_local_vm_internal(id, true).await,
            VmLocation::Remote(route) => {
                let payload = minicbor::to_vec(exact_id)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmStopRemote: {e}")))?;
                let _ = self
                    .call_peer_addr(&route.connect_addr, PeerFrameOp::VmStopRemote, payload)
                    .await?;
                self.remote_vms.lock().await.remove(exact_id);
                Ok(())
            }
        }
    }

    async fn vm_stop(&self, vm_id_hex: &str) -> FabricResult<()> {
        let loc = self.resolve_vm_owner(vm_id_hex).await?;
        let exact_id = match &loc {
            VmLocation::Local(id) => id.clone(),
            VmLocation::Remote(r) => r.info.vm_id_hex.clone(),
        };
        self.vm_stop_by_location(&loc, &exact_id).await
    }

    async fn vm_stop_local(&self, vm_id_hex: &str) -> FabricResult<()> {
        let resolved_id = self
            .resolve_local_vm_id(vm_id_hex)
            .await
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        self.stop_local_vm_internal(&resolved_id, true).await
    }

    async fn stop_local_vm_internal(
        &self,
        vm_id_hex: &str,
        forget_persistent: bool,
    ) -> FabricResult<()> {
        let vm = self
            .vms
            .lock()
            .await
            .remove(vm_id_hex)
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        if forget_persistent && vm.info.persistent == Some(true) {
            let key = vm.info.vm_name.as_deref().unwrap_or(vm_id_hex);
            self.remove_persistent_vm_record(key);
        }
        if let Some(notify) = vm.fleet_shutdown {
            notify.notify_waiters();
        }
        if let Some(ref fsock) = vm.fleet_socket {
            let _ = fs::remove_file(fsock);
        }
        #[cfg(unix)]
        if vm.interactive {
            if let Some(ref sock) = vm.vsock_socket {
                if let Ok(Ok(mut s)) = tokio::time::timeout(
                    Duration::from_secs(1),
                    Self::vsock_connect_stream(sock, GUEST_AGENT_VSOCK_PORT),
                )
                .await
                {
                    if let Ok(b) = minicbor::to_vec(&GuestAgentReq::Shutdown) {
                        let _ = write_framed_bytes(&mut s, &b).await;
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            read_framed_bytes(&mut s),
                        )
                        .await;
                    }
                    // Give PID 1 a moment to sync/remount ext4 read-only and power off cleanly.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
        let res = if let Some(vz) = vm.live_vz {
            let _ = tokio::task::spawn_blocking(move || vz.stop()).await;
            let _ = self.sandbox_driver.quiesce(vm.vm_id).await;
            Ok(())
        } else if vm.live_ch {
            self.ch_driver.quiesce(vm.vm_id).await
        } else {
            self.sandbox_driver.quiesce(vm.vm_id).await
        };
        if let Some(ref eph) = vm.ephemeral_rootfs {
            let _ = fs::remove_file(eph);
        }
        res
    }

    /// Gracefully shut down all local microVMs so persistent ext4 rootfs disks flush cleanly
    /// while preserving `persistent-vms.json` for automatic startup reconciliation.
    pub async fn stop_all_local_vms_for_shutdown(&self) {
        let ids: Vec<String> = self.vms.lock().await.keys().cloned().collect();
        for id in ids {
            let _ = self.stop_local_vm_internal(&id, false).await;
        }
    }

    /// Access the daemon's [`RoamingSessionManager`].
    #[must_use]
    pub fn roaming(&self) -> &Arc<RoamingSessionManager> {
        &self.roaming
    }

    /// Access the daemon's [`FabricAdoptBridge`].
    #[must_use]
    pub fn adopt(&self) -> &Arc<FabricAdoptBridge> {
        &self.adopt
    }

    fn parse_roaming_session_id(session_id: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        if session_id.len() == 32 && session_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut ok = true;
            for (i, slot) in out.iter_mut().enumerate() {
                let s = &session_id[i * 2..i * 2 + 2];
                match u8::from_str_radix(s, 16) {
                    Ok(v) => *slot = v,
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return out;
            }
        }
        let h = blake3::hash(session_id.as_bytes());
        out.copy_from_slice(&h.as_bytes()[0..16]);
        out
    }

    fn derive_standalone_kek(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/roaming/daemon-standalone-kek");
        h.update(&self.identity.hw_pubkey);
        *h.finalize().as_bytes()
    }

    fn derive_fleet_kek(fabric_id: FabricId) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/roaming/daemon-fleet-kek");
        h.update(&fabric_id.0);
        *h.finalize().as_bytes()
    }

    fn persist_roaming_state(
        &self,
        session_id: &str,
        id: [u8; 16],
        phase: RoamingPhase,
        hydration_dir: Option<&str>,
    ) -> FabricResult<()> {
        let dir = self.config.state_dir.join("roaming");
        fs::create_dir_all(&dir)
            .map_err(|e| FabricError::Transport(format!("create roaming state dir: {e}")))?;
        let sess = self.roaming.get_session(id)?;
        let record = serde_json::json!({
            "session_id": session_id,
            "session_id_hex": hex_encode(&id),
            "phase": phase,
            "active_wg_vip": std::net::Ipv6Addr::from(sess.active_wg_vip).to_string(),
            "key_epoch": sess.dek_envelope.key_epoch,
            "offline_retention_ttl_ms": sess.offline_retention_ttl_ms,
            "hydration_dir": hydration_dir,
        });
        let data = serde_json::to_vec_pretty(&record)
            .map_err(|e| FabricError::InvalidState(format!("serialize roaming meta: {e}")))?;
        let dest = dir.join(format!("{}.json", hex_encode(&id)));
        fs::write(&dest, data)
            .map_err(|e| FabricError::Transport(format!("write roaming meta: {e}")))
    }

    fn daemon_roaming_untether(
        &self,
        session_id: &str,
        hydration_dir: Option<&str>,
        ttl_ms: Option<u64>,
    ) -> FabricResult<(Digest32, Vec<String>)> {
        let id = Self::parse_roaming_session_id(session_id);
        let standalone_kek = self.derive_standalone_kek();
        if self.roaming.get_session(id).is_err() {
            let mut dek = [0u8; 32];
            dek.copy_from_slice(
                blake3::hash(&[session_id.as_bytes(), b":dek"].concat()).as_bytes(),
            );
            let mut init_files = BTreeMap::new();
            if let Some(hdir) = hydration_dir {
                let p = Path::new(hdir);
                if p.exists() {
                    if let Ok(entries) = fs::read_dir(p) {
                        for ent in entries.flatten() {
                            let ep = ent.path();
                            if ep.is_file() {
                                if let (Some(name), Ok(bytes)) = (
                                    ep.file_name().and_then(|n| n.to_str()),
                                    fs::read(&ep),
                                ) {
                                    init_files.insert(name.to_string(), bytes);
                                }
                            }
                        }
                    }
                }
            }
            self.roaming.register_session(
                id,
                &self.identity.hw_pubkey,
                self.identity.fabric_id,
                JoinPolicy::Manual,
                AttestationProfile::SignedArtifactOnly,
                false,
                true,
                false,
                &standalone_kek,
                &dek,
                init_files,
            )?;
            self.roaming
                .set_vault_secret_refs(id, vec!["vault_secret_ref/daemon-session".into()])?;
        }
        if let Some(ttl) = ttl_ms {
            self.roaming.set_offline_retention_ttl(id, ttl)?;
        }
        let now = BootTime::now();
        let receipt = match hydration_dir {
            Some(dir) => self.roaming.untether_to_disk(id, Path::new(dir), now)?,
            None => self.roaming.untether(id, now)?,
        };
        self.persist_roaming_state(session_id, id, receipt.phase, hydration_dir)?;
        Ok((receipt.hydrated_cas_root, receipt.stripped_vault_secret_refs))
    }

    fn daemon_roaming_tether(
        &self,
        session_id: &str,
        target_fabric_id_hex: &str,
        hydration_dir: Option<&str>,
        explicit_approval: bool,
    ) -> FabricResult<DaemonControlResp> {
        let id = Self::parse_roaming_session_id(session_id);
        let target_fabric = FabricId::from_hex(target_fabric_id_hex)?;
        let standalone_kek = self.derive_standalone_kek();
        let fleet_kek = Self::derive_fleet_kek(target_fabric);
        let sk = self.identity.signing_key();
        let invite = CoseSign1Envelope::sign_ed25519(
            &sk,
            self.identity.host_id,
            None,
            target_fabric.0.to_vec(),
            FLEET_INVITE_AAD,
        )?;
        let now = BootTime::now();
        let receipt = match hydration_dir {
            Some(dir) => self.roaming.tether_from_disk(
                id,
                Path::new(dir),
                target_fabric,
                explicit_approval,
                &invite,
                &sk.verifying_key(),
                &standalone_kek,
                &fleet_kek,
                now,
            )?,
            None => self.roaming.tether(
                id,
                target_fabric,
                explicit_approval,
                &invite,
                &sk.verifying_key(),
                &standalone_kek,
                &fleet_kek,
                now,
            )?,
        };
        self.persist_roaming_state(session_id, id, receipt.phase, hydration_dir)?;
        let fleet_wg_vip = std::net::Ipv6Addr::from(receipt.secondary_binding.fleet_wg_vip).to_string();
        Ok(DaemonControlResp::Tethered {
            session_id: session_id.to_string(),
            standalone_deprecated: receipt.secondary_binding.standalone_deprecated,
            fleet_wg_vip,
            new_key_epoch: receipt.new_key_epoch,
            merged_paths: receipt.sync_report.merged_paths,
            conflict_paths: receipt.sync_report.conflict_paths,
            used_two_way_fallback: receipt.sync_report.used_two_way_post_ttl_fallback,
        })
    }

    async fn daemon_adopt_path(
        &self,
        host_path: &str,
        grant_cbor: &[u8],
    ) -> FabricResult<Digest32> {
        let env: CoseSign1Envelope = minicbor::decode(grant_cbor)
            .map_err(|e| FabricError::InvalidState(format!("decode AdoptionGrant CBOR: {e}")))?;
        let vk = self.identity.verifying_key();
        self.adopt.authorize_grant(&env, &vk, BootTime::now())?;
        self.adopt
            .adopt_path(host_path, AdoptionPosture::ReconcileEager)
            .await
    }
}

/// Open a streaming bidirectional `ShellFrame` socket for an interactive VM shell session.
#[cfg(unix)]
pub async fn open_daemon_vm_shell(
    socket_path: &Path,
    vm_id_hex: &str,
    argv: Vec<String>,
    cwd: Option<String>,
    tty: Option<bool>,
    rows: Option<u16>,
    cols: Option<u16>,
) -> FabricResult<UnixStream> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| FabricError::Transport(format!("connect {}: {e}", socket_path.display())))?;
    let req = DaemonControlReq::VmShell {
        vm_id_hex: vm_id_hex.to_string(),
        argv,
        cwd,
        tty,
        rows,
        cols,
    };
    let bytes = minicbor::to_vec(&req)
        .map_err(|e| FabricError::InvalidState(format!("encode VmShell req: {e}")))?;
    write_framed_bytes(&mut stream, &bytes).await?;
    let resp_raw = read_framed_bytes(&mut stream).await?;
    let resp: DaemonControlResp = minicbor::decode(&resp_raw)
        .map_err(|e| FabricError::InvalidState(format!("decode VmShell resp: {e}")))?;
    match resp {
        DaemonControlResp::StreamReady => Ok(stream),
        DaemonControlResp::Error { message } => Err(FabricError::Transport(message)),
        other => Err(FabricError::Transport(format!(
            "unexpected VmShell response: {other:?}"
        ))),
    }
}

/// Write a single length-prefixed `minicbor` frame to an async writer.
pub async fn write_cbor_frame<W: AsyncWriteExt + Unpin, T: minicbor::Encode<()>>(
    writer: &mut W,
    msg: &T,
) -> FabricResult<()> {
    let bytes = minicbor::to_vec(msg)
        .map_err(|e| FabricError::InvalidState(format!("encode cbor frame: {e}")))?;
    write_framed_bytes(writer, &bytes).await
}

/// Read a single length-prefixed `minicbor` frame from an async reader.
pub async fn read_cbor_frame<R: AsyncReadExt + Unpin, T: for<'b> minicbor::Decode<'b, ()>>(
    reader: &mut R,
) -> FabricResult<T> {
    let bytes = read_framed_bytes(reader).await?;
    minicbor::decode(&bytes)
        .map_err(|e| FabricError::InvalidState(format!("decode cbor frame: {e}")))
}

/// Send a single `DaemonControlReq` over the local `fabricd.sock` Unix domain socket.
#[cfg(unix)]
pub async fn send_daemon_request(
    socket_path: &Path,
    req: &DaemonControlReq,
) -> FabricResult<DaemonControlResp> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| FabricError::Transport(format!("connect {}: {e}", socket_path.display())))?;
    let bytes = minicbor::to_vec(req)
        .map_err(|e| FabricError::InvalidState(format!("encode control req: {e}")))?;
    write_framed_bytes(&mut stream, &bytes).await?;
    let resp_raw = read_framed_bytes(&mut stream).await?;
    minicbor::decode(&resp_raw)
        .map_err(|e| FabricError::InvalidState(format!("decode control resp: {e}")))
}

#[cfg(not(unix))]
pub async fn send_daemon_request(
    _socket_path: &Path,
    _req: &DaemonControlReq,
) -> FabricResult<DaemonControlResp> {
    Err(FabricError::Unsupported(
        "Unix control sockets are only supported on Unix hosts".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vm_wait_returns_not_found_and_unsupported_for_warm_slot() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("node");
        let sock = state.join("fabricd.sock");
        let daemon = FabricDaemon::start(DaemonConfig {
            state_dir: state,
            node_name: "vm-wait-test".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: sock.clone(),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();

        let missing = send_daemon_request(
            &sock,
            &DaemonControlReq::VmWait {
                vm_id_hex: "00000000000000000000000000000000".into(),
                timeout_ms: 500,
            },
        )
        .await
        .unwrap();
        assert!(matches!(missing, DaemonControlResp::Error { message } if message.contains("not found")));

        let boot_resp = send_daemon_request(
            &sock,
            &DaemonControlReq::VmBoot {
                kernel_path: "sandbox".into(),
                initrd_path: None,
                cmdline: "quiet".into(),
                vcpus: 1,
                memory_bytes: 134_217_728,
                runtime_id: Some(RuntimeId::CORE_KVM.into()),
            },
        )
        .await
        .unwrap();
        let vm_id_hex = match boot_resp {
            DaemonControlResp::VmInfo(info) => info.vm_id_hex,
            other => panic!("unexpected boot resp: {other:?}"),
        };

        let wait_resp = send_daemon_request(
            &sock,
            &DaemonControlReq::VmWait {
                vm_id_hex: vm_id_hex.clone(),
                timeout_ms: 500,
            },
        )
        .await
        .unwrap();
        assert!(matches!(wait_resp, DaemonControlResp::Error { message } if message.contains("warm slot")));

        assert!(matches!(
            send_daemon_request(&sock, &DaemonControlReq::VmStop { vm_id_hex }).await.unwrap(),
            DaemonControlResp::Ack
        ));
        daemon.shutdown();
    }

    #[tokio::test]
    async fn named_vm_resolution_and_persistent_record_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let state_a = tmp.path().join("node-a");
        let state_b = tmp.path().join("node-b");
        let daemon_a = FabricDaemon::start(DaemonConfig {
            state_dir: state_a,
            node_name: "node-a".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: tmp.path().join("a.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();
        let daemon_b = FabricDaemon::start(DaemonConfig {
            state_dir: state_b,
            node_name: "node-b".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: tmp.path().join("b.sock"),
            bootstrap_peers: vec![daemon_a.listen_addr().to_string()],
        })
        .await
        .unwrap();

        // PersistentVmRecord atomic save/load/remove round-trip.
        let rec = PersistentVmRecord {
            vm_name: "default".into(),
            kernel_path: "/boot/Image".into(),
            initrd_path: Some("/boot/initrd.cpio".into()),
            rootfs_image: Some("auto".into()),
            cmdline: "quiet".into(),
            vcpus: 2,
            memory_bytes: 512 << 20,
            workspace_dir: Some("/tmp/ws".into()),
            workspace_id: Some("fleet-default".into()),
            enable_rosetta: false,
        };
        daemon_a.upsert_persistent_vm_record(rec.clone()).unwrap();
        assert_eq!(daemon_a.load_persistent_vm_records(), vec![rec]);
        daemon_a.remove_persistent_vm_record("default");
        assert!(daemon_a.load_persistent_vm_records().is_empty());

        // Safe VM name validation.
        assert!(FabricDaemon::validate_safe_vm_name("default").is_ok());
        assert!(FabricDaemon::validate_safe_vm_name("dev-box_1.0").is_ok());
        assert!(FabricDaemon::validate_safe_vm_name("../escape").is_err());
        assert!(FabricDaemon::validate_safe_vm_name("").is_err());

        // Inject a named VM record on node-a and verify node-b resolves it by name "default".
        let fake_id = [0xab; 16];
        let fake_hex = hex_encode(&fake_id);
        daemon_a.vms.lock().await.insert(
            fake_hex.clone(),
            TrackedDaemonVm {
                vm_id: fake_id,
                info: DaemonVmInfo {
                    vm_id_hex: fake_hex.clone(),
                    runtime_id: RuntimeId::CORE_KVM.into(),
                    state: "Running".into(),
                    vcpus: 1,
                    memory_bytes: 256 << 20,
                    started_at_boot_ms: 1,
                    last_snapshot_root: None,
                    owner_node: Some("node-a".into()),
                    workspace_id: Some("fleet-default".into()),
                    vm_name: Some("default".into()),
                    rootfs_image: Some("/tmp/default.ext4".into()),
                    persistent: Some(true),
                },
                live_ch: false,
                vz_outcome: None,
                live_vz: None,
                vsock_socket: None,
                fleet_socket: None,
                fleet_shutdown: None,
                workspace_dir: None,
                ephemeral_rootfs: None,
                interactive: false,
            },
        );
        match daemon_b.resolve_vm_owner("default").await.unwrap() {
            VmLocation::Remote(route) => {
                assert_eq!(route.owner_node, "node-a");
                assert_eq!(route.info.vm_id_hex, fake_hex);
                assert_eq!(route.info.vm_name.as_deref(), Some("default"));
            }
            VmLocation::Local(_) => panic!("expected remote resolution on node-b"),
        }
        match daemon_a.resolve_vm_owner("default").await.unwrap() {
            VmLocation::Local(id) => assert_eq!(id, fake_hex),
            VmLocation::Remote(_) => panic!("expected local resolution on node-a"),
        }

        daemon_a.shutdown();
        daemon_b.shutdown();
    }
}
