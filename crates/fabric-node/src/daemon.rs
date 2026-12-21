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
use fabric_adopt::FabricAdoptBridge;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::guest_rpc::{
    GUEST_AGENT_VSOCK_PORT, GuestAgentReq, GuestAgentResp, HOST_FLEET_VSOCK_PORT,
};
use fabric_schema::identity::FabricId;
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
    },
    /// Ping the guest `AF_VSOCK` agent inside a running interactive microVM.
    #[n(20)]
    VmPing {
        #[n(0)]
        vm_id_hex: String,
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
struct PeerEntry {
    meta: PeerMeta,
    connect_addr: String,
}

/// Final result of a blocking `core.vz` boot: the guest's serial output, or the driver error.
type VzOutcome = Result<String, String>;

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
    /// Shared host workspace directory mounted at `/workspace` inside the guest.
    #[allow(dead_code)]
    workspace_dir: Option<PathBuf>,
    interactive: bool,
}

/// Long-running cluster daemon owning CAS storage, identity anchor, peer TCP RPC,
/// live/warm microVM drivers, and the local Unix control socket (`fabricd.sock`).
#[derive(Clone)]
pub struct FabricDaemon {
    config: DaemonConfig,
    identity: HostIdentityAnchor,
    cas: Arc<LocalCasStore>,
    peers: Arc<AsyncMutex<BTreeMap<HostId, PeerEntry>>>,
    ch_driver: Arc<CloudHypervisorDriver>,
    sandbox_driver: Arc<LocalSandboxVmmDriver>,
    vms: Arc<AsyncMutex<BTreeMap<String, TrackedDaemonVm>>>,
    roaming: Arc<RoamingSessionManager>,
    adopt: Arc<FabricAdoptBridge>,
    req_seq: Arc<AtomicU64>,
    listen_addr: SocketAddr,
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
            cas,
            peers: Arc::new(AsyncMutex::new(BTreeMap::new())),
            ch_driver,
            sandbox_driver,
            vms: Arc::new(AsyncMutex::new(BTreeMap::new())),
            roaming,
            adopt,
            req_seq: Arc::new(AtomicU64::new(1)),
            listen_addr: bound_addr,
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
            daemon.join_peer(peer_addr).await?;
        }

        Ok(daemon)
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
            listen_addr: self.listen_addr.to_string(),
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
            listen_addr: self.listen_addr.to_string(),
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
    ) -> FabricResult<RemoteExecOutcome> {
        if command.is_empty() {
            return Err(FabricError::InvalidState(
                "remote exec command must not be empty".into(),
            ));
        }
        let work_dir = self.config.state_dir.join("exec-work");
        fs::create_dir_all(&work_dir)
            .map_err(|e| FabricError::Transport(format!("create exec-work: {e}")))?;

        let mut cmd = tokio::process::Command::new(&command[0]);
        cmd.args(&command[1..]);
        cmd.current_dir(&work_dir);
        cmd.env_clear();
        cmd.env(
            "PATH",
            std::env::var_os("PATH")
                .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into()),
        );
        cmd.env("HOME", &self.config.state_dir);
        cmd.env("TMPDIR", std::env::temp_dir());

        let dur = Duration::from_secs(timeout_secs.clamp(1, 300));
        let output = tokio::time::timeout(dur, cmd.output())
            .await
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

    /// Execute a command locally or forward over authenticated TCP RPC to a target peer.
    pub async fn exec_remote(
        &self,
        target_peer: Option<String>,
        command: Vec<String>,
        timeout_secs: u64,
    ) -> FabricResult<RemoteExecOutcome> {
        let local_hex = hex_encode(&self.identity.host_id.0);
        match target_peer {
            None => self.run_local_sandboxed_exec(&command, timeout_secs).await,
            Some(ref target)
                if target == &self.identity.node_name || local_hex.starts_with(target) =>
            {
                self.run_local_sandboxed_exec(&command, timeout_secs).await
            }
            Some(target) => {
                let peer = self.resolve_target_peer(&target).await?;
                let payload = minicbor::to_vec(ExecRunPayload {
                    command,
                    timeout_secs,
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

    async fn call_peer_addr(
        &self,
        addr: &str,
        op: PeerFrameOp,
        payload: Vec<u8>,
    ) -> FabricResult<PeerFrameEnvelope> {
        let mut stream = TcpStream::connect(addr)
            .await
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
                    .run_local_sandboxed_exec(&req.command, req.timeout_secs)
                    .await?;
                let bytes = minicbor::to_vec(&outcome)
                    .map_err(|e| FabricError::InvalidState(format!("encode ExecResult: {e}")))?;
                Ok((PeerFrameOp::ExecResult, bytes))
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
            } = req
            {
                let _ = self
                    .serve_vm_shell_upgrade(stream, &vm_id_hex, argv, cwd)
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
            DaemonControlReq::VmList => {
                let list = self
                    .vms
                    .lock()
                    .await
                    .values()
                    .map(|v| v.info.clone())
                    .collect();
                DaemonControlResp::VmList(list)
            }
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
            } => match self
                .vm_boot_interactive(
                    kernel_path,
                    initrd_path,
                    cmdline,
                    vcpus,
                    memory_bytes,
                    runtime_id,
                    workspace_dir,
                    enable_rosetta,
                )
                .await
            {
                Ok(info) => DaemonControlResp::VmInfo(info),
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
                workspace_dir: None,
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

    async fn vm_snapshot(&self, vm_id_hex: &str, snap_name: &str) -> FabricResult<Digest32> {
        let (vm_id, live_ch) = {
            let vms = self.vms.lock().await;
            let vm = vms
                .get(vm_id_hex)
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
        if let Some(vm) = self.vms.lock().await.get_mut(vm_id_hex) {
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
        enable_rosetta: bool,
    ) -> FabricResult<DaemonVmInfo> {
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
        let eff_mem = memory_bytes.max(128 * 1024 * 1024);

        let (vm_id, vm_id_hex, live_ch, live_vz, vsock_sock, ws_dir, state) =
            if cfg!(target_os = "macos") && rt == RuntimeId::CORE_VZ {
                let id = self
                    .sandbox_driver
                    .claim_warm_vm(eff_vcpus, eff_mem)
                    .await?;
                let id_hex = hex_encode(&id);
                let ws_dir = workspace_dir.map(PathBuf::from).unwrap_or_else(|| {
                    self.config.state_dir.join("workspaces").join(&id_hex)
                });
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
                let vz_cfg = fabric_macos_ffi::vz_driver::VzVmConfig {
                    kernel_path: kpath,
                    initrd_path: initrd_path.map(PathBuf::from),
                    cmdline: full_cmdline,
                    vcpus: eff_vcpus,
                    memory_bytes: eff_mem,
                    virtiofs_shares: vec![("workspace".to_string(), ws_dir.clone(), false)],
                    disk_images: Vec::new(),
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
                .map_err(|e| FabricError::Transport(format!("join vz start: {e}")))?
                .map_err(FabricError::Transport)?;
                (
                    id,
                    id_hex,
                    false,
                    Some(Arc::new(handle)),
                    vsock_path,
                    ws_dir,
                    "Running (VZ-Interactive)".to_string(),
                )
            } else if rt == RuntimeId::CORE_KVM
                && self.ch_driver.is_binary_available()
                && Path::new("/dev/kvm").exists()
            {
                let id = self.ch_driver.claim_warm_vm(eff_vcpus, eff_mem).await?;
                let id_hex = hex_encode(&id);
                let ws_dir = workspace_dir.map(PathBuf::from).unwrap_or_else(|| {
                    self.config.state_dir.join("workspaces").join(&id_hex)
                });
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
                let spec = LiveKvmVmSpec {
                    kernel_path: kpath,
                    initrd_path: initrd_path.map(PathBuf::from),
                    cmdline: full_cmdline,
                    vcpus: eff_vcpus,
                    memory_bytes: eff_mem,
                    seccomp: true,
                    enable_vsock: true,
                    disks: Vec::new(),
                    pmem_files: Vec::new(),
                    virtiofs_sockets,
                };
                self.ch_driver.boot_live_vm(id, &spec).await?;
                let vsock_path = self.ch_driver.vsock_socket_path(id).await?;
                (
                    id,
                    id_hex,
                    true,
                    None,
                    vsock_path,
                    ws_dir,
                    "Running (KVM-Interactive)".to_string(),
                )
            } else {
                return Err(FabricError::Unsupported(format!(
                    "interactive microVM runtime '{rt}' unavailable on {}/{}",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                )));
            };

        let info = DaemonVmInfo {
            vm_id_hex: vm_id_hex.clone(),
            runtime_id: rt,
            state,
            vcpus: eff_vcpus,
            memory_bytes: eff_mem,
            started_at_boot_ms: BootTime::now().as_millis(),
            last_snapshot_root: None,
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
                workspace_dir: Some(ws_dir),
                interactive: true,
            },
        );

        // Wait up to 25s for the guest AF_VSOCK agent to answer Ping.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let mut last_err = String::new();
        while tokio::time::Instant::now() < deadline {
            match self.vm_ping(&vm_id_hex).await {
                Ok(_) => return Ok(info),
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
        let _ = self.vm_stop(&vm_id_hex).await;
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

    async fn vm_ping(&self, vm_id_hex: &str) -> FabricResult<(String, String, bool)> {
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

    #[cfg(unix)]
    async fn serve_vm_shell_upgrade(
        &self,
        mut client: UnixStream,
        vm_id_hex: &str,
        argv: Vec<String>,
        cwd: Option<String>,
    ) -> FabricResult<()> {
        let sock = match self
            .vms
            .lock()
            .await
            .get(vm_id_hex)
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
        let req_bytes = minicbor::to_vec(&GuestAgentReq::ShellStart { argv, cwd })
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

    async fn vm_stop(&self, vm_id_hex: &str) -> FabricResult<()> {
        let vm = self
            .vms
            .lock()
            .await
            .remove(vm_id_hex)
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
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
                            Duration::from_millis(500),
                            read_framed_bytes(&mut s),
                        )
                        .await;
                    }
                }
            }
        }
        if let Some(vz) = vm.live_vz {
            let _ = tokio::task::spawn_blocking(move || vz.stop()).await;
            let _ = self.sandbox_driver.quiesce(vm.vm_id).await;
            Ok(())
        } else if vm.live_ch {
            self.ch_driver.quiesce(vm.vm_id).await
        } else {
            self.sandbox_driver.quiesce(vm.vm_id).await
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
) -> FabricResult<UnixStream> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| FabricError::Transport(format!("connect {}: {e}", socket_path.display())))?;
    let req = DaemonControlReq::VmShell {
        vm_id_hex: vm_id_hex.to_string(),
        argv,
        cwd,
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
}
