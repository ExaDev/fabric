//! Long-running `fabricd` cluster daemon:
//! - Authenticated peer TCP server + outbound peer join (`Ed25519` signed CBOR frames)
//! - Distributed `CasLeaseStore` chunk replication & peer fallback fetch (BLAKE3 verified)
//! - Sandboxed `ExecRemote` execution across cluster peers
//! - Unix domain control socket (`fabricd.sock`, mode `0600`) for `fabric` CLI

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use fabric_control::ControlQuorum;
use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_ledger::FabricLedger;
use fabric_otel::OtelRingStore;
use fabric_schema::clock::{BootTime, ClockSourceKind};
use fabric_schema::cpu_abi::GuestOrigin;
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::tree::CAS_CHUNK_BYTES;
use fabric_traits::{CasLeaseStore, FabricError, FabricResult};
use linkd_fabric::LinkdUnderlayDiscovery;
use minicbor::{Decode, Encode};
use overwire::{LinkdUnderlays, OverwireController, UnderlayAddr, derive_vm_vip};
use remexec::fleet::InflightOffloads;
use remexec::warm::WarmPool;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

use crate::dormant::{Sessions, StartVm};
use crate::durable_disk::DurableDiskStore;
use crate::enrolled::EnrolledPeers;
use crate::enrolment::SignedOwnership;
use crate::failover::{ClusterVmLease, LEASE_RENEWAL_INTERVAL};
use crate::gpu_rpc::GpuSessions;
use crate::gpu_session::{GpuCommand, GpuDevices};
use crate::host_sandbox::{GpuRequest, HostCommand, HostSandbox, MAX_COMMAND_TIME};
use crate::vm_slots::{SlotContent, SlotKind, VmSlots};
use crate::hw_identity::{HardwareKeyBackend, HostIdentityAnchor, load_or_create_host_identity};
use crate::liveness::{Liveness, LivenessCore};
use crate::offload::OffloadTarget;
#[cfg(unix)]
use crate::output_hold::HeldStream;
use crate::output_hold::OutputHolds;
use crate::peer_link::{PeerLinks, PeerStream, check_sender};
use crate::peer_paths::{PeerPaths, ProbeOf, over_peer_frames};
use crate::peering::{GrantUsers, PeeringGrants};
use crate::qos;
#[cfg(unix)]
use crate::daemon_m19::PoolOutcome;
use crate::published::SharedPorts;
use crate::roaming::{
    FleetPolicy, JoinPolicy, RoamingPhase, RoamingSessionManager, TetherAdmission, TetherKeys,
    TetherStart,
};
use crate::routes::{Route, RouteKey, RouteSecret, RouteStore, VaultState};
use crate::session_vault::SessionVault;
use crate::shadow_votes::WitnessLedger;
use crate::ssh_proxy::{SshSessionProxy, derive_vm_mac, format_mac};
use crate::stack_members::{IngressGate, StackMemberReq, StackMemberResp};
use crate::host_scheduler::{GuestOffer, GuestRoom, HostScheduler};
use crate::stop_signal::StopSignal;
use crate::tunnel::{Tunnel, TunnelConfig, TunnelKeys, TunnelOffer};
use crate::ledger_rollup::{self, LEDGER_DIR, LedgerRoots};
use crate::usage_receipts::{BootArtefact, UsageExchange, load_ledger_policy};
use crate::vips::VipDirectory;
use crate::vm_resources::BindRequest;
use crate::warm_vms::{WarmVms, WithHostKernel};
use crate::workspace::{
    LocalHostCapabilities, WorkspaceBundleManifest, WorkspaceState, owner_store,
};
use fabric_adopt::FabricAdoptBridge;
use fabric_schema::arm64_state::CoreVmmHostProfile;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::exec::ProcessAttributes;
use fabric_schema::guest_rpc::{
    GUEST_AGENT_VSOCK_PORT, GuestAgentReq, GuestAgentResp, GuestExecId, GuestFleetReq,
    GuestFleetResp, GuestPeerSummary, HOST_FLEET_VSOCK_PORT, NETWORK_GIVEN, SecretFile,
};
use fabric_schema::identity::FabricId;
use fabric_schema::route::LoopbackScope;
use fabric_schema::runtime::{AttestationProfile, RuntimeId};
use fabric_traits::{AdoptionPosture, HostAdoptionBridge};
use fabric_vmm::cloud_hypervisor::{CloudHypervisorDriver, LiveKvmVmSpec};
use fabric_vmm::core_vmm::driver::CoreVmmDriver;
use fabric_vmm::guest_owner::OwnerStore;
use fabric_vmm::node_bound::MoveHold;
use fabric_vmm::workspace_changes::WorkspaceLog;

pub(crate) const MAX_DAEMON_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Upper bound on one live `core.vz` guest run: the driver stops the guest when it elapses.
#[cfg(target_os = "macos")]
const LIVE_VZ_TIMEOUT_SECS: u64 = 600;
const PEER_SIGN_DOMAIN: &[u8] = b"fabric/daemon-peer-rpc/v1";
/// `CasObjectManifest::magic` of a manifest whose chunks are the stored bytes.
const MANIFEST_MAGIC: [u8; 4] = *b"FM7C";
/// `CasObjectManifest::magic` of a manifest whose chunks are another encoded manifest, which was too long for one chunk.
const MANIFEST_INDEX_MAGIC: [u8; 4] = *b"FM7I";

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
    #[n(15)]
    pub underlays: Option<Vec<UnderlayAddr>>,
    #[n(16)]
    pub mem_free_bytes: Option<u64>,
    #[n(17)]
    pub psi_mem_some_avg10_bp: Option<u32>,
    #[n(18)]
    pub psi_cpu_some_avg10_bp: Option<u32>,
    #[n(19)]
    pub warm_slots_ready: Option<u32>,
    /// Names of what the daemon understands beyond the first form of its requests; absent from one older than the list.
    #[n(20)]
    pub capabilities: Option<Vec<String>>,
    /// What the host still takes; absent from a daemon older than the field, which takes what it has.
    #[n(21)]
    pub guests: Option<GuestOffer>,
    /// The fabric whose addresses the host uses; absent from a daemon that does not say it. Only hosts of one fabric, and those with a `PeeringGrant`, have a tunnel between them.
    #[n(22)]
    pub fabric_id: Option<FabricId>,
    /// How to reach the WireGuard interfaces of the host; absent from one without a tunnel.
    #[n(23)]
    pub tunnel: Option<TunnelOffer>,
    /// The storage that the host keeps its disks on, as its operator names it. Hosts that lose their storage together have one name. Absent from a host without a name, which counts for no storage domain.
    #[n(24)]
    pub storage_domain: Option<String>,
    /// What the host offers to a guest of `core.vmm`; absent from one where that does not run.
    #[n(25)]
    pub core_vmm: Option<Box<CoreVmmHostProfile>>,
    /// The interfaces in `underlays` that are on Wi-Fi. Absent from a daemon that does not tell them apart, none of whose links counts as wired.
    #[n(26)]
    pub wifi_interfaces: Option<Vec<String>>,
    /// The site of the host, as its operator names it. Absent from a host without a name, which shares the site with no other as far as is known. The same holds for the two after it.
    #[n(27)]
    pub site: Option<String>,
    /// The power feed of the host.
    #[n(28)]
    pub power_domain: Option<String>,
    /// The autonomous system of the internet provider of the host.
    #[n(29)]
    pub asn: Option<String>,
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
    #[n(15)]
    pub active_underlays: Option<Vec<String>>,
    #[n(16)]
    pub ssh_proxy_addr: Option<String>,
    /// Names of the request fields and requests the daemon understands beyond the first form of its requests, such as `process_state` and `vm_signal`; absent from a daemon older than the list. A daemon skips a field it does not know, so a client looks for the name before it relies on one.
    #[n(17)]
    pub capabilities: Option<Vec<String>>,
    /// The fabric that this host belongs to from the next start of the daemon on; absent from a daemon that does not say it.
    #[n(18)]
    pub next_fabric_id_hex: Option<String>,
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
    #[n(6)]
    pub updated_workspace: Option<WorkspaceBundleManifest>,
    #[n(7)]
    pub executed_in_peer_vm: Option<bool>,
    #[n(8)]
    pub rootfs_digest_hex: Option<String>,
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

/// An object read back from the CAS.
struct CasObject {
    payload: Vec<u8>,
    /// Every chunk that a reader of the object needs, the manifests included.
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
        #[n(11)]
        unmodified: Option<bool>,
        #[n(12)]
        enable_gpu: Option<bool>,
        /// Path of a network namespace of this host that the VM stands for: the guest has the interfaces, hardware addresses, addresses and routes that are there now, and what is sent to them reaches the guest instead of the host. Only `core.kvm` does that, which is the default runtime then, and only for a VM with a guest agent that is not persistent. The boot fails if the kernel of the guest cannot have one of the addresses, as one without IPv6.
        #[n(13)]
        network_namespace: Option<String>,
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
        /// Name to signal the command by while it runs.
        #[n(5)]
        exec_id: Option<GuestExecId>,
        /// User, limits and signal state; root and the guest's own when absent.
        #[n(6)]
        process: Option<ProcessAttributes>,
        /// Absolute path of the directory in the guest that is the root of the command, in which its working directory and program are looked up; the guest's own root when absent. A daemon that does not report the capability `exec_root` skips this field.
        #[n(7)]
        root: Option<String>,
        /// Start the command as the first process of a PID namespace, with a `/proc` that shows only that, so that the end of the command kills everything it started. The kernel protects such a process from signals it does not handle, except `SIGKILL` and `SIGSTOP`. A daemon that does not report the capability `pid_namespace` skips this field.
        #[n(8)]
        pid_namespace: Option<bool>,
        /// Start the command in the PID namespace of the running command of this id, with a `/proc` that shows only that; an error when no such command is running. The end of the first process of that namespace kills it. `pid_namespace` excludes this. A daemon that does not report the capability `join_pid_namespace` skips this field.
        #[n(9)]
        join_pid_namespace: Option<GuestExecId>,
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
        #[n(6)]
        env: Option<Vec<(String, String)>>,
        /// Name to signal the command by while it runs.
        #[n(7)]
        exec_id: Option<GuestExecId>,
        /// User, limits and signal state; root and the guest's own when absent.
        #[n(8)]
        process: Option<ProcessAttributes>,
        /// Absolute path of the directory in the guest that is the root of the command, in which its working directory and program are looked up; the guest's own root when absent. A daemon that does not report the capability `exec_root` skips this field.
        #[n(9)]
        root: Option<String>,
        /// Start the command as the first process of a PID namespace, with a `/proc` that shows only that, so that the end of the command kills everything it started. The kernel protects such a process from signals it does not handle, except `SIGKILL` and `SIGSTOP`. A daemon that does not report the capability `pid_namespace` skips this field.
        #[n(10)]
        pid_namespace: Option<bool>,
        /// Start the command in the PID namespace of the running command of this id, with a `/proc` that shows only that; an error when no such command is running. The end of the first process of that namespace kills it. `pid_namespace` excludes this. A daemon that does not report the capability `join_pid_namespace` skips this field.
        #[n(11)]
        join_pid_namespace: Option<GuestExecId>,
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
        #[n(14)]
        unmodified: Option<bool>,
        #[n(15)]
        enable_gpu: Option<bool>,
        #[n(16)]
        runtime_id: Option<String>,
    },
    /// Migrate a running interactive VM's `/workspace` and session to another fleet peer.
    #[n(22)]
    VmMigrate {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        target_peer: String,
    },
    /// Force a GF(256) `(k, m)` durable erasure-coded disk sync for a persistent VM.
    #[n(23)]
    VmDiskSync {
        #[n(0)]
        vm_id_hex: String,
    },
    /// Stream TCP traffic through Layer 6 `fabric-proxy` to a VM's `eth0:<port>` (or vsock fallback).
    #[n(24)]
    VmTcpProxy {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        port: u16,
    },
    /// Compute (and optionally apply) dynamic headroom-aware VM right-sizing bounded across peers.
    #[n(25)]
    VmSizing {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        apply: bool,
    },
    /// Enable opt-in non-CVM `ha_mode = shadow_live` 1-to-1 Active/Shadow replication (`M20-2`).
    #[n(26)]
    VmShadowEnable {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        shadow_peer: String,
        #[n(2)]
        epoch_ms: u64,
        #[n(3)]
        writable_layer2: bool,
        #[n(4)]
        bmc_pdu_fence: bool,
    },
    /// Query `shadow_live` session status (`M20-2`/`M20-3`).
    #[n(27)]
    VmShadowStatus {
        #[n(0)]
        vm_name: Option<String>,
    },
    /// Promote a staged shadow VM live (`M20-3`).
    #[n(28)]
    VmShadowPromote {
        #[n(0)]
        vm_name: String,
    },
    /// Exercise Level 0 host-level remote RAM paging roundtrip on a `core.vmm` VM (`M21-3`).
    #[n(29)]
    VmTestLevel0Paging {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        offset_bytes: u64,
    },
    /// Enroll a peer host Ed25519 public key (64 hex chars) into `<state_dir>/authorized_peers`, and record its owner if `owner` names one.
    ///
    /// `owner` and `signed` come together: an owner counts only when the host and the owner signed for it. With both and the key of the daemon's own host, only the owner is recorded, because a host is not its own peer. Answered with `EnrolledPeers`, or `Error` when the owner is refused; the peer is then not enrolled either.
    #[n(30)]
    EnrollPeer {
        #[n(0)]
        host_id_hex: String,
        #[n(1)]
        owner: Option<PrincipalId>,
        #[n(2)]
        signed: Option<SignedOwnership>,
        /// The fabric of the peer, for this host to join. The host has the addresses of that fabric from its next start on. Without it, the host stays in the fabric that it is in.
        #[n(3)]
        fabric: Option<FabricId>,
    },
    /// Revoke an enrolled peer host Ed25519 public key and evict active peer state. The owner of the host stays recorded.
    #[n(31)]
    RevokePeer {
        #[n(0)]
        host_id_hex: String,
    },
    /// List enrolled peer host Ed25519 public keys.
    #[n(32)]
    ListEnrolledPeers,
    /// Query cluster-wide worker pool nodes and headroom (`M22-6`).
    #[n(33)]
    PoolStatus,
    /// Execute a command concurrently across selected or all pool nodes (`M22-6`).
    #[n(34)]
    PoolExec {
        #[n(0)]
        nodes: Vec<String>,
        #[n(1)]
        argv: Vec<String>,
        #[n(2)]
        timeout_secs: u64,
        /// User, limits and signal state of the command. A node that cannot apply them does not start it, and reports why as its error output.
        #[n(3)]
        process: Option<ProcessAttributes>,
        /// microVM whose root filesystem the command gets on each node, which `process` needs.
        #[n(4)]
        vm_id_hex: Option<String>,
    },
    /// Resize a running `core.vmm` VM's RAM (`virtio-mem`) and online vCPUs live (`M22-3`).
    #[n(35)]
    VmResizeLive {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        vcpus: u32,
        #[n(2)]
        memory_bytes: u64,
    },
    /// Send a signal to a command started by `VmExec` or `VmShell` with an `exec_id`. Answered with `Ack` once it is sent, or `Error` when no such command is running.
    #[n(36)]
    VmSignal {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        exec_id: GuestExecId,
        /// Linux signal number, 1 to 64.
        #[n(2)]
        signal: u32,
        /// Signal the whole process group of the command instead of only its first process.
        #[n(3)]
        all: bool,
    },
    /// Plan `units` of `fabric drain --borrow` for this host against the daemon's own ledger, lending from its joined peers.
    ///
    /// Answered with `DaemonControlResp::BorrowDrainPlan`, or `Error` when the ledger refuses (no credit-minting lender covers `units` within the caps, or `units` is not positive).
    #[n(37)]
    PlanBorrowDrain {
        #[n(0)]
        units: i64,
    },
    /// Replace the secrets of a running VM of this host with `secrets`, which its programs read as the files `/run/fabric/secrets/<name>`. All of them change at once, and a name that is not in `secrets` is removed. Answered with `Ack` once the files are there, or with `Error`, as for a VM of another host.
    #[n(38)]
    VmReplaceSecrets {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        secrets: Vec<SecretFile>,
    },
    /// Mount `source`, a file or directory of this host, at `target` in a running VM of this host. Answered with `Ack` once its programs see it, or with `Error`. The VM stays on this host from then on, as the source does: it can neither move to another nor have a standby there.
    #[n(39)]
    VmAttachBind {
        #[n(0)]
        vm_id_hex: String,
        /// Absolute path on this host.
        #[n(1)]
        source: String,
        /// Absolute path in the guest, as a process with `root` as its root directory sees it. It is made if nothing is there.
        #[n(2)]
        target: String,
        /// Whether the guest can only read the source. This host enforces it.
        #[n(3)]
        read_only: bool,
        /// Absolute path of the root file system of a container in the guest, or `None` for the one of the guest itself.
        #[n(4)]
        root: Option<String>,
    },
    /// Offer a TCP port of a microVM of this host on the loopback of the host, or of every host. It ends with the microVM. Answered with `VmPortPublished`.
    #[n(40)]
    VmPublishPort {
        #[n(0)]
        vm_id_hex: String,
        /// Port on the loopback, or 0 for a free one.
        #[n(1)]
        host_port: u16,
        #[n(2)]
        guest_port: u16,
        /// `Isolated` for the loopback of this host only, and `MeshShared` for that of every host and guest of the fabric.
        #[n(3)]
        scope: LoopbackScope,
    },
    /// Give microVMs a server to reach through the egress gateway of their host, or the public a microVM to reach through ingress hosts. Replaces the route of the same key. Answered with `ProxyRouteChanged`.
    #[n(41)]
    ProxyRoutePut {
        #[n(0)]
        route: Route,
        /// `None` for an ingress route without TLS and an egress route with an agent, and needed for every other.
        #[n(1)]
        secret: Option<RouteSecret>,
    },
    /// Remove a route and its secret from every host. Answered with `ProxyRouteChanged`.
    #[n(42)]
    ProxyRouteRemove {
        #[n(0)]
        key: RouteKey,
    },
    /// The routes that this host serves or holds a share for. Answered with `ProxyRoutes`.
    #[n(43)]
    ProxyRoutes,
    /// What a rollout asks of the microVM that is a member of a stack, on whichever host of the fleet it is.
    #[n(44)]
    StackMember(#[n(0)] StackMemberReq),
    /// Record the device keys that sign for the user `principal`, any one of which signs alone. Answered with `Ack`.
    ///
    /// The caller vouches that the keys are those of the principal.
    #[n(45)]
    RegisterPrincipal {
        #[n(0)]
        principal: PrincipalId,
        #[n(1)]
        device_keys: Vec<HostId>,
    },
    /// Ask for the challenge that `host_id` answers to be enrolled here with an owner. Answered with `EnrolmentChallenge`.
    #[n(46)]
    IssueEnrolmentChallenge {
        #[n(0)]
        host_id: HostId,
    },
    /// Have this host answer the challenge of the daemon that enrolls it, accept `owner` as its owner, and join `fabric` as with `EnrollPeer`. Answered with `EnrolmentProof`.
    #[n(47)]
    ProveEnrolment {
        #[n(0)]
        owner: PrincipalId,
        #[cbor(n(1), with = "minicbor::bytes")]
        challenge: [u8; 32],
        #[n(2)]
        fabric: Option<FabricId>,
    },
    /// Give a machine the owner that `certificate` states. Answered with `Ack`.
    #[n(48)]
    TransferMachine {
        /// A [`fabric_schema::ownership::MachineOwnershipCertificate`] that follows the present one.
        #[n(0)]
        certificate: fabric_schema::cose::CoseSignEnvelope,
        /// The [`fabric_schema::ownership::MachineAdminDelegation`] chain from the present owner to who signed, empty when the owner did.
        #[n(1)]
        delegations: Vec<fabric_schema::cose::CoseSignEnvelope>,
    },
    /// Stop trusting the key of a machine for good, and end its ownership and its membership. Answered with `Ack`.
    #[n(49)]
    RevokeMachine {
        /// A [`fabric_schema::ownership::MachineRevocation`] that follows the present certificate.
        #[n(0)]
        revocation: fabric_schema::cose::CoseSignEnvelope,
        /// As for `TransferMachine`.
        #[n(1)]
        delegations: Vec<fabric_schema::cose::CoseSignEnvelope>,
    },
    /// Ask for the present ownership certificate of `host_id`, which a transfer and a revocation have to follow. Answered with `MachineCertificate`.
    #[n(50)]
    MachineCertificate {
        #[n(0)]
        host_id: HostId,
    },
    /// Set what guests may take from a machine, and whether its owner takes it back. Answered with `Ack`.
    #[n(51)]
    SetMachineBudget {
        /// A [`fabric_schema::ownership::MachineBudget`] that follows the present certificate and budget.
        #[n(0)]
        budget: fabric_schema::cose::CoseSignEnvelope,
        /// As for `TransferMachine`.
        #[n(1)]
        delegations: Vec<fabric_schema::cose::CoseSignEnvelope>,
    },
    /// Enrol a machine in exactly the machine groups of a statement. Answered with `Ack`.
    #[n(52)]
    SetMachinePools {
        /// A [`fabric_schema::ownership::MachinePools`] that follows the present certificate and groups.
        #[n(0)]
        pools: fabric_schema::cose::CoseSignEnvelope,
        /// As for `TransferMachine`.
        #[n(1)]
        delegations: Vec<fabric_schema::cose::CoseSignEnvelope>,
    },
    /// Replace the keys that sign for a principal. Answered with `Ack`.
    #[n(53)]
    ReplacePrincipalKeyset {
        /// A [`fabric_schema::ownership::PrincipalKeyset`] of the next epoch, which the present keys signed.
        #[n(0)]
        keyset: fabric_schema::cose::CoseSignEnvelope,
    },
    /// Ask for the present budget and groups of `host_id`, which the next ones have to follow. Answered with `MachinePolicy`.
    #[n(54)]
    MachinePolicy {
        #[n(0)]
        host_id: HostId,
    },
    /// Ask for the keys that sign for `principal`. Answered with `PrincipalKeyset`.
    #[n(55)]
    PrincipalKeyset {
        #[n(0)]
        principal: PrincipalId,
    },
    /// Take away what `VmAttachBind` mounted last at `target` with this `root`, both as they were there. Answered with `Ack` once the programs of the VM no longer find it and this host no longer shows it to the VM, or with `Error`, after which it can be asked again. A VM without a bind can leave this host again.
    #[n(57)]
    VmDetachBind {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        target: String,
        #[n(2)]
        root: Option<String>,
    },
    /// Ask how the secrets of the routes that were put on this host are shared. Answered with `VaultStates`.
    #[n(56)]
    VaultStates,
    /// Allow a host to read records. Answered with `ReadGrant`.
    #[n(58)]
    GrantRead {
        /// The name or the id of the host that may read.
        #[n(0)]
        reader: String,
        #[n(1)]
        grant: crate::records::ReadGrant,
        /// The chain to pass on, which `ReadGrant` had for this host. When it is empty, the grant is about the records of the microVMs that this host had booted, here or on a peer.
        #[n(2)]
        held: Vec<fabric_schema::cose::CoseSign1Envelope>,
    },
    /// Read telemetry or audit records of a host. Answered with `Records`.
    #[n(59)]
    ReadRecords {
        /// The name or the start of the id of the host that has the records.
        #[n(0)]
        host: String,
        /// The chain that `ReadGrant` had for this host. Without one, the query is about the microVMs that this host had booted.
        #[n(1)]
        chain: Vec<fabric_schema::cose::CoseSign1Envelope>,
        #[n(2)]
        query: crate::records::RecordQuery,
    },
    /// Let egress routes of this host use a local agent that has credentials, or end that. Answered with `Ack`.
    #[n(60)]
    AdoptAgent {
        /// What a route names it by.
        #[n(0)]
        name: String,
        /// The Unix socket that it listens on, or `None` to end the adoption.
        #[n(1)]
        socket: Option<String>,
    },
    /// Send the telemetry of this host to a collector, or end that. Answered with `Ack`.
    #[n(61)]
    ExportTelemetry {
        /// An egress route to the collector that this host is a gateway of, or `None` to end the export.
        #[n(0)]
        route: Option<String>,
        /// Whether the link of this host is billed by its traffic.
        #[n(1)]
        link: crate::telemetry_export::Link,
        /// How many bytes of the quota of the uplink the export leaves alone.
        #[n(2)]
        quota_reserve_bytes: u64,
    },
    /// Show how the export of telemetry goes. Answered with `TelemetryExport`.
    #[n(62)]
    TelemetryExport,
    /// Say how much the uplink of this host may still carry before its quota ends. Whoever knows it, such as the gateway of the site, says it again before the report is too old to go by. Answered with `Ack`.
    #[n(63)]
    ReportUplinkQuota(#[n(0)] crate::telemetry_export::UplinkQuota),
    /// Let the session of a persistent microVM go dormant, on whichever host runs it. The next connection to it starts it again. Answered with `Ack`.
    #[n(64)]
    VmDormant {
        #[n(0)]
        vm_id_hex: String,
    },
    /// Capture a microVM of this host as the template that clones of its name start from, in the place of the one before. The microVM goes on. Only `core.kvm` and `core.vmm` do that. The workload has to have made `/run/fabric/template-ready`, and nothing outside may be connected to the guest. Answered with `VmTemplate`.
    #[n(65)]
    VmCaptureTemplate {
        /// The id or the name of the microVM.
        #[n(0)]
        vm: String,
    },
    /// Let clones start from a template no more. Those that run go on. Answered with `Ack`.
    #[n(66)]
    VmRetireTemplate {
        /// `template` of `VmTemplate`.
        #[n(0)]
        template: String,
    },
    /// Start a microVM on this host from a template, which is `scale_from = checkpoint_cow`. It has the memory, the disk and the workspace of the template at the capture, and an identity, addresses and random numbers of its own. Its disk goes with it. Answered with `VmInfo`.
    #[n(67)]
    VmScaleFrom {
        /// `template` of `VmTemplate`. Any other checkpoint is refused.
        #[n(0)]
        template: String,
        /// The name of the new microVM.
        #[n(1)]
        vm_name: String,
    },
    /// Offer a host of another fabric that a microVM of this host may send to it. Answered with `PeeringGrants`, which has the offer alone.
    #[n(68)]
    OfferPeering {
        /// The name or the start of the id of the host.
        #[n(0)]
        peer: String,
        #[n(1)]
        vm_name: String,
        /// How long the grant holds from now on, whenever it is accepted.
        #[n(2)]
        valid_ms: u64,
    },
    /// Accept the offer of a host of another fabric. Answered with `PeeringGrants`, which has the grant alone.
    #[n(69)]
    AcceptPeering {
        #[n(0)]
        grant_id_hex: String,
    },
    /// List the grants and offers of this host. Answered in kind.
    #[n(70)]
    PeeringGrants,
    /// Hold room on several hosts for microVMs that start together, or on none. Answered with `GangReserved`.
    #[n(71)]
    GangReserve(#[n(0)] crate::gang::GangRequest),
    /// Give up the room of the members of a gang that have not booted. For the daemon that reserved it. Answered with `Ack`.
    #[n(72)]
    GangRelease {
        #[cbor(n(0), with = "minicbor::bytes")]
        gang_id: [u8; 16],
    },
    /// Give workload groups their members, by the names of microVMs, on every host. A group without any is removed. Answered with `Ack`.
    #[n(73)]
    PutWorkloadGroups(#[n(0)] BTreeMap<String, BTreeSet<String>>),
    /// List the workload groups and the endpoints of their members. Answered in kind.
    #[n(74)]
    WorkloadGroups,
}

/// A command to run in a guest, as `VmExec` and `VmShell` carry it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VmCommand {
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: Vec<(String, String)>,
    /// Name to signal the command by while it runs.
    pub exec_id: Option<GuestExecId>,
    /// User, limits and signal state; root and the guest's own when absent.
    pub process: Option<ProcessAttributes>,
    /// Absolute path of the directory in the guest that is the root of the command; the guest's own root when absent.
    pub root: Option<String>,
    /// Start the command as the first process of a PID namespace, whose end kills everything it started.
    pub pid_namespace: bool,
    /// Start the command in the PID namespace of the running command of this id, whose end kills it too. `pid_namespace` excludes this.
    pub join_pid_namespace: Option<GuestExecId>,
}

/// What of a command goes to the guest agent around the request that starts it.
struct Surroundings {
    root: Option<String>,
    pid_namespace: bool,
    join_pid_namespace: Option<GuestExecId>,
}

impl Surroundings {
    fn around(self, request: GuestAgentReq) -> GuestAgentReq {
        let mut request = request;
        if let Some(root) = self.root {
            request = GuestAgentReq::InRoot { root, request: Box::new(request) };
        }
        if self.pid_namespace {
            request = GuestAgentReq::InPidNamespace { request: Box::new(request) };
        }
        // With both, the guest agent refuses the request.
        if let Some(exec_id) = self.join_pid_namespace {
            request = GuestAgentReq::JoinPidNamespace { exec_id, request: Box::new(request) };
        }
        request
    }
}

/// The terminal a streamed command is given, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmTerminal {
    pub tty: Option<bool>,
    pub rows: Option<u16>,
    pub cols: Option<u16>,
}

impl VmCommand {
    /// Whether the command has something that a guest agent or peer older than these fields would skip, running it as root and out of reach of signals. Such a command goes in a request they refuse instead.
    pub(crate) const fn needs_process_support(&self) -> bool {
        self.exec_id.is_some()
            || self.process.is_some()
            || self.root.is_some()
            || self.pid_namespace
            || self.join_pid_namespace.is_some()
    }

    fn take_surroundings(&mut self) -> Surroundings {
        Surroundings {
            root: self.root.take(),
            pid_namespace: self.pid_namespace,
            join_pid_namespace: self.join_pid_namespace,
        }
    }

    pub(crate) fn into_exec_request(mut self, stdin: Vec<u8>) -> GuestAgentReq {
        let needs_process_support = self.needs_process_support();
        let surroundings = self.take_surroundings();
        let request = if needs_process_support {
            GuestAgentReq::ExecProcess {
                argv: self.argv,
                cwd: self.cwd,
                env: self.env,
                stdin,
                exec_id: self.exec_id,
                process: self.process,
            }
        } else {
            GuestAgentReq::Exec {
                argv: self.argv,
                cwd: self.cwd,
                env: self.env,
                stdin,
            }
        };
        surroundings.around(request)
    }

    /// Whether a shell session of the command needs a request that older guest agents and peers refuse: `ShellStart` has no environment either.
    #[cfg(unix)]
    fn needs_process_shell(&self) -> bool {
        self.needs_process_support() || !self.env.is_empty()
    }

    #[cfg(unix)]
    fn into_shell_request(mut self, terminal: VmTerminal) -> GuestAgentReq {
        let VmTerminal { tty, rows, cols } = terminal;
        let needs_process_shell = self.needs_process_shell();
        let surroundings = self.take_surroundings();
        let request = if needs_process_shell {
            GuestAgentReq::ShellStartProcess {
                argv: self.argv,
                cwd: self.cwd,
                tty,
                rows,
                cols,
                env: self.env,
                exec_id: self.exec_id,
                process: self.process,
            }
        } else {
            GuestAgentReq::ShellStart {
                argv: self.argv,
                cwd: self.cwd,
                tty,
                rows,
                cols,
            }
        };
        surroundings.around(request)
    }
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
    #[n(13)]
    pub unmodified: Option<bool>,
    #[n(14)]
    pub enable_gpu: Option<bool>,
    #[n(15)]
    pub wg_vip: Option<String>,
    #[n(16)]
    pub standby_shadow: Option<String>,
    #[n(17)]
    pub durable_disk_root_hex: Option<String>,
    #[n(18)]
    pub guest_ip: Option<String>,
}

/// Responses from `fabricd.sock` control socket.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum DaemonControlResp {
    #[n(0)]
    Status(#[n(0)] DaemonStatusReport),
    #[n(1)]
    Peers(#[n(0)] Vec<PeerMeta>),
    #[n(2)]
    Joined(#[n(0)] Box<PeerMeta>),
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
        #[n(6)]
        live_precopy: Option<bool>,
        #[n(7)]
        precopy_rounds: Option<u32>,
        #[n(8)]
        dirty_pages_transferred: Option<u64>,
        #[n(9)]
        pause_ms: Option<u64>,
        #[n(10)]
        restore_ms: Option<u64>,
        /// How much RAM the source did not send because the guest said that it does not use it. `None` if the runtime does not ask the guest.
        #[n(11)]
        free_page_bytes: Option<u64>,
        /// How much RAM the source sent the digests of only, because the target had its contents. `None` if the VM did not move while it ran.
        #[n(12)]
        known_page_bytes: Option<u64>,
    },
    #[n(21)]
    VmDiskSynced {
        #[n(0)]
        vm_name: String,
        #[n(1)]
        disk_root_hex: String,
        #[n(2)]
        blocks_synced: u64,
        #[n(3)]
        epoch: u64,
    },
    #[n(22)]
    VmSizing(#[n(0)] crate::sizing::ComputedVmSizing),
    #[n(23)]
    VmShadowStatus(#[n(0)] Vec<crate::shadow_live::ShadowLiveStatus>),
    #[n(24)]
    VmLevel0Paging {
        #[n(0)]
        evicted: u64,
        #[n(1)]
        fault_ins: u64,
        #[n(2)]
        roundtrip_ok: bool,
        #[n(3)]
        detail: String,
    },
    #[n(25)]
    EnrolledPeers(#[n(0)] Vec<String>),
    #[n(26)]
    PoolStatus {
        #[n(0)]
        total_vcpus: u32,
        #[n(1)]
        total_mem_bytes: u64,
        #[n(2)]
        nodes: Vec<fabric_schema::guest_rpc::PoolNodeInfo>,
    },
    #[n(27)]
    PoolExecResult(#[n(0)] Vec<fabric_schema::guest_rpc::PoolExecNodeResult>),
    #[n(28)]
    BorrowDrainPlan(#[n(0)] fabric_schema::cose::BorrowDrainPlan),
    #[n(29)]
    ProxyRouteChanged {
        /// Names of peers that were not reached and may still have the route as it was.
        #[n(0)]
        unreached: Vec<String>,
    },
    #[n(30)]
    ProxyRoutes(#[n(0)] Vec<Route>),
    /// Answer to `StackMember`.
    #[n(31)]
    StackMember(#[n(0)] StackMemberResp),
    #[n(32)]
    VmPortPublished {
        #[n(0)]
        host_port: u16,
        /// Names of peers that were not reached, which offer the port once they are.
        #[n(1)]
        unreached: Vec<String>,
    },
    #[n(33)]
    EnrolmentChallenge {
        #[cbor(n(0), with = "minicbor::bytes")]
        challenge: [u8; 32],
        /// The fabric that the host joins; absent from a daemon that does not say it.
        #[n(1)]
        fabric: Option<FabricId>,
    },
    #[n(34)]
    EnrolmentProof(#[n(0)] fabric_schema::cose::CoseSign1Envelope),
    /// Answer to the request of the same name.
    #[n(35)]
    MachineCertificate(#[n(0)] fabric_schema::cose::CoseSignEnvelope),
    /// Answer to the request of the same name.
    #[n(36)]
    MachinePolicy(#[n(0)] crate::enrolment::MachinePolicy),
    /// Answer to the request of the same name.
    #[n(37)]
    PrincipalKeyset(#[n(0)] fabric_schema::ownership::PrincipalKeyset),
    #[n(38)]
    VaultStates(#[n(0)] Vec<VaultState>),
    /// Answer to `GrantRead`: the chain of tokens that the reader presents.
    #[n(40)]
    ReadGrant(#[n(0)] Vec<fabric_schema::cose::CoseSign1Envelope>),
    /// Answer to `ReadRecords`.
    #[n(41)]
    Records(#[n(0)] crate::records::Records),
    /// Answer to the request of the same name, with `None` if the host has no collector.
    #[n(42)]
    TelemetryExport(#[n(0)] Option<crate::telemetry_export::ExportStatus>),
    /// Answer to `VmCaptureTemplate`.
    #[n(43)]
    VmTemplate {
        /// The checkpoint, as `fabric` commands name it.
        #[n(0)]
        template: String,
        /// The root of its tree in the store.
        #[n(1)]
        cas_root: Digest32,
    },
    /// Answer to `OfferPeering`, `AcceptPeering` and `PeeringGrants`.
    #[n(44)]
    PeeringGrants(#[n(0)] Vec<crate::peering::PeeringGrantInfo>),
    /// Answer to `GangReserve`.
    #[n(45)]
    GangReserved(#[n(0)] crate::gang::GangPlacement),
    /// Answer to `WorkloadGroups`.
    #[n(46)]
    WorkloadGroups(#[n(0)] Vec<crate::workload_groups::GroupStatus>),
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub(crate) enum PeerFrameOp {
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
    #[n(22)]
    ExecBinaryRemote = 22,
    #[n(23)]
    RootfsBlockHashes = 23,
    #[n(24)]
    RootfsWriteBlocks = 24,
    #[n(25)]
    RootfsReadBlocks = 25,
    #[n(26)]
    CasHasChunks = 26,
    #[n(27)]
    CasPutChunkBatch = 27,
    #[n(28)]
    CasGetChunkBatch = 28,
    #[n(29)]
    DurableDiskPutShard = 29,
    #[n(30)]
    DurableDiskGetShard = 30,
    #[n(31)]
    DurableDiskCommitRoot = 31,
    #[n(32)]
    DurableDiskGetRoot = 32,
    #[n(33)]
    VmTcpProxy = 33,
    #[n(34)]
    ClusterLeaseSync = 34,
    #[n(38)]
    PipeCutThrough = 38,
    #[n(39)]
    UdpExchangeRemote = 39,
    #[n(40)]
    UnixConnectRemote = 40,
    // 41 to 43 were GPU calls that belonged to no session. They are not to be used again.
    #[n(44)]
    LiveMigBegin = 44,
    #[n(45)]
    LiveMigRamPages = 45,
    #[n(46)]
    LiveMigCutover = 46,
    #[n(47)]
    ShadowEpochPush = 47,
    #[n(48)]
    ShadowPromote = 48,
    #[n(49)]
    WitnessLeaseVote = 49,
    #[n(50)]
    CoreVmmMigBegin = 50,
    #[n(51)]
    CoreVmmMigRamPages = 51,
    #[n(52)]
    CoreVmmMigCutover = 52,
    #[n(53)]
    CoreVmmShadowEpochPush = 53,
    #[n(54)]
    CoreVmmNetBridge = 54,
    #[n(55)]
    CoreVmmTestPaging = 55,
    #[n(56)]
    VmMigrateRemote = 56,
    /// `VmExecRemote` for a command with an id or process state.
    #[n(57)]
    VmExecProcessRemote = 57,
    /// `VmShellRemote` for a command with an environment, an id or process state.
    #[n(58)]
    VmShellProcessRemote = 58,
    #[n(59)]
    VmSignalRemote = 59,
    /// `ExecRun` for a command with an id or process state.
    #[n(60)]
    ExecRunProcess = 60,
    /// `ExecBinaryRemote` for a command with an id or process state.
    #[n(61)]
    ExecBinaryProcessRemote = 61,
    /// Answer to `ExecRunProcess`, `ExecRunProcessInput` and `ExecBinaryProcessRemote` when the peer cannot apply the process state: the reason, and the command has not started.
    #[n(62)]
    ExecNotStarted = 62,
    /// `VmExecRemote` for a command with a root of its own.
    #[n(63)]
    VmExecRootRemote = 63,
    /// `VmShellRemote` for a command with a root of its own.
    #[n(64)]
    VmShellRootRemote = 64,
    /// `VmExecRootRemote` for a command in a PID namespace of its own.
    #[n(65)]
    VmExecPidNamespaceRemote = 65,
    /// `VmShellRootRemote` for a command in a PID namespace of its own.
    #[n(66)]
    VmShellPidNamespaceRemote = 66,
    /// `VmExecRootRemote` for a command in the PID namespace of another.
    #[n(67)]
    VmExecJoinPidNamespaceRemote = 67,
    /// `VmShellRootRemote` for a command in the PID namespace of another.
    #[n(68)]
    VmShellJoinPidNamespaceRemote = 68,
    /// `ExecRunProcess` for a command with standard input.
    #[n(69)]
    ExecRunProcessInput = 69,
    /// Ask for a key to encrypt the next `VaultStore` with. Answered in kind.
    #[n(70)]
    VaultKey = 70,
    /// Store or remove a route with a share of its secret.
    #[n(71)]
    VaultStore = 71,
    /// Ask a holder for its share of the secret of a route. Answered in kind.
    #[n(72)]
    VaultShare = 72,
    /// Exchange the listeners on the loopback that the hosts share. Answered in kind.
    #[n(73)]
    ListenerSync = 73,
    /// Hold a shard of an encrypted swap extent, a [`crate::swap_tier::SwapShard`]. Answers with the epoch of the holder.
    #[n(74)]
    SwapShardPut = 74,
    #[n(75)]
    SwapShardGet = 75,
    #[n(76)]
    SwapShardDiscard = 76,
    /// Ask for the epoch that a host drew at its start, which is the end of every shard it held or had others hold before.
    #[n(77)]
    SwapEpoch = 77,
    /// Swap of a VM that migrates to the receiver.
    #[n(78)]
    SwapHandover = 78,
    /// `StackMember` for a microVM or a snapshot of the peer.
    #[n(79)]
    StackMember = 79,
    /// A usage receipt for the consumer to counter-sign, which it answers with both signatures.
    #[n(80)]
    UsageReceiptCounterSign = 80,
    /// A call of a guest to the GPU of the receiver, or the renewal or the end of the session that such calls belong to, a `GpuSessionReq`.
    #[n(81)]
    GpuSession = 81,
    /// A step of a new sharing of the secret of a route, which the host that the route was put on asks for. Answered in kind.
    #[n(82)]
    VaultReshare = 82,
    /// Have the receiver send `TunnelKey`.
    #[n(83)]
    TunnelKeyWanted = 83,
    /// Propose a new preshared key for the tunnel. Answered in kind.
    #[n(84)]
    TunnelKey = 84,
    /// Keep, give back or drop a share of the key of a session of the sender, a [`crate::session_vault::ShareCall`]. Answered in kind.
    #[n(85)]
    SessionShare = 85,
    /// Ask for telemetry or audit records with a chain of capability tokens for the sender. Answered in kind.
    #[n(86)]
    ReadRecords = 86,
    /// The renewals of the leases that the sender has with this voter. Only on a connection of `crate::liveness`. Answered in kind.
    #[n(87)]
    LeaseRenewal = 87,
    /// A request of the journal of the sender, a [`cascade_leasefs::wal::WalRequest`], that a caller waits for. Answered in kind.
    #[n(88)]
    WalStore = 88,
    /// `WalStore` for the compaction, which others may go before.
    #[n(89)]
    WalStoreBackground = 89,
    /// Let the session of a persistent microVM of the receiver go dormant. Holds its id. Answered with `Ack`.
    #[n(90)]
    VmDormantRemote = 90,
    /// Have the dormant session run whose [`ClusterVmLease`] this holds. Answered in kind once it runs, or with the lease of another owner to ask.
    #[n(91)]
    SessionWake = 91,
    /// Offer that a microVM of the sender, which is of another fabric, may send to the receiver.
    #[n(92)]
    PeeringOffer = 92,
    /// Return an offered `PeeringGrant` with the signature of the sender, who accepts it.
    #[n(93)]
    PeeringAccept = 93,
    /// Sign the next balance checkpoint, or say whether one is committed, a [`crate::ledger_rollup::CheckpointCall`]. Answered in kind.
    #[n(94)]
    LedgerCheckpoint = 94,
    /// Put the pages of memory with these digests into a microVM that the sender moves here, a [`crate::ram_by_digest::RamByDigestReq`]. Answered with those that this host does not have.
    #[n(95)]
    RamByDigest = 95,
    /// Ask the receiver, as an authority of a lease, for its vote, a [`crate::lease_grant::LeaseAsk`]. Answered in kind with a [`crate::lease_grant::LeaseVote`].
    #[n(96)]
    LeaseAsk = 96,
    /// Ask for the newest state that the receiver has of the workspace with this id. Answered in kind with an optional [`crate::workspace_lease::PublishedWorkspace`].
    #[n(97)]
    WorkspaceLatest = 97,
    /// A step of the reservation of a gang that the sender arbitrates, a [`crate::gang::GangCall`]. Answered with `Ack`.
    #[n(98)]
    GangMember = 98,
    /// Attach a device of the receiver to a session of the sender, a [`crate::remote_device::DeviceAttach`]. Answered with `Ack`.
    #[n(99)]
    DeviceAttach = 99,
    /// Put a part of the workspace of a VM of the sender into its shadow, a [`crate::epoch_workspace::ShadowWorkspaceReq`]. Answered with `Ack`.
    #[n(100)]
    ShadowWorkspace = 100,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct RemoteVmMigrateReq {
    #[n(0)]
    pub(crate) vm_id_hex: String,
    #[n(1)]
    pub(crate) target_peer: String,
}

pub const ROOTFS_BLOCK_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ExecBinaryPayload {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub(crate) binary_bytes: Vec<u8>,
    #[n(1)]
    pub(crate) argv: Vec<String>,
    #[n(2)]
    pub(crate) env: Vec<(String, String)>,
    #[n(3)]
    pub(crate) cwd: Option<String>,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub(crate) stdin: Vec<u8>,
    #[n(5)]
    pub(crate) workspace_manifest: Option<WorkspaceBundleManifest>,
    #[n(6)]
    pub(crate) exec_id: Option<GuestExecId>,
    #[n(7)]
    pub(crate) process: Option<ProcessAttributes>,
}

impl ExecBinaryPayload {
    /// As [`VmCommand::needs_process_support`].
    pub(crate) const fn needs_process_support(&self) -> bool {
        self.exec_id.is_some() || self.process.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ExecBinaryOutcome {
    #[n(0)]
    pub(crate) executed_on_node: String,
    #[n(1)]
    pub(crate) exit_code: i32,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub(crate) stdout: Vec<u8>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub(crate) stderr: Vec<u8>,
    #[n(4)]
    pub(crate) updated_workspace: Option<WorkspaceBundleManifest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RootfsHashesReq {
    #[n(0)]
    vm_name: String,
    #[n(1)]
    init_if_missing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RootfsHashesResp {
    #[n(0)]
    total_size: u64,
    #[n(1)]
    block_hashes: Vec<Digest32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RootfsBlockChunk {
    #[n(0)]
    index: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RootfsWriteBlocksReq {
    #[n(0)]
    vm_name: String,
    #[n(1)]
    total_size: u64,
    #[n(2)]
    blocks: Vec<RootfsBlockChunk>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RootfsReadBlocksReq {
    #[n(0)]
    vm_name: String,
    #[n(1)]
    indices: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RootfsReadBlocksResp {
    #[n(0)]
    total_size: u64,
    #[n(1)]
    blocks: Vec<RootfsBlockChunk>,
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
pub(crate) struct WorkspaceSyncPushReq {
    #[n(0)]
    pub(crate) workspace_id: Option<String>,
    #[n(1)]
    pub(crate) manifest: WorkspaceBundleManifest,
    /// `None` for a workspace without an id, and from an older peer.
    #[n(2)]
    pub(crate) publication: Option<crate::workspace_lease::Publication>,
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
    #[n(12)]
    unmodified: Option<bool>,
    #[n(13)]
    enable_gpu: Option<bool>,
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
    #[n(5)]
    exec_id: Option<GuestExecId>,
    #[n(6)]
    process: Option<ProcessAttributes>,
    #[n(7)]
    root: Option<String>,
    #[n(8)]
    pid_namespace: Option<bool>,
    #[n(9)]
    join_pid_namespace: Option<GuestExecId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RemoteVmSignalReq {
    #[n(0)]
    vm_id_hex: String,
    #[n(1)]
    exec_id: GuestExecId,
    #[n(2)]
    signal: u32,
    #[n(3)]
    all: bool,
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
    #[n(6)]
    env: Option<Vec<(String, String)>>,
    #[n(7)]
    exec_id: Option<GuestExecId>,
    #[n(8)]
    process: Option<ProcessAttributes>,
    #[n(9)]
    root: Option<String>,
    #[n(10)]
    pid_namespace: Option<bool>,
    #[n(11)]
    join_pid_namespace: Option<GuestExecId>,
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
pub(crate) struct PeerFrameEnvelope {
    #[n(1)]
    pub(crate) request_id: u64,
    #[n(2)]
    pub(crate) sender_host_id: HostId,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub(crate) sender_pubkey: [u8; 32],
    #[n(4)]
    pub(crate) op: PeerFrameOp,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub(crate) payload: Vec<u8>,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub(crate) signature: [u8; 64],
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
pub(crate) struct ExecRunPayload {
    #[n(1)]
    pub(crate) command: Vec<String>,
    #[n(2)]
    pub(crate) timeout_secs: u64,
    #[n(3)]
    pub(crate) workspace_manifest: Option<WorkspaceBundleManifest>,
    #[n(4)]
    pub(crate) source_vm_name: Option<String>,
    #[n(5)]
    pub(crate) rootfs_digest: Option<Digest32>,
    #[n(6)]
    pub(crate) rootfs_epoch: Option<u64>,
    #[n(7)]
    pub(crate) env: Option<Vec<(String, String)>>,
    #[n(8)]
    pub(crate) cwd: Option<String>,
    #[n(9)]
    pub(crate) gpu_native: Option<String>,
    #[n(10)]
    pub(crate) exec_id: Option<GuestExecId>,
    #[n(11)]
    pub(crate) process: Option<ProcessAttributes>,
    /// Standard input, only for a command that is sent as `ExecRunProcessInput`.
    #[cbor(n(12), with = "minicbor::bytes")]
    pub(crate) stdin: Option<Vec<u8>>,
    /// How the session of a command with `gpu_native` is attested. A host refuses such a command without it.
    #[n(13)]
    pub(crate) attestation: Option<AttestationProfile>,
}

impl ExecRunPayload {
    /// The request that a peer has to know to run this command as asked.
    pub(crate) const fn op(&self) -> PeerFrameOp {
        if self.stdin.is_some() {
            PeerFrameOp::ExecRunProcessInput
        } else if self.needs_process_support() {
            PeerFrameOp::ExecRunProcess
        } else {
            PeerFrameOp::ExecRun
        }
    }

    /// As [`VmCommand::needs_process_support`].
    pub(crate) const fn needs_process_support(&self) -> bool {
        self.exec_id.is_some() || self.process.is_some()
    }
}

/// Why `node` cannot run a command that has process state or an id.
pub(crate) fn outside_guest(node: &str) -> FabricError {
    FabricError::Unsupported(format!(
        "{node} would run the command outside a microVM, where its user and process state cannot be applied"
    ))
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Parse a 64-character hex Ed25519 host identity key (case-insensitive).
pub fn parse_host_id_hex(raw: &str) -> FabricResult<HostId> {
    let s = raw.trim();
    if s.len() != 64 {
        return Err(FabricError::InvalidState(format!(
            "host_id_hex must be 64 hex chars, got {}",
            s.len()
        )));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (bytes[i * 2] as char).to_digit(16).ok_or_else(|| {
            FabricError::InvalidState(format!("invalid hex char in host_id_hex at index {}", i * 2))
        })?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16).ok_or_else(|| {
            FabricError::InvalidState(format!(
                "invalid hex char in host_id_hex at index {}",
                i * 2 + 1
            ))
        })?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(HostId(out))
}

/// Load enrolled peer keys from `<state_dir>/authorized_peers`.
/// Returns an empty set when the file is absent (fail-closed).
pub fn load_authorized_peers_file(state_dir: &Path) -> FabricResult<BTreeSet<HostId>> {
    let path = state_dir.join("authorized_peers");
    if !path.exists() {
        return Ok(BTreeSet::new());
    }
    let contents = fs::read_to_string(&path)
        .map_err(|e| FabricError::Transport(format!("read authorized_peers: {e}")))?;
    let mut set = BTreeSet::new();
    for (idx, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let token = trimmed.split_whitespace().next().unwrap_or("");
        let hid = parse_host_id_hex(token).map_err(|e| {
            FabricError::InvalidState(format!("authorized_peers line {}: {e}", idx + 1))
        })?;
        set.insert(hid);
    }
    Ok(set)
}

/// Atomically write sorted enrolled peer keys to `<state_dir>/authorized_peers` (`0600` on Unix).
pub fn write_authorized_peers_file(
    state_dir: &Path,
    peers: &BTreeSet<HostId>,
) -> FabricResult<()> {
    let mut body = String::new();
    for hid in peers {
        body.push_str(&hex_encode(&hid.0));
        body.push('\n');
    }
    write_state_file(state_dir, "authorized_peers", body.as_bytes())
}

pub(crate) const MACHINE_OWNERS_FILE: &str = "machine_owners.cbor";

/// Load the owners recorded at enrolment from `<state_dir>/machine_owners.cbor`, or none when the file is absent, as it is in a state directory from before owners were recorded.
fn load_machine_owners(state_dir: &Path) -> FabricResult<MachineOwnershipRegistry> {
    let path = state_dir.join(MACHINE_OWNERS_FILE);
    if !path.exists() {
        return Ok(MachineOwnershipRegistry::default());
    }
    let bytes = fs::read(&path)
        .map_err(|e| FabricError::Transport(format!("read {MACHINE_OWNERS_FILE}: {e}")))?;
    MachineOwnershipRegistry::from_cbor(&bytes)
}

/// Record every owner in `owners` in `ledger`, and none for a host that `owners` holds as revoked.
pub(crate) fn record_owners(ledger: &FabricLedger, owners: &MachineOwnershipRegistry) -> FabricResult<()> {
    owners
        .owners()
        .try_for_each(|o| ledger.set_owner_principal(o.host_id, o.owner_principal.0.clone()))?;
    owners.revoked_hosts().try_for_each(|host| ledger.remove_owner_principal(*host))
}

/// Atomically write `<state_dir>/<name>` (`0600` on Unix). On Unix it also survives a power cut once this returns.
pub(crate) fn write_state_file(state_dir: &Path, name: &str, body: &[u8]) -> FabricResult<()> {
    fs::create_dir_all(state_dir)
        .map_err(|e| FabricError::Transport(format!("create state_dir: {e}")))?;
    let tmp = state_dir.join(format!("{name}.tmp"));
    {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        // From the start, since the file may be secret. The mode below is for one that was left behind.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = options
            .open(&tmp)
            .map_err(|e| FabricError::Transport(format!("create {name}.tmp: {e}")))?;
        f.write_all(body)
            .and_then(|()| f.sync_all())
            .map_err(|e| FabricError::Transport(format!("write {name}.tmp: {e}")))?;
        #[cfg(unix)]
        fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| FabricError::Transport(format!("chmod {name}.tmp: {e}")))?;
    }
    fs::rename(&tmp, state_dir.join(name))
        .map_err(|e| FabricError::Transport(format!("rename {name}: {e}")))?;
    // The rename is a change to the directory, which the sync of the file does not cover.
    #[cfg(unix)]
    fs::File::open(state_dir)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| FabricError::Transport(format!("sync the directory of {name}: {e}")))?;
    Ok(())
}

fn parse_authorized_peers_env(raw: &str) -> FabricResult<BTreeSet<HostId>> {
    let mut set = BTreeSet::new();
    for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        set.insert(parse_host_id_hex(t)?);
    }
    Ok(set)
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

pub(crate) fn sign_peer_frame(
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

pub(crate) fn verify_peer_frame(env: &PeerFrameEnvelope) -> FabricResult<()> {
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

/// Whether the answer to `request` is the output of a program in the guest. The other requests are between this host and the agent, and a session itself needs some of them.
#[cfg(unix)]
fn starts_a_command(request: &GuestAgentReq) -> bool {
    matches!(
        request,
        GuestAgentReq::Exec { .. }
            | GuestAgentReq::ExecIsolated { .. }
            | GuestAgentReq::ExecProcess { .. }
            | GuestAgentReq::ExecIsolatedProcess { .. }
            | GuestAgentReq::InRoot { .. }
            | GuestAgentReq::InPidNamespace { .. }
            | GuestAgentReq::JoinPidNamespace { .. }
    )
}

/// Whether `request` asks this host for something that nobody outside the microVM sees: its swap, its root file system and the list of the hosts.
#[cfg(unix)]
fn stays_on_this_host(request: &GuestFleetReq) -> bool {
    matches!(
        request,
        GuestFleetReq::FleetStatus
            | GuestFleetReq::RootfsImage { .. }
            | GuestFleetReq::SwapWrite { .. }
            | GuestFleetReq::SwapRead { .. }
            | GuestFleetReq::SwapDiscard { .. }
            | GuestFleetReq::SwapStream
    )
}

/// Send a guest the answer to one of its requests.
#[cfg(unix)]
pub(crate) async fn answer_guest(stream: &mut HeldStream, answer: &GuestFleetResp) -> FabricResult<()> {
    let bytes = minicbor::to_vec(answer)
        .map_err(|e| FabricError::InvalidState(format!("encode an answer to a guest: {e}")))?;
    write_framed_bytes(stream, &bytes).await
}

pub(crate) async fn write_framed_bytes<W: AsyncWriteExt + Unpin>(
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

pub(crate) async fn read_framed_bytes<R: AsyncReadExt + Unpin>(reader: &mut R) -> FabricResult<Vec<u8>> {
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

impl PeerEntry {
    /// Refuse `op` for a peer that does not report that it understands it.
    pub(crate) fn check_understands(&self, op: PeerFrameOp) -> FabricResult<()> {
        let Some(name) = crate::capabilities::needed_for(op) else {
            return Ok(());
        };
        if self.meta.capabilities.iter().flatten().any(|known| known == name) {
            return Ok(());
        }
        Err(FabricError::Unsupported(format!(
            "peer {} does not report {name}",
            self.meta.node_name
        )))
    }
}

/// How long the agent of a guest has to answer after its boot, with the mount of its root file system, and to take a connection later, unless [`set_guest_agent_limit`] says otherwise.
pub const GUEST_AGENT_LIMIT: Duration = Duration::from_secs(40);

static SET_GUEST_AGENT_LIMIT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();

/// How long the agent of a guest has to take the connection of a ping. Who pings a guest that boots does so again, and what the guest got before it had its driver may be lost.
#[cfg(unix)]
const GUEST_PING_LIMIT: Duration = Duration::from_secs(3);

/// Give the agent of each guest of this process `limit` to answer after its boot and to take a connection, as a host needs whose processors are emulated. Only the first call counts.
pub fn set_guest_agent_limit(limit: Duration) {
    SET_GUEST_AGENT_LIMIT.get_or_init(|| limit);
}

pub(crate) fn guest_agent_limit() -> Duration {
    *SET_GUEST_AGENT_LIMIT.get().unwrap_or(&GUEST_AGENT_LIMIT)
}

/// Final result of a blocking `core.vz` boot: the guest's serial output, or the driver error.
type VzOutcome = Result<String, String>;

#[derive(Debug, Clone)]
pub(crate) struct RemoteVmRoute {
    pub(crate) owner_node: String,
    pub(crate) connect_addr: String,
    pub(crate) info: DaemonVmInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistentVmRecord {
    pub(crate) vm_name: String,
    pub(crate) kernel_path: String,
    pub(crate) initrd_path: Option<String>,
    pub(crate) rootfs_image: Option<String>,
    pub(crate) cmdline: String,
    pub(crate) vcpus: u32,
    pub(crate) memory_bytes: u64,
    pub(crate) workspace_dir: Option<String>,
    pub(crate) workspace_id: Option<String>,
    pub(crate) enable_rosetta: bool,
    #[serde(default)]
    pub(crate) unmodified: bool,
    #[serde(default)]
    pub(crate) enable_gpu: bool,
    /// The host that had it booted here. It is charged for it when its owner is another than that of this host.
    #[serde(default)]
    pub(crate) consumer: Option<HostId>,
}

pub(crate) struct MigratingVmGuard {
    set: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    vm_name: String,
}

impl Drop for MigratingVmGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.set.lock() {
            set.remove(&self.vm_name);
        }
    }
}

pub(crate) enum VmLocation {
    Local(String),
    Remote(Box<RemoteVmRoute>),
}

/// The files and directories of its host that a VM was given with `VmAttachBind`.
#[derive(Debug, Clone, Default)]
pub(crate) struct VmBinds {
    /// How many were tried. It names the next one.
    pub(crate) tried: u32,
    /// Those that the guest has, or is about to have, in the order in which they were asked for.
    pub(crate) held: Vec<HeldBind>,
}

#[derive(Debug, Clone)]
pub(crate) struct HeldBind {
    /// What the VMM shows it as.
    pub(crate) name: String,
    pub(crate) target: String,
    pub(crate) root: Option<String>,
    pub(crate) state: BindState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindState {
    Attaching,
    Mounted,
    /// The guest took it away, and the VMM still shows it.
    Unmounted,
}

#[derive(Debug)]
pub(crate) struct TrackedDaemonVm {
    pub(crate) vm_id: [u8; 16],
    /// What the microVM takes of this host.
    pub(crate) room: GuestRoom,
    pub(crate) info: DaemonVmInfo,
    pub(crate) live_ch: bool,
    pub(crate) live_core_vmm_sock: Option<PathBuf>,
    pub(crate) core_vmm_net_socket: Option<PathBuf>,
    pub(crate) core_vmm_cmdline: Option<String>,
    /// Where a guest of `core.vmm` booted, here or on another host before, and what that lets it do.
    pub(crate) guest_origin: Option<GuestOrigin>,
    /// Present for a live `core.vz` batch guest; carries the outcome once the guest powers off.
    pub(crate) vz_outcome: Option<tokio::sync::watch::Receiver<Option<VzOutcome>>>,
    /// Present for a live interactive `core.vz` guest on macOS.
    pub(crate) live_vz: Option<Arc<fabric_macos_ffi::vz_driver::LiveVzVmHandle>>,
    /// Host `AF_UNIX` vsock proxy socket speaking Cloud Hypervisor `CONNECT <port>\n` handshake.
    pub(crate) vsock_socket: Option<PathBuf>,
    /// Host `AF_UNIX` listener socket (`{vsock_socket}_5001`) serving guest-to-host fleet RPCs.
    pub(crate) fleet_socket: Option<PathBuf>,
    /// Shutdown signal stopping the per-VM `HOST_FLEET_VSOCK_PORT` accept task.
    pub(crate) fleet_shutdown: Option<Arc<StopSignal>>,
    /// Shared host workspace directory mounted at `/workspace` inside the guest.
    pub(crate) workspace_dir: Option<PathBuf>,
    /// Temporary cloned ext4 rootfs image removed on stop (never set for persistent disks).
    pub(crate) ephemeral_rootfs: Option<PathBuf>,
    pub(crate) interactive: bool,
    /// What this host bound to the guest since it booted.
    pub(crate) binds: VmBinds,
    /// Last CAS manifest root digest pushed/hydrated for loop-free automatic `/workspace` sync.
    pub(crate) last_synced_ws_root: Arc<AsyncMutex<Option<Digest32>>>,
    /// Last local directory content hash observed by the continuous `/workspace` watcher.
    pub(crate) last_local_ws_hash: Arc<AsyncMutex<Option<Digest32>>>,
    /// What this host changes in the workspace while the microVM has a shadow. Whoever writes there holds `last_local_ws_hash`.
    pub(crate) workspace_log: Arc<WorkspaceLog>,
}

/// What `overwire` calls the way of the PSK messages: the signed peer connections, which use the underlays directly and no tunnel.
const PEER_CHANNEL: &str = "peer-tcp";

type RootfsSyncSig = (u64, Option<std::time::SystemTime>, Digest32, u64);

/// A request to a peer, and the class that its connection was marked with.
#[cfg(test)]
pub(crate) type SentAs = (PeerFrameOp, Option<fabric_traits::QosClass>);

/// Long-running cluster daemon owning CAS storage, identity anchor, peer TCP RPC,
/// live/warm microVM drivers, and the local Unix control socket (`fabricd.sock`).
#[derive(Clone)]
pub struct FabricDaemon {
    pub(crate) config: DaemonConfig,
    pub(crate) identity: HostIdentityAnchor,
    pub(crate) links: Arc<PeerLinks>,
    pub(crate) host_caps: Arc<LocalHostCapabilities>,
    pub(crate) cas: Arc<dyn CasLeaseStore>,
    pub(crate) snapshots: Arc<crate::local_cas::SnapshotStore>,
    /// Whoever makes or removes a template in the directory of those that are ready has this alone.
    pub(crate) templates: Arc<tokio::sync::RwLock<()>>,
    pub(crate) wal: Arc<cascade_leasefs::wal::WalStore>,
    /// Whether the last pass of the journal found the link of this host metered.
    pub(crate) wal_link_is_metered: Arc<std::sync::atomic::AtomicBool>,
    /// The generation the store took when this daemon opened it, which grows with every restart.
    cas_persisted_gen: u64,
    pub(crate) disk_store: Arc<DurableDiskStore>,
    pub(crate) paths: PeerPaths,
    pub(crate) vips: Arc<VipDirectory>,
    pub(crate) groups: Arc<crate::workload_groups::WorkloadGroups>,
    pub(crate) tunnel: Arc<AsyncMutex<Option<Tunnel>>>,
    /// What the peers of this host need for a tunnel to it.
    tunnel_offer: Option<TunnelOffer>,
    pub(crate) tunnel_keys: Arc<TunnelKeys>,
    pub(crate) dhcp_leases: Arc<std::sync::Mutex<crate::net::DhcpLeaseTable>>,
    pub(crate) cluster_leases: Arc<AsyncMutex<BTreeMap<String, (ClusterVmLease, u64)>>>,
    /// The leases without which no persistent microVM runs here, and what this host granted to others.
    pub(crate) vm_leases: Arc<crate::vm_lease::VmLeases>,
    pub(crate) workspaces: Arc<crate::workspace_lease::SharedWorkspaces>,
    /// The hosts that this one does not reach, as if the network were split.
    #[cfg(test)]
    pub(crate) cut_off: Arc<std::sync::Mutex<BTreeSet<HostId>>>,
    /// The requests that this host sent to peers.
    #[cfg(test)]
    pub(crate) sent_as: Arc<std::sync::Mutex<Vec<SentAs>>>,
    /// Held by a round of gossip about the leases. A test that holds it sees only what the hosts tell each other at once.
    #[cfg(test)]
    pub(crate) gossip: Arc<AsyncMutex<()>>,
    pub(crate) swap_tier: Arc<crate::swap_tier::SwapTier>,
    pub(crate) swap_shards: Arc<crate::swap_tier::SwapShardHost>,
    /// The warm microVMs for the commands of peers. The task that maintains them owns the pool, which has a clone of this daemon.
    pub(crate) warm_pool: Weak<WarmPool<WarmVms>>,
    /// Warm microVMs that waited for a command when the pool was last looked at.
    pub(crate) warm_slots_ready: Arc<AtomicU32>,
    /// Held while a warm microVM starts or gets another root file system.
    pub(crate) warm_peer_boot_lock: Arc<AsyncMutex<()>>,
    /// The disk that each warm microVM may read, by its id, with the epoch of the snapshot.
    pub(crate) rootfs_images: Arc<AsyncMutex<BTreeMap<String, crate::daemon_m19::SnapshotDisk>>>,
    pub(crate) last_rootfs_sync_sig: Arc<AsyncMutex<BTreeMap<String, RootfsSyncSig>>>,
    pub(crate) ssh_proxy: SshSessionProxy,
    ssh_proxy_addr: Arc<AsyncMutex<Option<SocketAddr>>>,
    /// Commands that this host has sent to peers and that have not ended. A command counts for as long as its `ChosenPeer` lives, or `remexec` counts it.
    pub(crate) inflight_offloads: InflightOffloads,
    pub(crate) elastic_pressure_ticks: Arc<AsyncMutex<BTreeMap<String, u32>>>,
    pub(crate) elastic_last_migrate: Arc<AsyncMutex<BTreeMap<String, std::time::Instant>>>,
    pub(crate) authorized_peers: Arc<EnrolledPeers>,
    pub(crate) machine_owners: Arc<AsyncMutex<MachineOwnershipRegistry>>,
    /// Decides what runs where, by what `machine_owners` allows.
    pub(crate) scheduler: HostScheduler,
    /// Wakes the task that follows a change of `machine_owners`.
    pub(crate) owners_changed: Arc<tokio::sync::Notify>,
    /// Decides on changes to `machine_owners`.
    pub(crate) control: Arc<ControlQuorum>,
    pub(crate) ledger: Arc<FabricLedger>,
    pub(crate) ledger_roots: Arc<AsyncMutex<LedgerRoots>>,
    pub(crate) usage: Arc<UsageExchange>,
    pub(crate) sleep: Arc<crate::host_sleep::HostSleep>,
    pub(crate) sessions: Arc<Sessions>,
    pub(crate) peers: Arc<AsyncMutex<BTreeMap<HostId, PeerEntry>>>,
    pub(crate) remote_vms: Arc<AsyncMutex<BTreeMap<String, RemoteVmRoute>>>,
    pub(crate) slots: Arc<VmSlots>,
    pub(crate) core_vmm_driver: Arc<CoreVmmDriver>,
    pub(crate) vms: Arc<AsyncMutex<BTreeMap<String, TrackedDaemonVm>>>,
    pub(crate) live_mig_staging: Arc<AsyncMutex<BTreeMap<String, crate::daemon_m20::LiveMigStaging>>>,
    pub(crate) core_vmm_mig_staging: Arc<AsyncMutex<BTreeMap<String, crate::daemon_m21::CoreVmmMigStaging>>>,
    pub(crate) shadow_sessions: Arc<AsyncMutex<BTreeMap<String, crate::daemon_m20::ShadowSessionState>>>,
    pub(crate) migrating_vms: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    pub(crate) auto_shadow_last_attempt: Arc<AsyncMutex<BTreeMap<String, std::time::Instant>>>,
    pub(crate) witness_leases: Arc<std::sync::Mutex<WitnessLedger>>,
    pub(crate) liveness: Arc<Liveness>,
    /// What the VMs of this host sent and their shadows do not have yet.
    pub(crate) output_holds: Arc<OutputHolds>,
    pub(crate) packet_holds: Arc<crate::packet_hold::PacketHolds>,
    /// The standbys that VMs of this host had until a device was plugged in, by the ids of the VMs.
    pub(crate) suspended_standbys: Arc<std::sync::Mutex<BTreeMap<[u8; 16], crate::node_bound::SuspendedStandby>>>,
    /// The connections that clients have to the microVMs of this host.
    pub(crate) ingress: IngressGate,
    roaming: Arc<RoamingSessionManager>,
    /// Where the key encryption key of each session of a fleet is. Held while one of them joins or leaves.
    pub(crate) session_vaults: Arc<AsyncMutex<BTreeMap<[u8; 16], SessionVault>>>,
    adopt: Arc<FabricAdoptBridge>,
    pub(crate) req_seq: Arc<AtomicU64>,
    pub(crate) host_sandbox: Arc<HostSandbox>,
    pub(crate) gpu_devices: Arc<GpuDevices>,
    pub(crate) gpu_sessions: Arc<GpuSessions>,
    pub(crate) gangs: Arc<crate::gang::Gangs>,
    pub(crate) listen_addr: SocketAddr,
    pub(crate) advertise_addr: String,
    pub(crate) shutdown_notify: Arc<StopSignal>,
    pub(crate) telemetry: OtelRingStore,
    pub(crate) telemetry_export: Arc<crate::telemetry_export::TelemetryExport>,
    pub(crate) session_tenants: Arc<crate::records::SessionTenants>,
    pub(crate) peering_grants: Arc<PeeringGrants>,
    pub(crate) routes: Arc<RouteStore>,
    #[cfg(unix)]
    pub(crate) egress_roots: Arc<std::sync::OnceLock<rustls::RootCertStore>>,
    #[cfg(unix)]
    pub(crate) ingress_listeners: Arc<AsyncMutex<crate::ingress::Ingress>>,
    /// The ports that the hosts offer on their loopback.
    pub(crate) published: Arc<SharedPorts>,
    /// The ports that the guests offer to each other.
    pub(crate) guest_ports: Arc<SharedPorts>,
}

/// The answer to a request whose result `answer` gives a form.
fn answer_with<T>(
    outcome: FabricResult<T>,
    answer: impl FnOnce(T) -> DaemonControlResp,
) -> DaemonControlResp {
    outcome.map_or_else(|e| DaemonControlResp::Error { message: e.to_string() }, answer)
}

/// The answer to a request that has no result.
fn acknowledge(outcome: FabricResult<()>) -> DaemonControlResp {
    answer_with(outcome, |()| DaemonControlResp::Ack)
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
        Self::start_with_advertise_and_peers(config, advertise_addr, Vec::new()).await
    }

    /// Start `FabricDaemon` with an explicit advertise address and extra enrolled peer keys.
    pub async fn start_with_advertise_and_peers(
        config: DaemonConfig,
        advertise_addr: Option<String>,
        extra_authorized_peers: Vec<HostId>,
    ) -> FabricResult<Self> {
        let host_caps = LocalHostCapabilities::probe();
        let warm_vms = Arc::new(WithHostKernel);
        Self::start_on_host(config, advertise_addr, extra_authorized_peers, host_caps, warm_vms).await
    }

    /// Start `FabricDaemon` on a host that has `host_caps`, and on which `starter` starts the warm microVMs and the dormant sessions.
    pub(crate) async fn start_on_host(
        config: DaemonConfig,
        advertise_addr: Option<String>,
        extra_authorized_peers: Vec<HostId>,
        host_caps: LocalHostCapabilities,
        starter: Arc<dyn StartVm>,
    ) -> FabricResult<Self> {
        Self::start_with_links(config, advertise_addr, extra_authorized_peers, host_caps, starter, over_peer_frames).await
    }

    /// The same as [`Self::start_on_host`], with `probe_of` for what measures the links of the host.
    pub(crate) async fn start_with_links(
        config: DaemonConfig,
        advertise_addr: Option<String>,
        extra_authorized_peers: Vec<HostId>,
        host_caps: LocalHostCapabilities,
        starter: Arc<dyn StartVm>,
        probe_of: ProbeOf,
    ) -> FabricResult<Self> {
        fs::create_dir_all(&config.state_dir)
            .map_err(|e| FabricError::Transport(format!("create state_dir: {e}")))?;
        fs::create_dir_all(config.state_dir.join("exec-work"))
            .map_err(|e| FabricError::Transport(format!("create exec-work dir: {e}")))?;
        fs::create_dir_all(config.state_dir.join("roaming"))
            .map_err(|e| FabricError::Transport(format!("create roaming dir: {e}")))?;
        let core_vmm_root = config.state_dir.join("core-vmm");
        if core_vmm_root.is_dir() {
            if let Ok(entries) = fs::read_dir(&core_vmm_root) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let _ = fs::remove_dir_all(&p);
                    } else {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        }

        let mut identity = load_or_create_host_identity(&config.state_dir, &config.node_name)?;
        identity.fabric_id = crate::membership::fabric_of(&config.state_dir, identity.fabric_id)?;
        let mut authorized_set = load_authorized_peers_file(&config.state_dir)?;
        if let Ok(raw_env) = std::env::var("FABRIC_AUTHORIZED_PEERS") {
            authorized_set.extend(parse_authorized_peers_env(&raw_env)?);
        }
        authorized_set.extend(extra_authorized_peers);
        let machine_owners = load_machine_owners(&config.state_dir)?;
        for host in machine_owners.revoked_hosts() {
            authorized_set.remove(host);
        }
        let ledger_policy = load_ledger_policy(&config.state_dir)?;
        let usage = UsageExchange::open(&config.state_dir, ledger_policy)?;
        let ledger = FabricLedger::open(ledger_policy, &config.state_dir.join(LEDGER_DIR))?;
        ledger.register_host_signer(identity.host_id, identity.signing_key())?;
        let ledger_roots = LedgerRoots::open(&config.state_dir)?;
        record_owners(&ledger, &machine_owners)?;
        let control = Arc::new(crate::enrolment::quorum_of(&identity, &machine_owners)?);
        let published = Arc::new(SharedPorts::of_hosts(control.clone()));
        let guest_ports = Arc::new(SharedPorts::of_guests(control.clone()));
        let store = crate::local_cas::open(&config.state_dir).await?;
        let cas_persisted_gen = store.persisted_gen()?;
        let cas: Arc<dyn CasLeaseStore> = Arc::new(store);
        let snapshots = Arc::new(crate::local_cas::SnapshotStore::open(&config.state_dir)?);
        // Nothing made sure that these are on the disk, so a crash of the host may have left parts of them.
        match fs::remove_dir_all(config.state_dir.join(crate::checkpoints::TEMPLATES)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(FabricError::Transport(format!("remove the templates of an earlier daemon: {e}")));
            }
            _ => {}
        }
        let wal = Arc::new(crate::wal_store::open(&config.state_dir, identity.host_id)?);

        let routes = Arc::new(RouteStore::open(&config.state_dir)?);
        let telemetry =
            OtelRingStore::open(&config.state_dir, OtelRingStore::DEFAULT_RING_CAPACITY)?;
        let session_tenants = Arc::new(crate::records::SessionTenants::open(&config.state_dir)?);

        let tcp_listener = TcpListener::bind(config.listen_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("bind fabricd tcp: {e}")))?;
        let bound_addr = tcp_listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("fabricd local_addr: {e}")))?;
        let tunnel = TunnelConfig::from_env(&config.state_dir, bound_addr.port())?;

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
            let sock_mode = 0o600u32;
            if let Some(parent) = config.socket_path.parent() {
                use std::os::unix::fs::MetadataExt;
                if let (Ok(pmeta), Ok(smeta)) = (fs::metadata(parent), fs::metadata(&config.socket_path)) {
                    let (puid, pgid) = (pmeta.uid(), pmeta.gid());
                    if puid != smeta.uid() && puid != 0 {
                        let _ = std::os::unix::fs::chown(&config.socket_path, Some(puid), Some(pgid));
                    }
                }
            }
            fs::set_permissions(&config.socket_path, std::fs::Permissions::from_mode(sock_mode))
                .map_err(|e| FabricError::Transport(format!("chmod fabricd.sock: {e}")))?;
            ul
        };

        let ch_bin = if Path::new("/usr/local/bin/cloud-hypervisor").is_file() {
            PathBuf::from("/usr/local/bin/cloud-hypervisor")
        } else {
            PathBuf::from("cloud-hypervisor")
        };
        let slots = Arc::new(VmSlots::open(
            &config.state_dir,
            CloudHypervisorDriver::open(&config.state_dir, ch_bin)?,
            identity.host_id,
            identity.fabric_id,
        )?);
        let mut core_vmm_driver = CoreVmmDriver::new(CoreVmmDriver::find_worker_binary());
        if core_vmm_driver.is_available() {
            if let Err(e) = core_vmm_driver.prepare_cpu_limits() {
                eprintln!("fabricd: a guest of core.vmm keeps to processors like those of this host, because nothing can limit its time: {e}");
            }
        }
        let core_vmm_driver = Arc::new(core_vmm_driver);

        let roaming = Arc::new(RoamingSessionManager::default());
        let adopt = Arc::new(FabricAdoptBridge::default());
        let disk_store = Arc::new(DurableDiskStore::open(&config.state_dir)?);
        let eff_advertise = advertise_addr
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| bound_addr.to_string());
        let controller =
            OverwireController::new(identity.fabric_id, identity.host_id, PEER_CHANNEL);
        let underlays = LinkdUnderlays::new(
            Arc::new(LinkdUnderlayDiscovery::new()),
            identity.host_id,
            identity.node_name.clone(),
        );
        let vips = VipDirectory::new(identity.fabric_id, identity.host_id, controller.clone());
        let groups = crate::workload_groups::WorkloadGroups::open(&config.state_dir)?;
        let peering_grants = PeeringGrants::open(
            &config.state_dir,
            GrantUsers { local: (identity.host_id, identity.fabric_id), vips: &vips, ledger: &ledger },
        )?;
        let links = Arc::new(PeerLinks::new(&identity)?);
        let probe = probe_of(&identity, &links);
        let (paths, monitor) = PeerPaths::new(&identity, controller, Arc::new(underlays), probe);
        // The first peers are to hear of the direct links, which the monitor would find only later.
        if let Err(error) = monitor.refresh().await {
            eprintln!("fabricd: cannot read the underlays of this host: {error}");
        }
        let ssh_proxy = SshSessionProxy::default();
        let sessions = Sessions::open(&config.state_dir, Arc::clone(&starter))?;
        let dormant_leases = sessions.leases(BootTime::now().as_millis());

        let output_holds = Arc::new(OutputHolds::default());
        let swap_tier = Arc::new(crate::swap_tier::SwapTier::new(Arc::clone(&cas), Arc::clone(&output_holds))?);
        let swap_shards = Arc::new(crate::swap_tier::SwapShardHost::new(Arc::clone(&cas)));
        let authorized_peers = Arc::new(EnrolledPeers::load(&config.state_dir, identity.fabric_id, authorized_set)?);
        let peers = Arc::new(AsyncMutex::new(BTreeMap::new()));
        let witness_leases = Arc::new(std::sync::Mutex::new(WitnessLedger::load(&config.state_dir, BootTime::now())?));
        let vm_leases = Arc::new(crate::vm_lease::VmLeases::load(&config.state_dir, BootTime::now())?);
        let shutdown_notify = Arc::new(StopSignal::default());
        let core = LivenessCore::new(
            identity.clone(),
            Arc::clone(&links),
            Arc::clone(&authorized_peers),
            Arc::clone(&witness_leases),
            paths.clone(),
            Arc::clone(&peers),
            config.state_dir.clone(),
        );
        let (liveness, mut connections) = Liveness::start(core, tcp_listener, Arc::clone(&shutdown_notify))?;

        let mut daemon = Self {
            config: config.clone(),
            identity,
            links,
            host_caps: Arc::new(host_caps),
            cas,
            snapshots,
            templates: Arc::default(),
            wal,
            wal_link_is_metered: Arc::default(),
            cas_persisted_gen,
            disk_store,
            paths,
            vips: Arc::new(vips),
            groups: Arc::new(groups),
            tunnel: Arc::default(),
            tunnel_offer: tunnel.as_ref().map(TunnelConfig::offer),
            tunnel_keys: Arc::new(TunnelKeys::new()),
            dhcp_leases: Arc::new(std::sync::Mutex::new(crate::net::DhcpLeaseTable::default())),
            cluster_leases: Arc::new(AsyncMutex::new(dormant_leases)),
            sessions: Arc::new(sessions),
            vm_leases,
            workspaces: Arc::default(),
            #[cfg(test)]
            cut_off: Arc::default(),
            #[cfg(test)]
            sent_as: Arc::default(),
            #[cfg(test)]
            gossip: Arc::default(),
            swap_tier,
            swap_shards,
            warm_pool: Weak::new(),
            warm_slots_ready: Arc::default(),
            warm_peer_boot_lock: Arc::new(AsyncMutex::new(())),
            rootfs_images: Arc::new(AsyncMutex::new(BTreeMap::new())),
            last_rootfs_sync_sig: Arc::new(AsyncMutex::new(BTreeMap::new())),
            ssh_proxy,
            ssh_proxy_addr: Arc::new(AsyncMutex::new(None)),
            inflight_offloads: InflightOffloads::default(),
            elastic_pressure_ticks: Arc::new(AsyncMutex::new(BTreeMap::new())),
            elastic_last_migrate: Arc::new(AsyncMutex::new(BTreeMap::new())),
            authorized_peers,
            scheduler: HostScheduler::new(&machine_owners),
            owners_changed: Arc::default(),
            machine_owners: Arc::new(AsyncMutex::new(machine_owners)),
            control,
            ledger: Arc::new(ledger),
            ledger_roots: Arc::new(AsyncMutex::new(ledger_roots)),
            usage: Arc::new(usage),
            sleep: Arc::default(),
            peers,
            remote_vms: Arc::new(AsyncMutex::new(BTreeMap::new())),
            slots,
            core_vmm_driver,
            vms: Arc::new(AsyncMutex::new(BTreeMap::new())),
            live_mig_staging: Arc::new(AsyncMutex::new(BTreeMap::new())),
            core_vmm_mig_staging: Arc::new(AsyncMutex::new(BTreeMap::new())),
            shadow_sessions: Arc::new(AsyncMutex::new(BTreeMap::new())),
            migrating_vms: Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new())),
            auto_shadow_last_attempt: Arc::new(AsyncMutex::new(BTreeMap::new())),
            witness_leases,
            liveness: Arc::new(liveness),
            output_holds,
            packet_holds: Arc::default(),
            suspended_standbys: Arc::default(),
            ingress: IngressGate::default(),
            roaming,
            session_vaults: Arc::default(),
            adopt,
            req_seq: Arc::new(AtomicU64::new(1)),
            host_sandbox: Arc::default(),
            gpu_devices: Arc::default(),
            gpu_sessions: Arc::default(),
            gangs: Arc::default(),
            listen_addr: bound_addr,
            advertise_addr: eff_advertise,
            shutdown_notify,
            telemetry,
            telemetry_export: Arc::default(),
            session_tenants,
            peering_grants: Arc::new(peering_grants),
            routes,
            #[cfg(unix)]
            egress_roots: Arc::default(),
            #[cfg(unix)]
            ingress_listeners: Arc::default(),
            published,
            guest_ports,
        };
        let warm_pool = Arc::new_cyclic(|warm_pool| {
            daemon.warm_pool = warm_pool.clone();
            WarmPool::new(WarmVms::new(daemon.clone(), starter))
        });

        // Everything below can boot a microVM, and one gets its interface for the fabric only as it boots.
        if let Some(config) = tunnel {
            let tunnel = Tunnel::open(config, daemon.clone()).await?;
            eprintln!("fabricd: the tunnel is in the network namespace /proc/{}/ns/net", tunnel.thread_id);
            *daemon.tunnel.lock().await = Some(tunnel);
        }

        let tcp_daemon = daemon.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = tcp_daemon.shutdown_notify.notified() => break,
                    accepted = connections.recv() => {
                        let Some(stream) = accepted else { break; };
                        let stream = match TcpStream::from_std(stream) {
                            Ok(stream) => stream,
                            Err(e) => {
                                eprintln!("fabricd: take a connection over: {e}");
                                continue;
                            }
                        };
                        let d = tcp_daemon.clone();
                        tokio::spawn(async move {
                            let _ = stream.set_nodelay(true);
                            // Whoever proves no key gets no answer.
                            if let Ok(stream) = d.links.accept(stream).await {
                                let _ = d.serve_peer_stream(stream).await;
                            }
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

        // Best-effort embedded DNS (10.200.0.1:53 on Linux bridge + 127.0.0.1:19453 fallback) and
        // bridge-scoped DHCPv4 server (Linux only, MAC prefix 02:fa:b0:*).
        let dns_daemon = daemon.clone();
        let dns_shutdown = Arc::clone(&daemon.shutdown_notify);
        tokio::spawn(async move {
            let bridge = crate::net::host_bridge();
            if cfg!(target_os = "linux") {
                let d_br = dns_daemon.clone();
                let s_br = Arc::clone(&dns_shutdown);
                let br_addr = SocketAddr::from((crate::net::FABRIC_BRIDGE_ADDRESS, 53));
                if let Err(e) = crate::net::spawn_fabric_dns_server(br_addr, s_br, move |name| {
                    let d = d_br.clone();
                    async move { d.resolve_fabric_dns(&name).await }
                })
                .await
                {
                    eprintln!("fabricd: bridge DNS 10.200.0.1:53 skipped: {e}");
                }
                if let Err(e) = crate::net::spawn_bridge_dhcp_server_with_leases(
                    &bridge,
                    Arc::clone(&dns_daemon.dhcp_leases),
                    Arc::clone(&dns_shutdown),
                )
                .await
                {
                    eprintln!("fabricd: bridge DHCP on {bridge} skipped: {e}");
                }
            }
            let alt_addr: SocketAddr = std::env::var("FABRIC_DNS_LISTEN")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| "127.0.0.1:19453".parse().expect("valid alt dns addr"));
            let d_alt = dns_daemon;
            let _ = crate::net::spawn_fabric_dns_server(alt_addr, dns_shutdown, move |name| {
                let d = d_alt.clone();
                async move { d.resolve_fabric_dns(&name).await }
            })
            .await;
        });

        // Optional Layer 6 SSH proxy listener (enabled by default in `fabricd` via FABRIC_SSH_PROXY_LISTEN).
        #[cfg(unix)]
        if let Ok(raw_addr) = std::env::var("FABRIC_SSH_PROXY_LISTEN") {
            if !raw_addr.is_empty() && raw_addr != "off" {
                if let Ok(bind_sa) = raw_addr.parse::<SocketAddr>() {
                    match daemon.spawn_ssh_proxy_listener(bind_sa).await {
                        Ok(bound) => {
                            *daemon.ssh_proxy_addr.lock().await = Some(bound);
                        }
                        Err(e) => eprintln!("fabricd: SSH proxy listener skipped: {e}"),
                    }
                }
            }
        }

        #[cfg(unix)]
        {
            let ingress_daemon = daemon.clone();
            tokio::spawn(async move {
                // Tried again with every round of the gossip, because an address can be missing until the network of the host is up.
                if let Err(e) = ingress_daemon.sync_ingress().await {
                    eprintln!("fabricd: ingress: {e}");
                }
            });
        }

        // Background ClusterVmLease gossip, standby_shadow P3 warm sync, and T_max failover watchdog.
        let warm_daemon = daemon.clone();
        let host = warm_daemon.local_meta().load();
        warm_daemon.maintain_warm_vms_once(&warm_pool, &host).await;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = warm_daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(Duration::from_secs(10)) => {
                        let host = warm_daemon.local_meta().load();
                        warm_daemon.maintain_warm_vms_once(&warm_pool, &host).await;
                    }
                }
            }
        });

        daemon.spawn_swap_maintenance();
        daemon.spawn_wal_maintenance();
        daemon.spawn_gpu_session_renewal();

        daemon.spawn_vm_lease_keeper();

        let failover_daemon = daemon.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = failover_daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(LEASE_RENEWAL_INTERVAL) => {
                        failover_daemon.gossip_and_check_failover_once().await;
                    }
                }
            }
        });

        // Background durable GF(256) (k=2, m=2) disk sync loop for active persistent VMs
        // (caches `(disk_len, mtime)` to skip hashing idle disks).
        let disk_daemon = daemon.clone();
        tokio::spawn(async move {
            let mut last_sig: BTreeMap<String, (u64, Option<std::time::SystemTime>)> = BTreeMap::new();
            loop {
                tokio::select! {
                    () = disk_daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(Duration::from_secs(10)) => {
                        let names: Vec<String> = disk_daemon
                            .vms
                            .lock()
                            .await
                            .values()
                            .filter(|v| v.info.persistent == Some(true))
                            .filter_map(|v| v.info.vm_name.clone())
                            .collect();
                        for vm_name in names {
                            let disk_path = disk_daemon
                                .config
                                .state_dir
                                .join("disks")
                                .join(format!("{vm_name}.ext4"));
                            let Ok(meta) = fs::metadata(&disk_path) else {
                                continue;
                            };
                            let sig = (meta.len(), meta.modified().ok());
                            if last_sig.get(&vm_name) == Some(&sig) {
                                continue;
                            }
                            if disk_daemon.sync_durable_disk_once(&vm_name).await.is_ok() {
                                last_sig.insert(vm_name, sig);
                            }
                        }
                    }
                }
            }
        });

        daemon.spawn_usage_exchange();
        daemon.spawn_ledger_rollup(ledger_rollup::ROUND);
        #[cfg(target_os = "macos")]
        daemon.watch_host_sleep();

        daemon.spawn_owner_watch();
        #[cfg(unix)]
        daemon.spawn_telemetry_export();

        let auto_shadow = std::env::var("FABRIC_AUTO_SHADOW_LIVE").ok();
        let core_vmm_daemon = daemon.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = core_vmm_daemon.shutdown_notify.notified() => return,
                () = tokio::time::sleep(Duration::from_secs(12)) => {}
            }
            loop {
                core_vmm_daemon
                    .maintain_core_vmm_once(auto_shadow.as_deref(), BootTime::now().as_millis())
                    .await;
                tokio::select! {
                    () = core_vmm_daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(Duration::from_secs(15)) => {}
                }
            }
        });

        tokio::spawn(crate::peer_paths::run_monitor(daemon.clone(), monitor));
        daemon.spawn_vault_watch();
        // What a daemon that crashed did not come to.
        daemon.collect_snapshots();

        let elastic_daemon = daemon.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = elastic_daemon.shutdown_notify.notified() => return,
                () = tokio::time::sleep(Duration::from_secs(15)) => {}
            }
            loop {
                elastic_daemon.reconcile_elastic_scaling_once().await;
                tokio::select! {
                    () = elastic_daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(Duration::from_secs(10)) => {}
                }
            }
        });

        Ok(daemon)
    }

    /// Resolve an unqualified VIP first, then this host, a same-fabric peer or a unique granted peer. A fabric-qualified node name resolves only within that fabric.
    pub async fn resolve_fabric_dns(&self, name: &str) -> Vec<[u8; 4]> {
        let Some((label, fabric)) = crate::net::fabric_dns_target(name) else {
            return Vec::new();
        };
        let vip = if fabric.is_none() { self.vips.owner(label).await } else { None };
        if let Some(v4) = vip.and_then(|record| record.nat46_v4.parse::<std::net::Ipv4Addr>().ok()) {
            return vec![v4.octets()];
        }
        let local = self.local_meta();
        let target_listen = if fabric.is_none_or(|id| id == self.identity.fabric_id)
            && local.node_name.eq_ignore_ascii_case(label)
        {
            Some(local.listen_addr)
        } else {
            self.fabric_dns_peer(label, fabric).await
        };
        let Some(addr_str) = target_listen else {
            return Vec::new();
        };
        let host = addr_str
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(addr_str.as_str())
            .trim_matches(['[', ']']);
        if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
            return vec![v4.octets()];
        }
        let Ok(resolved) = tokio::net::lookup_host((host, 0)).await else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for sa in resolved {
            if let std::net::IpAddr::V4(v4) = sa.ip() {
                let oct = v4.octets();
                if !out.contains(&oct) {
                    out.push(oct);
                }
            }
        }
        out
    }

    async fn fabric_dns_peer(&self, label: &str, fabric: Option<FabricId>) -> Option<String> {
        let peers = self.peers.lock().await;
        let is_member = |peer: &&PeerEntry| !self.authorized_peers.is_foreign(&peer.meta.host_id);
        let mut matching = peers.values().filter(|peer| {
            peer.meta.node_name.eq_ignore_ascii_case(label)
                && fabric.is_none_or(|id| id == self.authorized_peers.fabric_of(&peer.meta.host_id))
                && self.check_peered(peer.meta.host_id).is_ok()
        });
        if fabric.is_none() {
            let mut members = matching.clone().filter(is_member);
            if let Some(member) = members.next() {
                return members.next().is_none().then(|| member.meta.listen_addr.clone());
            }
        }
        let peer = matching.next()?;
        matching.next().is_none().then(|| peer.meta.listen_addr.clone())
    }

    /// Re-join missing bootstrap peers and discover transitive peers via `PeerFrameOp::PeerList`.
    pub async fn reconcile_peers_once(&self) {
        #[cfg(unix)]
        if let Err(e) = self.sync_ingress().await {
            eprintln!("fabricd: ingress: {e}");
        }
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
                if !already && self.is_peer_enrolled(&candidate.host_id).await {
                    let _ = self.join_peer(&candidate.listen_addr).await;
                }
            }
        }
        if let Err(e) = self.exchange_listeners().await {
            eprintln!("fabricd: listeners: {e}");
        }
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    /// The ring that holds the telemetry of this node and its guests.
    pub fn telemetry(&self) -> &OtelRingStore {
        &self.telemetry
    }

    pub(crate) fn has_tunnel(&self) -> bool {
        self.tunnel_offer.is_some()
    }

    pub fn identity(&self) -> &HostIdentityAnchor {
        &self.identity
    }

    /// The ledger `fabricd` plans against. It knows the owners bound at enrolment, and a host enrolled without one neither borrows nor lends.
    pub fn ledger(&self) -> &FabricLedger {
        &self.ledger
    }

    pub fn local_meta(&self) -> PeerMeta {
        let mut meta = PeerMeta {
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
            underlays: Some(self.paths.advertised(
                &self.identity,
                self.listen_addr.port(),
                &self.advertise_addr,
            )),
            mem_free_bytes: Some(crate::workspace::probe_mem_free_bytes()),
            psi_mem_some_avg10_bp: Some(crate::workspace::probe_psi_some_avg10_bp(
                "/proc/pressure/memory",
            )),
            psi_cpu_some_avg10_bp: Some(crate::workspace::probe_psi_some_avg10_bp(
                "/proc/pressure/cpu",
            )),
            warm_slots_ready: Some(self.warm_slots_ready.load(Ordering::Relaxed)),
            capabilities: Some(crate::capabilities::names()),
            guests: None,
            fabric_id: Some(self.identity.fabric_id),
            tunnel: self.tunnel_offer,
            storage_domain: self.host_caps.storage_domain.clone(),
            core_vmm: self.host_caps.core_vmm_profile.clone().map(Box::new),
            wifi_interfaces: Some(self.paths.wifi_interfaces()),
            site: self.host_caps.site.clone(),
            power_domain: self.host_caps.power_domain.clone(),
            asn: self.host_caps.asn.clone(),
        };
        meta.guests = Some(self.scheduler.offer(&meta));
        meta
    }

    /// Wait until shutdown is triggered via control RPC or external signal.
    pub async fn wait_shutdown(&self) {
        self.shutdown_notify.notified().await;
    }

    /// Signal clean daemon shutdown and remove `fabricd.sock`.
    pub fn shutdown(&self) {
        self.shutdown_notify.stop();
        #[cfg(unix)]
        if self.config.socket_path.exists() {
            let _ = fs::remove_file(&self.config.socket_path);
        }
    }

    /// Return current daemon status including clock source, hardware backend, and joined peers.
    pub async fn status(&self) -> FabricResult<DaemonStatusReport> {
        let peers: Vec<PeerMeta> = self
            .peers
            .lock()
            .await
            .values()
            .map(|p| p.meta.clone())
            .collect();
        let active_underlays = peers
            .iter()
            .filter_map(|peer| {
                let (tier, rtt, addr) = self.paths.active(peer)?;
                let rtt = rtt.map_or("probe".into(), |rtt| format!("{}us", rtt.as_micros()));
                Some(format!("{}:{}@{addr}({rtt})", peer.node_name, tier.as_str()))
            })
            .collect();
        let ssh_proxy_addr = self.ssh_proxy_addr.lock().await.map(|a| a.to_string());
        Ok(DaemonStatusReport {
            node_name: self.identity.node_name.clone(),
            host_id_hex: hex_encode(&self.identity.host_id.0),
            fabric_id_hex: self.identity.fabric_id.to_hex(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            clock_source: ClockSourceKind::host_default(),
            boot_time_ms: BootTime::now().as_millis(),
            persisted_gen: self.cas_persisted_gen,
            fsync_epoch: self.cas.latest_fsync_epoch().await?,
            hardware_backend: self.identity.backend,
            hardware_backed: self.identity.hardware_backed,
            listen_addr: self.advertise_addr.clone(),
            socket_path: self.config.socket_path.display().to_string(),
            peers,
            active_underlays: Some(active_underlays),
            ssh_proxy_addr,
            capabilities: Some(crate::capabilities::names()),
            next_fabric_id_hex: Some(self.next_fabric()?.to_hex()),
        })
    }

    /// Return true when `host_id` is enrolled and is not this daemon's own key.
    pub async fn is_peer_enrolled(&self, host_id: &HostId) -> bool {
        if host_id == &self.identity.host_id {
            return false;
        }
        self.authorized_peers.contains(host_id)
    }

    /// Return all enrolled peer keys sorted deterministically.
    pub async fn enrolled_peers(&self) -> Vec<HostId> {
        self.authorized_peers.all().into_iter().collect()
    }

    /// Enroll a peer key and persist `<state_dir>/authorized_peers`. Fails with `Denied` for a host whose key is revoked.
    pub async fn enroll_peer(&self, host_id: HostId) -> FabricResult<()> {
        // Held until the peer is recorded, so a revocation comes before or after this and not in between.
        let owners = self.machine_owners.lock().await;
        if owners.revoked_hosts().any(|revoked| *revoked == host_id) {
            return Err(FabricError::Denied("the key of the host is revoked".into()));
        }
        self.authorized_peers.change(|known| known.insert(host_id)).await
    }

    /// Revoke an enrolled peer key, persist `<state_dir>/authorized_peers`, and evict active state.
    pub async fn revoke_peer(&self, host_id: HostId) -> FabricResult<()> {
        self.authorized_peers.change(|known| known.remove(&host_id)).await?;
        let removed_name = {
            let mut peers = self.peers.lock().await;
            let removed = peers.remove(&host_id);
            self.paths.set_peers(peers.values());
            removed.map(|p| p.meta.node_name)
        };
        self.paths.forget(host_id);
        self.peering_grants.forget(host_id, self.grant_users())?;
        if let Some(name) = removed_name {
            self.remote_vms
                .lock()
                .await
                .retain(|_, route| route.owner_node != name);
        }
        // Neither is left out because the other failed.
        let dropped = self.swap_shards.drop_origin(host_id).await;
        self.unpublish_ports_from(host_id).await?;
        dropped
    }

    pub(crate) async fn authorize_inbound_peer_frame(
        &self,
        env: &PeerFrameEnvelope,
    ) -> FabricResult<()> {
        verify_peer_frame(env)?;
        if env.sender_host_id == self.identity.host_id {
            return Err(FabricError::Denied(
                "peer frame from local identity refused".into(),
            ));
        }
        if !self.authorized_peers.contains(&env.sender_host_id) {
            return Err(FabricError::Denied(format!(
                "peer {} is not an enrolled cluster member",
                hex_encode(&env.sender_host_id.0[..8])
            )));
        }
        Ok(())
    }

    pub(crate) async fn authorize_peer_reply(
        &self,
        reply: &PeerFrameEnvelope,
        expected_peer: Option<HostId>,
    ) -> FabricResult<()> {
        verify_peer_frame(reply)?;
        if reply.sender_host_id == self.identity.host_id {
            return Err(FabricError::Denied(
                "peer reply from local identity refused".into(),
            ));
        }
        if !self.authorized_peers.contains(&reply.sender_host_id) {
            return Err(FabricError::Denied(format!(
                "peer reply from unenrolled host {}",
                hex_encode(&reply.sender_host_id.0[..8])
            )));
        }
        if let Some(exp) = expected_peer {
            if reply.sender_host_id != exp {
                return Err(FabricError::Denied(
                    "peer reply host identity mismatch".into(),
                ));
            }
        }
        Ok(())
    }

    /// Connect to a remote peer TCP address and complete authenticated `PeerHello` exchange.
    pub async fn join_peer(&self, addr: &str) -> FabricResult<PeerMeta> {
        let hello_bytes = minicbor::to_vec(self.local_meta())
            .map_err(|e| FabricError::InvalidState(format!("encode hello: {e}")))?;
        let resp = self
            .call_peer_addr(addr, PeerFrameOp::PeerHello, hello_bytes)
            .await?;
        self.take_hello_ack(&resp, addr).await
    }

    /// Takes the metadata in the answer to a `PeerHello` that was sent to `addr`, provided that the enrolled host it describes signed it.
    pub(crate) async fn take_hello_ack(
        &self,
        resp: &PeerFrameEnvelope,
        addr: &str,
    ) -> FabricResult<PeerMeta> {
        let peer_meta: PeerMeta = minicbor::decode(&resp.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode hello ack: {e}")))?;
        if peer_meta.host_id != resp.sender_host_id || peer_meta.hw_pubkey != resp.sender_pubkey {
            return Err(FabricError::Denied("peer metadata identity mismatch".into()));
        }
        if !self.is_peer_enrolled(&peer_meta.host_id).await {
            return Err(FabricError::Denied(format!(
                "peer {} is not an enrolled cluster member",
                hex_encode(&peer_meta.host_id.0[..8])
            )));
        }
        self.add_peer(PeerEntry {
            meta: peer_meta.clone(),
            connect_addr: addr.to_string(),
        })
        .await;
        Ok(peer_meta)
    }

    pub(crate) async fn add_peer(&self, peer: PeerEntry) {
        // Before anything of the peer is taken in.
        if let Some(fabric) = peer.meta.fabric_id {
            if let Err(e) = self.authorized_peers.hear_fabric(peer.meta.host_id, fabric).await {
                eprintln!("fabricd: record the fabric of {}: {e}", peer.meta.node_name);
            }
        }
        if let Err(e) = self.authorized_peers.hear_domains(peer.meta.host_id, crate::wal_store::domains_of_peer(&peer.meta)).await {
            eprintln!("fabricd: record the fault domains of {}: {e}", peer.meta.node_name);
        }
        // What this host heard of those before it heard of their fabric.
        self.cluster_leases.lock().await.retain(|_, (lease, _)| !self.authorized_peers.is_foreign(&lease.owner_host_id));
        let mut peers = self.peers.lock().await;
        let (host, name, fabric) = (peer.meta.host_id, peer.meta.node_name.clone(), peer.meta.fabric_id);
        let known = peers.insert(host, peer).map(|known| known.meta.fabric_id);
        if let Some(fabric) = fabric.filter(|id| *id != self.identity.fabric_id && known != Some(Some(*id))) {
            eprintln!(
                "fabricd: {name} is of the fabric {} and this host of {}, so without a peering grant neither uses the other and there is no tunnel between them",
                fabric.to_hex(),
                self.identity.fabric_id.to_hex()
            );
        }
        self.paths.set_peers(peers.values());
    }

    /// The encoded manifest that lists the chunks of `data`.
    fn manifest_of(magic: [u8; 4], data: &[u8]) -> FabricResult<Vec<u8>> {
        let digest = |chunk: &[u8]| Digest32(*blake3::hash(chunk).as_bytes());
        let mut chunks: Vec<_> = data.chunks(CAS_CHUNK_BYTES).map(digest).collect();
        if chunks.is_empty() {
            chunks.push(digest(&[]));
        }
        let manifest = CasObjectManifest {
            magic,
            total_bytes: u64::try_from(data.len())
                .map_err(|_| FabricError::InvalidState("cas payload overflow".into()))?,
            payload_digest: Digest32(*blake3::hash(data).as_bytes()),
            chunks,
        };
        minicbor::to_vec(&manifest)
            .map_err(|e| FabricError::InvalidState(format!("encode cas manifest: {e}")))
    }

    /// Store `data` as chunks of [`CAS_CHUNK_BYTES`] and a manifest, in the journal or in stripes of this host and its peers. A manifest longer than one chunk is stored the same way, below a manifest of its own.
    ///
    /// Returns the digests of the manifest and of `data`, and how many peers have a part of each chunk.
    pub async fn cas_put(&self, data: &[u8]) -> FabricResult<(Digest32, Digest32, u32)> {
        let digest = |bytes: &[u8]| Digest32(*blake3::hash(bytes).as_bytes());
        let mut manifest = Self::manifest_of(MANIFEST_MAGIC, data)?;
        let mut below = Vec::new();
        while manifest.len() > CAS_CHUNK_BYTES {
            let above = Self::manifest_of(MANIFEST_INDEX_MAGIC, &manifest)?;
            below.push(std::mem::replace(&mut manifest, above));
        }
        let mut records: Vec<&[u8]> = data.chunks(CAS_CHUNK_BYTES).collect();
        records.extend(below.iter().flat_map(|part| part.chunks(CAS_CHUNK_BYTES)));
        records.push(&manifest);
        let holders = self.wal.store(&self.wal_peers(), &records).await?;
        self.cas.advance_fsync_epoch().await?;
        let holders = u32::try_from(holders)
            .map_err(|_| FabricError::InvalidState("too many holders to count".into()))?;
        Ok((digest(&manifest), digest(data), holders))
    }

    pub(crate) async fn push_chunk_to_addr(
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
        match self.chunk_here(digest).await {
            Err(FabricError::NotFound(_) | FabricError::Transport(_)) => {}
            found_or_corrupt => return found_or_corrupt,
        }

        let peers_snapshot: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        let req_bytes = minicbor::to_vec(digest)
            .map_err(|e| FabricError::InvalidState(format!("encode CasGetChunk: {e}")))?;
        // Asked twice, because a chunk can move from the journal of a peer that comes later into a stripe that one before it knows.
        for peer in peers_snapshot.iter().chain(&peers_snapshot) {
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
                // The bytes are verified, so a failure to keep a copy of them does not fail the read.
                let _ = self.cas.put_chunk(&resp.payload).await;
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
        Ok(self.read_cas_object(digest).await?.payload)
    }

    /// Read the object whose manifest, or only chunk, is `digest`, taking what is missing here from connected peers.
    async fn read_cas_object(&self, digest: Digest32) -> FabricResult<CasObject> {
        let mut object = CasObject {
            payload: self.fetch_verified_chunk(digest).await?,
            chunks: vec![digest],
        };
        // Ends because a manifest names its chunks by hash, so no manifest can be below itself.
        while let Ok(manifest) = minicbor::decode::<CasObjectManifest>(&object.payload) {
            if manifest.magic != MANIFEST_MAGIC && manifest.magic != MANIFEST_INDEX_MAGIC {
                break;
            }
            let mut assembled = Vec::new();
            for chunk in &manifest.chunks {
                assembled.extend_from_slice(&self.fetch_verified_chunk(*chunk).await?);
            }
            if *blake3::hash(&assembled).as_bytes() != manifest.payload_digest.0 {
                return Err(FabricError::Denied(
                    "assembled CAS object failed BLAKE3 payload_digest check".into(),
                ));
            }
            object.payload = assembled;
            object.chunks.extend(manifest.chunks);
            if manifest.magic == MANIFEST_MAGIC {
                break;
            }
        }
        Ok(object)
    }

    /// Give `peer` every chunk of the object `digest` that it lacks.
    pub(crate) async fn replicate_object_to_peer(
        &self,
        peer: &PeerEntry,
        digest: Digest32,
    ) -> FabricResult<()> {
        let object = self.read_cas_object(digest).await?;
        self.replicate_chunks_batched_to_peer(peer, &object.chunks)
            .await?;
        Ok(())
    }

    /// Whether `target` is the name of this node or the start of its id. A name counts before an id, because the id of any node can start with the name of another.
    pub(crate) async fn is_this_node(&self, target: &str) -> bool {
        target == self.identity.node_name
            || hex_encode(&self.identity.host_id.0).starts_with(target)
                && !self.peers.lock().await.values().any(|peer| peer.meta.node_name == target)
    }

    /// The peer whose name is `target` or whose id starts with it, with the same preference as [`Self::is_this_node`]. The name of this node is no peer. Of two peers with one name, a host of this fabric counts before one of another, because nothing keeps another fabric from using the name too.
    pub(crate) async fn resolve_target_peer(&self, target: &str) -> FabricResult<PeerEntry> {
        let peers = self.peers.lock().await;
        let named = peers
            .values()
            .filter(|peer| peer.meta.node_name == target)
            .min_by_key(|peer| self.authorized_peers.is_foreign(&peer.meta.host_id));
        let with_id = || {
            peers.values().find(|peer| {
                target != self.identity.node_name
                    && hex_encode(&peer.meta.host_id.0).starts_with(target)
            })
        };
        named
            .or_else(with_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("unknown peer target '{target}'")))
    }

    /// Run a command that names no microVM in the process sandbox of this host, on its GPU if it asks for one.
    ///
    /// Fails with `Unsupported`, and has not started it, if the command has process state or an id, which only a guest agent applies, if it belongs in the root filesystem of a microVM, which this host itself does not have, or if [`Self::run_in_sandbox`] refuses it.
    pub(crate) async fn run_exec_on_host(&self, req: &ExecRunPayload) -> FabricResult<RemoteExecOutcome> {
        if req.needs_process_support() {
            return Err(outside_guest(&self.identity.node_name));
        }
        let gpu = req.gpu_native.as_deref().map(|backend| GpuRequest {
            backend,
            attestation: req.attestation.as_ref(),
        });
        if let (Some(vm_name), None) = (&req.source_vm_name, gpu) {
            return Err(FabricError::Unsupported(format!(
                "{} has no warm microVM with the root filesystem of '{vm_name}', and the host itself has other files",
                self.identity.node_name
            )));
        }
        let asked = Duration::from_secs(req.timeout_secs.max(1));
        let outcome = self
            .run_in_sandbox(HostCommand {
                argv: &req.command,
                env: req.env.as_deref().unwrap_or_default(),
                cwd: req.cwd.as_deref(),
                stdin: req.stdin.as_deref().unwrap_or_default(),
                timeout: if gpu.is_some() { asked } else { asked.min(MAX_COMMAND_TIME) },
                workspace: req.workspace_manifest.as_ref(),
                binary: None,
                gpu,
            })
            .await?;
        Ok(RemoteExecOutcome {
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            executed_on_host_id: self.identity.host_id,
            executed_on_node: self.identity.node_name.clone(),
            updated_workspace: outcome.updated_workspace,
            executed_in_peer_vm: Some(false),
            rootfs_digest_hex: None,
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
        let request = ExecRunPayload {
            command,
            timeout_secs,
            workspace_manifest,
            source_vm_name: None,
            rootfs_digest: None,
            rootfs_epoch: None,
            env: None,
            cwd: None,
            gpu_native: None,
            exec_id: None,
            process: None,
            stdin: None,
            attestation: None,
        };
        let peer = match target_peer {
            Some(target) if !self.is_this_node(&target).await => {
                self.resolve_target_peer(&target).await?
            }
            _ => return self.run_exec_on_host(&request).await,
        };
        let payload = minicbor::to_vec(&request)
            .map_err(|e| FabricError::InvalidState(format!("encode ExecRun: {e}")))?;
        let resp = self
            .call_peer_addr(&peer.connect_addr, PeerFrameOp::ExecRun, payload)
            .await?;
        minicbor::decode(&resp.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode ExecResult: {e}")))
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

    pub(crate) async fn call_peer_addr(
        &self,
        addr: &str,
        op: PeerFrameOp,
        payload: Vec<u8>,
    ) -> FabricResult<PeerFrameEnvelope> {
        let matched = self
            .peers
            .lock()
            .await
            .values()
            .find(|p| p.connect_addr == addr || p.meta.listen_addr == addr)
            .cloned();
        if let Some(peer) = matched {
            return self.call_peer_entry(&peer, op, payload).await;
        }
        self.call_peer_addr_raw(addr, op, qos::class_of(op), payload, None).await
    }

    pub(crate) async fn serve_peer_stream(&self, mut stream: PeerStream) -> FabricResult<()> {
        loop {
            let raw = match tokio::time::timeout(
                Duration::from_secs(15),
                read_framed_bytes(&mut stream),
            )
            .await
            {
                Ok(Ok(r)) => r,
                _ => return Ok(()),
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
            let allowed = self.authorize_inbound_peer_frame(&env).await;
            if let Err(e) = allowed.and_then(|()| check_sender(&stream, env.sender_host_id)) {
                let err_env = sign_peer_frame(
                    &self.identity,
                    req_id,
                    PeerFrameOp::Error,
                    e.to_string().into_bytes(),
                );
                if let Ok(bytes) = minicbor::to_vec(&err_env) {
                    let _ = write_framed_bytes(&mut stream, &bytes).await;
                }
                return Ok(());
            }
            #[cfg(unix)]
            {
                if matches!(
                    env.op,
                    PeerFrameOp::VmShellRemote
                        | PeerFrameOp::VmShellProcessRemote
                        | PeerFrameOp::VmShellRootRemote
                        | PeerFrameOp::VmShellPidNamespaceRemote
                        | PeerFrameOp::VmShellJoinPidNamespaceRemote
                ) {
                    let _ = self.serve_remote_vm_shell_upgrade(stream, env).await;
                    return Ok(());
                }
                if env.op == PeerFrameOp::PeerTcpTunnel {
                    let _ = self.serve_remote_tcp_tunnel_upgrade(stream, env).await;
                    return Ok(());
                }
                if env.op == PeerFrameOp::VmTcpProxy {
                    let _ = self.serve_remote_vm_tcp_proxy_upgrade(stream, env).await;
                    return Ok(());
                }
                if env.op == PeerFrameOp::CoreVmmNetBridge {
                    let _ = self.serve_remote_core_vmm_net_bridge(stream, env).await;
                    return Ok(());
                }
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

    pub(crate) async fn handle_peer_envelope(
        &self,
        env: PeerFrameEnvelope,
    ) -> FabricResult<(PeerFrameOp, Vec<u8>)> {
        self.authorize_inbound_peer_frame(&env).await?;
        self.check_crosses(env.op, env.sender_host_id)?;
        if matches!(
            env.op,
            PeerFrameOp::VmBootRemote
                | PeerFrameOp::ExecRun
                | PeerFrameOp::ExecRunProcess
                | PeerFrameOp::ExecRunProcessInput
                | PeerFrameOp::ExecBinaryRemote
                | PeerFrameOp::ExecBinaryProcessRemote
                | PeerFrameOp::GpuDispatchRemote
        ) {
            self.refuse_overdue_consumer(env.sender_host_id)?;
        }
        match env.op {
            PeerFrameOp::PeerHello => {
                let remote: PeerMeta = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode PeerHello: {e}")))?;
                if remote.host_id != env.sender_host_id || remote.hw_pubkey != env.sender_pubkey {
                    return Err(FabricError::Denied("PeerHello identity mismatch".into()));
                }
                if !self.is_peer_enrolled(&remote.host_id).await {
                    return Err(FabricError::Denied(format!(
                        "peer {} is not an enrolled cluster member",
                        hex_encode(&remote.host_id.0[..8])
                    )));
                }
                let connect_addr = remote.listen_addr.clone();
                self.add_peer(PeerEntry {
                    meta: remote,
                    connect_addr,
                })
                .await;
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
                self.cas.put_chunk(&put.data).await?;
                self.cas.advance_fsync_epoch().await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::CasGetChunk => {
                let digest: Digest32 = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode CasGetChunk: {e}")))?;
                let data = self.chunk_here(digest).await?;
                Ok((PeerFrameOp::CasGetChunk, data))
            }
            PeerFrameOp::VaultKey => {
                Ok((PeerFrameOp::VaultKey, self.offer_vault_key(env.sender_host_id)?))
            }
            PeerFrameOp::VaultStore => {
                self.take_vault_change(env.sender_host_id, &env.payload).await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::VaultShare => {
                Ok((PeerFrameOp::VaultShare, self.give_share(env.sender_host_id, &env.payload)?))
            }
            PeerFrameOp::SessionShare => {
                Ok((PeerFrameOp::SessionShare, self.serve_session_share(env.sender_host_id, &env.payload)?))
            }
            PeerFrameOp::TunnelKey => {
                Ok((PeerFrameOp::TunnelKey, self.take_tunnel_key(env.sender_host_id, &env.payload).await?))
            }
            PeerFrameOp::TunnelKeyWanted => {
                self.renew_tunnel_key(env.sender_host_id).await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::PeeringOffer => {
                self.take_peering_offer(env.sender_host_id, &env.payload).await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::PeeringAccept => {
                self.take_accepted_peering(env.sender_host_id, &env.payload)?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::ListenerSync => {
                Ok((PeerFrameOp::ListenerSync, self.sync_listeners(env.sender_host_id, &env.payload).await?))
            }
            PeerFrameOp::VaultReshare => {
                let answer = self.answer_reshare_step(env.sender_host_id, &env.payload).await?;
                Ok((PeerFrameOp::VaultReshare, answer))
            }
            op @ (PeerFrameOp::ExecRun
            | PeerFrameOp::ExecRunProcess
            | PeerFrameOp::ExecRunProcessInput) => {
                let req: ExecRunPayload = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode {op:?}: {e}")))?;
                let of_member = match &req.source_vm_name {
                    Some(vm) => self.check_member(env.sender_host_id, &format!("the root filesystem of '{vm}'")),
                    None => Ok(()),
                };
                let allowed = of_member.map_err(|e| FabricError::Unsupported(e.to_string()));
                let outcome = match allowed.and_then(|()| self.refuse_work_if_closed()) {
                    Err(refusal) => Err(refusal),
                    Ok(()) if req.gpu_native.is_some() => self.run_exec_on_host(&req).await,
                    Ok(()) => self.execute_in_rootfs_matched_warm_peer_vm(&req).await,
                };
                crate::offload::answer_to_peer(op, PeerFrameOp::ExecResult, outcome)
            }
            PeerFrameOp::WorkspaceSyncPush => {
                let req: WorkspaceSyncPushReq = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode WorkspaceSyncPush: {e}"))
                })?;
                let total = self.take_workspace_push(req).await?;
                let bytes = minicbor::to_vec(total)
                    .map_err(|e| FabricError::InvalidState(format!("encode sync count: {e}")))?;
                Ok((PeerFrameOp::WorkspaceSyncPush, bytes))
            }
            PeerFrameOp::GpuDispatchRemote => {
                self.refuse_work_if_closed()?;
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
            op @ (PeerFrameOp::ExecBinaryRemote | PeerFrameOp::ExecBinaryProcessRemote) => {
                let req: ExecBinaryPayload = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode {op:?}: {e}")))?;
                let outcome = match self.refuse_work_if_closed() {
                    Err(refusal) => Err(refusal),
                    Ok(()) => self.execute_in_warm_x86_peer_vm(&req).await,
                };
                crate::offload::answer_to_peer(op, op, outcome)
            }
            PeerFrameOp::RootfsBlockHashes => {
                let req: RootfsHashesReq = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode RootfsBlockHashes: {e}"))
                })?;
                let (total_size, block_hashes) = self
                    .local_rootfs_block_hashes(&req.vm_name, req.init_if_missing)
                    .await?;
                let bytes = minicbor::to_vec(RootfsHashesResp {
                    total_size,
                    block_hashes,
                })
                .map_err(|e| FabricError::InvalidState(format!("encode RootfsHashesResp: {e}")))?;
                Ok((PeerFrameOp::RootfsBlockHashes, bytes))
            }
            PeerFrameOp::RootfsWriteBlocks => {
                let req: RootfsWriteBlocksReq = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode RootfsWriteBlocks: {e}"))
                })?;
                self.local_rootfs_write_blocks(&req.vm_name, req.total_size, &req.blocks)?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::RootfsReadBlocks => {
                let req: RootfsReadBlocksReq = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode RootfsReadBlocks: {e}"))
                })?;
                let (total_size, blocks) = self.local_rootfs_read_blocks(&req.vm_name, &req.indices)?;
                let bytes = minicbor::to_vec(RootfsReadBlocksResp { total_size, blocks })
                    .map_err(|e| {
                        FabricError::InvalidState(format!("encode RootfsReadBlocksResp: {e}"))
                    })?;
                Ok((PeerFrameOp::RootfsReadBlocks, bytes))
            }
            PeerFrameOp::VmBootRemote => {
                let req: RemoteVmBootReq = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmBootRemote: {e}")))?;
                let unmodified = req.unmodified.unwrap_or(false);
                let kernel = req
                    .kernel_path
                    .or_else(|| self.host_caps.default_kernel.clone())
                    .ok_or_else(|| {
                        FabricError::NotFound(format!(
                            "no default kernel configured on {}",
                            self.identity.node_name
                        ))
                    })?;
                let initrd = if unmodified {
                    None
                } else {
                    req.initrd_path
                        .or_else(|| self.host_caps.default_initrd.clone())
                };
                let persistent = req.persistent.unwrap_or(false);
                let artefact = BootArtefact {
                    kernel: kernel.clone(),
                    initrd: initrd.clone(),
                    rootfs_image: req.rootfs_image.clone(),
                    persistent,
                };
                let boot = self.vm_boot_interactive(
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
                    persistent,
                    unmodified,
                    req.enable_gpu.unwrap_or(false),
                    None,
                );
                self.require_counter_signer(env.sender_host_id).await?;
                let info = self.boot_metered(env.sender_host_id, artefact, boot).await?;
                let bytes = minicbor::to_vec(&info)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmInfo: {e}")))?;
                Ok((PeerFrameOp::VmBootRemote, bytes))
            }
            PeerFrameOp::UsageReceiptCounterSign => {
                let req = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode UsageReceiptCounterSign: {e}"))
                })?;
                let signed = self.counter_sign_usage(env.sender_host_id, req).await?;
                let bytes = minicbor::to_vec(&signed).map_err(|e| {
                    FabricError::InvalidState(format!("encode a counter-signed receipt: {e}"))
                })?;
                Ok((PeerFrameOp::UsageReceiptCounterSign, bytes))
            }
            PeerFrameOp::LedgerCheckpoint => {
                let call = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode LedgerCheckpoint: {e}")))?;
                let answer = self.answer_checkpoint(env.sender_host_id, call).await?;
                let bytes = minicbor::to_vec(&answer)
                    .map_err(|e| FabricError::InvalidState(format!("encode a checkpoint answer: {e}")))?;
                Ok((PeerFrameOp::LedgerCheckpoint, bytes))
            }
            PeerFrameOp::VmListRemote => {
                let running: Vec<DaemonVmInfo> = self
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
                let mut list = Vec::new();
                for info in running {
                    if self.check_tenant(env.sender_host_id, &info.vm_id_hex).await.is_ok() {
                        list.push(info);
                    }
                }
                let bytes = minicbor::to_vec(&list)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmList: {e}")))?;
                Ok((PeerFrameOp::VmListRemote, bytes))
            }
            PeerFrameOp::VmPingRemote => {
                let vm_id_hex: String = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmPingRemote: {e}")))?;
                self.check_tenant(env.sender_host_id, &vm_id_hex).await?;
                let res = self.vm_ping_local(&vm_id_hex).await?;
                let bytes = minicbor::to_vec(&res)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmPing resp: {e}")))?;
                Ok((PeerFrameOp::VmPingRemote, bytes))
            }
            op @ (PeerFrameOp::VmExecRemote
            | PeerFrameOp::VmExecProcessRemote
            | PeerFrameOp::VmExecRootRemote
            | PeerFrameOp::VmExecPidNamespaceRemote
            | PeerFrameOp::VmExecJoinPidNamespaceRemote) => {
                let req: RemoteVmExecReq = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode {op:?}: {e}")))?;
                self.check_tenant(env.sender_host_id, &req.vm_id_hex).await?;
                let command = VmCommand {
                    argv: req.argv,
                    cwd: req.cwd,
                    env: req.env,
                    exec_id: req.exec_id,
                    process: req.process,
                    root: req.root,
                    pid_namespace: req.pid_namespace == Some(true),
                    join_pid_namespace: req.join_pid_namespace,
                };
                let res = self.vm_exec_local(&req.vm_id_hex, command, req.stdin).await?;
                let bytes = minicbor::to_vec(&res)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmExec resp: {e}")))?;
                Ok((op, bytes))
            }
            PeerFrameOp::VmSignalRemote => {
                let req: RemoteVmSignalReq = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmSignalRemote: {e}")))?;
                self.check_tenant(env.sender_host_id, &req.vm_id_hex).await?;
                self.vm_signal_local(&req.vm_id_hex, req.exec_id, req.signal, req.all)
                    .await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::StackMember => {
                let req: StackMemberReq = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode StackMember: {e}")))?;
                let answer = self.stack_member_for(env.sender_host_id, &req).await?;
                let bytes = minicbor::to_vec(&answer)
                    .map_err(|e| FabricError::InvalidState(format!("encode StackMember: {e}")))?;
                Ok((PeerFrameOp::Ack, bytes))
            }
            PeerFrameOp::VmDormantRemote => {
                let vm_id_hex: String = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmDormantRemote: {e}")))?;
                self.check_tenant(env.sender_host_id, &vm_id_hex).await?;
                self.vm_dormant_local(&vm_id_hex).await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::SessionWake => {
                let asked: ClusterVmLease = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode SessionWake: {e}")))?;
                let lease = self.wake_for_peer(env.sender_host_id, asked).await?;
                let bytes = minicbor::to_vec(&lease)
                    .map_err(|e| FabricError::InvalidState(format!("encode SessionWake: {e}")))?;
                Ok((PeerFrameOp::SessionWake, bytes))
            }
            PeerFrameOp::VmStopRemote => {
                let vm_id_hex: String = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmStopRemote: {e}")))?;
                self.check_tenant(env.sender_host_id, &vm_id_hex).await?;
                self.vm_stop_local(&vm_id_hex).await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::VmMigrateRemote => {
                let req: RemoteVmMigrateReq = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmMigrateRemote: {e}")))?;
                self.check_tenant(env.sender_host_id, &req.vm_id_hex).await?;
                let vm_id_hex = self
                    .resolve_local_vm_id(&req.vm_id_hex)
                    .await
                    .ok_or_else(|| FabricError::NotFound(format!("vm {} not found", req.vm_id_hex)))?;
                let _hold = self.hold_vm_for_move(&vm_id_hex).await?;
                let res = self
                    .vm_migrate_local_live(&vm_id_hex, &req.target_peer)
                    .await?;
                let bytes = minicbor::to_vec(&res).map_err(|e| {
                    FabricError::InvalidState(format!("encode VmMigrateRemote resp: {e}"))
                })?;
                Ok((PeerFrameOp::VmMigrateRemote, bytes))
            }
            PeerFrameOp::WorkspacePackRemote => {
                let vm_id_hex: String = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode WorkspacePackRemote: {e}"))
                })?;
                self.check_tenant(env.sender_host_id, &vm_id_hex).await?;
                let manifest = self.pack_workspace_to_boot(&vm_id_hex).await?;
                let bytes = minicbor::to_vec(&manifest).map_err(|e| {
                    FabricError::InvalidState(format!("encode WorkspaceBundleManifest: {e}"))
                })?;
                Ok((PeerFrameOp::WorkspacePackRemote, bytes))
            }
            PeerFrameOp::WorkspaceHydrateRemote => {
                let req: WorkspaceHydrateReq = minicbor::decode(&env.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode WorkspaceHydrateRemote: {e}"))
                })?;
                self.check_tenant(env.sender_host_id, &req.vm_id_hex).await?;
                let count = self
                    .hydrate_local_workspace(&req.vm_id_hex, &req.manifest)
                    .await?;
                let bytes = minicbor::to_vec(count)
                    .map_err(|e| FabricError::InvalidState(format!("encode hydrate count: {e}")))?;
                Ok((PeerFrameOp::WorkspaceHydrateRemote, bytes))
            }
            PeerFrameOp::GangMember => {
                let call = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode GangCall: {e}")))?;
                self.take_gang_step(env.sender_host_id, call).await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::DeviceAttach => {
                self.refuse_work_if_closed()?;
                self.handle_device_attach(env.sender_host_id, &env.payload).await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::ShadowWorkspace => {
                self.receive_shadow_workspace(env.sender_host_id, &env.payload).await?;
                Ok((PeerFrameOp::Ack, Vec::new()))
            }
            PeerFrameOp::GpuSession => {
                self.refuse_work_if_closed()?;
                self.handle_gpu_session(env.sender_host_id, &env.payload).await
            }
            PeerFrameOp::ReadRecords => {
                let req = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode ReadRecords: {e}")))?;
                let records = self.records_for(env.sender_host_id, req).await?;
                let bytes = minicbor::to_vec(&records)
                    .map_err(|e| FabricError::InvalidState(format!("encode records: {e}")))?;
                Ok((PeerFrameOp::ReadRecords, bytes))
            }
            PeerFrameOp::WalStore | PeerFrameOp::WalStoreBackground => {
                self.handle_wal_peer_op(env.sender_host_id, env.op, &env.payload)
            }
            other => {
                if let Some(res) = self
                    .handle_m16_peer_op(env.sender_host_id, other, &env.payload)
                    .await
                {
                    res
                } else if let Some(res) = self.handle_m17_peer_op(other, &env.payload).await {
                    res
                } else if let Some(res) = self
                    .handle_swap_peer_op(env.sender_host_id, other, &env.payload)
                    .await
                {
                    res
                } else if let Some(res) = self
                    .handle_m20_peer_op(env.sender_host_id, other, &env.payload)
                    .await
                {
                    res
                } else if let Some(res) = self
                    .handle_m21_peer_op(env.sender_host_id, other, &env.payload)
                    .await
                {
                    res
                } else {
                    Err(FabricError::Unsupported(format!(
                        "unsupported inbound peer frame op {other:?}"
                    )))
                }
            }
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
                env,
                exec_id,
                process,
                root,
                pid_namespace,
                join_pid_namespace,
            } = req
            {
                let command = VmCommand {
                    argv,
                    cwd,
                    env: env.unwrap_or_default(),
                    exec_id,
                    process,
                    root,
                    pid_namespace: pid_namespace == Some(true),
                    join_pid_namespace,
                };
                let _ = self
                    .serve_vm_shell_upgrade(stream, &vm_id_hex, command, VmTerminal { tty, rows, cols })
                    .await;
                return Ok(());
            }
            if let DaemonControlReq::VmTcpProxy { vm_id_hex, port } = req {
                let _ = self
                    .serve_control_vm_tcp_proxy_upgrade(stream, &vm_id_hex, port)
                    .await;
                return Ok(());
            }
            let span = crate::telemetry::control_span(&req);
            let resp = self.handle_control_req(req).await;
            if let Some(span) = span {
                crate::telemetry::end_control_span(span, &resp);
            }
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
            DaemonControlReq::Status => match self.status().await {
                Ok(report) => DaemonControlResp::Status(report),
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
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
                Ok(meta) => DaemonControlResp::Joined(Box::new(meta)),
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
                let running = self.vm_list_fleet().await;
                DaemonControlResp::VmList(self.with_dormant(running).await)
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
            DaemonControlReq::StackMember(req) => match self.stack_member(&req).await {
                Ok(answer) => DaemonControlResp::StackMember(answer),
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmDormant { vm_id_hex } => acknowledge(self.vm_dormant(&vm_id_hex).await),
            DaemonControlReq::GangReserve(request) => {
                answer_with(self.reserve_gang(&request).await, DaemonControlResp::GangReserved)
            }
            DaemonControlReq::GangRelease { gang_id } => acknowledge(self.release_gang(gang_id).await),
            DaemonControlReq::PutWorkloadGroups(groups) => acknowledge(self.put_workload_groups(groups).await),
            DaemonControlReq::WorkloadGroups => DaemonControlResp::WorkloadGroups(self.workload_groups().await),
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
                unmodified,
                enable_gpu,
                network_namespace,
            } => {
                let boot = self.vm_boot_interactive(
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
                    unmodified.unwrap_or(false),
                    enable_gpu.unwrap_or(false),
                    network_namespace.map(PathBuf::from),
                );
                answer_with(self.boot_for(self.identity.host_id, boot).await, DaemonControlResp::VmInfo)
            }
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
                unmodified,
                enable_gpu,
                runtime_id,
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
                    unmodified.unwrap_or(false),
                    enable_gpu.unwrap_or(false),
                    runtime_id,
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
            DaemonControlReq::VmDiskSync { vm_id_hex } => {
                let vm_name = self
                    .vms
                    .lock()
                    .await
                    .values()
                    .find(|v| {
                        v.info.vm_id_hex == vm_id_hex
                            || v.info.vm_name.as_deref() == Some(vm_id_hex.as_str())
                    })
                    .and_then(|v| v.info.vm_name.clone())
                    .unwrap_or_else(|| vm_id_hex.clone());
                match self.sync_durable_disk_once(&vm_name).await {
                    Ok((root, blocks_synced, epoch)) => DaemonControlResp::VmDiskSynced {
                        vm_name,
                        disk_root_hex: hex_encode(&root.0),
                        blocks_synced,
                        epoch,
                    },
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonControlReq::VmTcpProxy { .. } => DaemonControlResp::Error {
                message: "VmTcpProxy must be handled as a streaming upgrade".into(),
            },
            DaemonControlReq::VmSizing { vm_name, apply } => {
                match self.vm_sizing_compute_and_apply(&vm_name, apply).await {
                    Ok(s) => DaemonControlResp::VmSizing(s),
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonControlReq::VmShadowEnable {
                vm_name,
                shadow_peer,
                epoch_ms,
                writable_layer2,
                bmc_pdu_fence,
            } => match self
                .vm_shadow_enable(&vm_name, &shadow_peer, epoch_ms, writable_layer2, bmc_pdu_fence)
                .await
            {
                Ok(s) => DaemonControlResp::VmShadowStatus(vec![s]),
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmShadowStatus { vm_name } => {
                let list = self.vm_shadow_status(vm_name.as_deref()).await;
                DaemonControlResp::VmShadowStatus(list)
            }
            DaemonControlReq::VmShadowPromote { vm_name } => {
                match self.promote_shadow_by_vote(&vm_name, None).await {
                    Ok(s) => DaemonControlResp::VmShadowStatus(vec![s]),
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonControlReq::VmTestLevel0Paging {
                vm_id_hex,
                offset_bytes,
            } => match self.vm_test_level0_paging(&vm_id_hex, offset_bytes).await {
                Ok((evicted, fault_ins, roundtrip_ok, detail)) => {
                    DaemonControlResp::VmLevel0Paging {
                        evicted,
                        fault_ins,
                        roundtrip_ok,
                        detail,
                    }
                }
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
                exec_id,
                process,
                root,
                pid_namespace,
                join_pid_namespace,
            } => {
                let command = VmCommand {
                    argv,
                    cwd,
                    env,
                    exec_id,
                    process,
                    root,
                    pid_namespace: pid_namespace == Some(true),
                    join_pid_namespace,
                };
                match self.vm_exec(&vm_id_hex, command, stdin).await {
                    Ok((exit_code, stdout, stderr)) => DaemonControlResp::GuestExec {
                        exit_code,
                        stdout,
                        stderr,
                    },
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonControlReq::VmSignal {
                vm_id_hex,
                exec_id,
                signal,
                all,
            } => match self.vm_signal(&vm_id_hex, exec_id, signal, all).await {
                Ok(()) => DaemonControlResp::Ack,
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::VmReplaceSecrets { vm_id_hex, secrets } => {
                acknowledge(self.vm_replace_secrets(&vm_id_hex, secrets).await)
            }
            DaemonControlReq::VmAttachBind { vm_id_hex, source, target, read_only, root } => {
                let bind = BindRequest { source: source.into(), target, read_only, root };
                acknowledge(self.vm_attach_bind(&vm_id_hex, bind).await)
            }
            DaemonControlReq::VmDetachBind { vm_id_hex, target, root } => {
                acknowledge(self.vm_detach_bind(&vm_id_hex, &target, root.as_deref()).await)
            }
            DaemonControlReq::VmShell { .. } => DaemonControlResp::Error {
                message: "VmShell must be handled as a streaming upgrade".into(),
            },
            DaemonControlReq::RoamingUntether {
                session_id,
                hydration_dir,
                offline_retention_ttl_ms,
            } => match self
                .daemon_roaming_untether(&session_id, hydration_dir.as_deref(), offline_retention_ttl_ms)
                .await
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
            } => match self
                .daemon_roaming_tether(
                    &session_id,
                    &target_fabric_id_hex,
                    hydration_dir.as_deref(),
                    explicit_approval,
                )
                .await
            {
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
            DaemonControlReq::EnrollPeer { host_id_hex, owner, signed, fabric } => {
                let joined = match fabric {
                    Some(fabric) => self.join_fabric(fabric).await,
                    None => Ok(()),
                };
                let host = joined.and_then(|()| parse_host_id_hex(&host_id_hex));
                let enrolled = match (host, owner, signed) {
                    (Ok(host), Some(owner), Some(signed)) => self.enroll_owned_host(host, owner, signed).await,
                    (Ok(host), None, None) => self.enroll_peer(host).await,
                    (Ok(_), Some(_), None) => Err(FabricError::Denied(
                        "an owner needs the proof of the host and the certificate of the owner".into(),
                    )),
                    (Ok(_), None, Some(_)) => {
                        Err(FabricError::InvalidState("a signed ownership needs the owner that it is for".into()))
                    }
                    (Err(e), ..) => Err(e),
                };
                match enrolled {
                    Ok(()) => DaemonControlResp::EnrolledPeers(
                        self.enrolled_peers()
                            .await
                            .into_iter()
                            .map(|h| hex_encode(&h.0))
                            .collect(),
                    ),
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonControlReq::RegisterPrincipal { principal, device_keys } => {
                match self.register_principal(principal, device_keys).await {
                    Ok(()) => DaemonControlResp::Ack,
                    Err(e) => DaemonControlResp::Error { message: e.to_string() },
                }
            }
            DaemonControlReq::IssueEnrolmentChallenge { host_id } => {
                let issued = match self.found_fabric().await {
                    Ok(fabric) => self.issue_enrolment_challenge(host_id).map(|challenge| (challenge, fabric)),
                    Err(e) => Err(e),
                };
                match issued {
                    Ok((challenge, fabric)) => {
                        DaemonControlResp::EnrolmentChallenge { challenge, fabric: Some(fabric) }
                    }
                    Err(e) => DaemonControlResp::Error { message: e.to_string() },
                }
            }
            DaemonControlReq::ProveEnrolment { owner, challenge, fabric } => {
                let joined = match fabric {
                    Some(fabric) => self.join_fabric(fabric).await,
                    None => Ok(()),
                };
                let proved = match joined {
                    // Hosts of different fabrics enrol each other too, for all that needs no peering grant and to agree on one. `next_fabric_id_hex` in the status tells the operator that this host stays.
                    Ok(()) | Err(FabricError::Denied(_)) => self.prove_enrolment(owner, challenge),
                    Err(e) => Err(e),
                };
                match proved {
                    Ok(proof) => DaemonControlResp::EnrolmentProof(proof),
                    Err(e) => DaemonControlResp::Error { message: e.to_string() },
                }
            }
            DaemonControlReq::TransferMachine { certificate, delegations } => {
                acknowledge(self.transfer_machine(certificate, &delegations).await)
            }
            DaemonControlReq::RevokeMachine { revocation, delegations } => {
                acknowledge(self.revoke_machine(revocation, &delegations).await)
            }
            DaemonControlReq::MachineCertificate { host_id } => match self.machine_certificate(host_id).await {
                Ok(certificate) => DaemonControlResp::MachineCertificate(certificate),
                Err(e) => DaemonControlResp::Error { message: e.to_string() },
            },
            DaemonControlReq::SetMachineBudget { budget, delegations } => {
                acknowledge(self.set_machine_budget(budget, &delegations).await)
            }
            DaemonControlReq::SetMachinePools { pools, delegations } => {
                acknowledge(self.set_machine_pools(pools, &delegations).await)
            }
            DaemonControlReq::ReplacePrincipalKeyset { keyset } => {
                acknowledge(self.replace_principal_keyset(&keyset).await)
            }
            DaemonControlReq::MachinePolicy { host_id } => {
                DaemonControlResp::MachinePolicy(self.machine_policy(host_id).await)
            }
            DaemonControlReq::PrincipalKeyset { principal } => match self.principal_keyset(&principal).await {
                Ok(keyset) => DaemonControlResp::PrincipalKeyset(keyset),
                Err(e) => DaemonControlResp::Error { message: e.to_string() },
            },
            DaemonControlReq::GrantRead { reader, grant, held } => {
                answer_with(self.grant_read(&reader, grant, held).await, DaemonControlResp::ReadGrant)
            }
            DaemonControlReq::ReadRecords { host, chain, query } => {
                answer_with(self.read_records(&host, chain, query).await, DaemonControlResp::Records)
            }
            DaemonControlReq::AdoptAgent { name, socket } => acknowledge(self.adopt_agent(name, socket)),
            DaemonControlReq::ExportTelemetry { route: Some(route), link, quota_reserve_bytes } => {
                acknowledge(self.export_telemetry_to(route, link, quota_reserve_bytes).await)
            }
            DaemonControlReq::ExportTelemetry { route: None, .. } => {
                acknowledge(self.end_telemetry_export().await)
            }
            DaemonControlReq::TelemetryExport => {
                answer_with(self.telemetry_export_status().await, DaemonControlResp::TelemetryExport)
            }
            DaemonControlReq::ReportUplinkQuota(quota) => {
                self.report_uplink_quota(quota);
                DaemonControlResp::Ack
            }
            #[cfg(unix)]
            DaemonControlReq::VmCaptureTemplate { vm } => {
                answer_with(self.capture_template(&vm).await, |node| DaemonControlResp::VmTemplate {
                    template: node.checkpoint_id,
                    cas_root: node.cas_root,
                })
            }
            #[cfg(unix)]
            DaemonControlReq::VmRetireTemplate { template } => acknowledge(self.retire_template(template).await),
            #[cfg(unix)]
            DaemonControlReq::VmScaleFrom { template, vm_name } => {
                answer_with(self.scale_from(template, vm_name).await, DaemonControlResp::VmInfo)
            }
            #[cfg(not(unix))]
            DaemonControlReq::VmCaptureTemplate { .. }
            | DaemonControlReq::VmRetireTemplate { .. }
            | DaemonControlReq::VmScaleFrom { .. } => {
                DaemonControlResp::Error { message: "only core.kvm and core.vmm have templates, and neither runs on this system".into() }
            }
            DaemonControlReq::OfferPeering { peer, vm_name, valid_ms } => {
                let offered = self.offer_peering(&peer, vm_name, valid_ms).await;
                answer_with(offered.map(|grant| vec![grant]), DaemonControlResp::PeeringGrants)
            }
            DaemonControlReq::AcceptPeering { grant_id_hex } => {
                let accepted = self.accept_peering(&grant_id_hex).await;
                answer_with(accepted.map(|grant| vec![grant]), DaemonControlResp::PeeringGrants)
            }
            DaemonControlReq::PeeringGrants => {
                answer_with(self.list_peering_grants(), DaemonControlResp::PeeringGrants)
            }
            DaemonControlReq::RevokePeer { host_id_hex } => {
                match parse_host_id_hex(&host_id_hex) {
                    Ok(hid) => match self.revoke_peer(hid).await {
                        Ok(()) => DaemonControlResp::EnrolledPeers(
                            self.enrolled_peers()
                                .await
                                .into_iter()
                                .map(|h| hex_encode(&h.0))
                                .collect(),
                        ),
                        Err(e) => DaemonControlResp::Error {
                            message: e.to_string(),
                        },
                    },
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonControlReq::ListEnrolledPeers => DaemonControlResp::EnrolledPeers(
                self.enrolled_peers()
                    .await
                    .into_iter()
                    .map(|h| hex_encode(&h.0))
                    .collect(),
            ),
            DaemonControlReq::PoolStatus => match self.worker_pool().await.map(|pool| pool.status()) {
                Ok(GuestFleetResp::PoolStatus { total_vcpus, total_mem_bytes, nodes }) => {
                    DaemonControlResp::PoolStatus { total_vcpus, total_mem_bytes, nodes }
                }
                Ok(other) => DaemonControlResp::Error { message: format!("status of the worker pool: {other:?}") },
                Err(e) => DaemonControlResp::Error { message: e.to_string() },
            },
            DaemonControlReq::PoolExec {
                nodes,
                argv,
                timeout_secs,
                process,
                vm_id_hex,
            } => {
                let command = VmCommand { argv, process, ..Default::default() };
                match self
                    .exec_pool(nodes, command, false, timeout_secs.max(1), vm_id_hex.as_deref())
                    .await
                {
                    Ok(outcome) => DaemonControlResp::PoolExecResult(outcome.into_results()),
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonControlReq::VmResizeLive {
                vm_name,
                vcpus,
                memory_bytes,
            } => match self.vm_resize_live(&vm_name, vcpus, memory_bytes).await {
                Ok(info) => DaemonControlResp::VmInfo(info),
                Err(e) => DaemonControlResp::Error {
                    message: e.to_string(),
                },
            },
            DaemonControlReq::PlanBorrowDrain { units } => {
                let lenders: Vec<HostId> = self.peers.lock().await.keys().copied().collect();
                match self
                    .ledger
                    .plan_borrow_drain(self.identity.host_id, &lenders, units)
                {
                    Ok(plan) => DaemonControlResp::BorrowDrainPlan(plan),
                    Err(e) => DaemonControlResp::Error {
                        message: e.to_string(),
                    },
                }
            }
            DaemonControlReq::VmPublishPort { vm_id_hex, host_port, guest_port, scope } => {
                let outcome = self.publish_port(&vm_id_hex, host_port, guest_port, scope).await;
                answer_with(outcome, |(host_port, unreached)| DaemonControlResp::VmPortPublished {
                    host_port,
                    unreached,
                })
            }
            DaemonControlReq::ProxyRoutePut { route, secret } => {
                let outcome = self.put_route(route, secret).await;
                answer_with(outcome, |unreached| DaemonControlResp::ProxyRouteChanged { unreached })
            }
            DaemonControlReq::ProxyRouteRemove { key } => {
                let outcome = self.remove_route(&key).await;
                answer_with(outcome, |unreached| DaemonControlResp::ProxyRouteChanged { unreached })
            }
            DaemonControlReq::ProxyRoutes => {
                answer_with(self.routes.routes(), DaemonControlResp::ProxyRoutes)
            }
            DaemonControlReq::VaultStates => {
                answer_with(self.routes.vault_states(), DaemonControlResp::VaultStates)
            }
        }
    }

    pub(crate) async fn vm_boot(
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
            && self.slots.cloud_hypervisor().is_binary_available()
            && Path::new("/dev/kvm").exists();

        let use_live_vz = rt == RuntimeId::CORE_VZ && kpath.is_file();
        if use_live_vz && !cfg!(target_os = "macos") {
            return Err(FabricError::Unsupported(
                "core.vz requires Virtualization.framework on a macOS host".into(),
            ));
        }

        let room = self.admit_guest(None, vcpus.max(1), memory_bytes.max(16 * 1024 * 1024)).await?;
        let mut vz_outcome = None;
        let kind = SlotKind::of(&rt, use_live_vz || use_live_ch);
        let content = SlotContent::boot(&kpath, initrd_path.as_deref());
        let id = self
            .slots
            .claim(kind, &content, vcpus.max(1), memory_bytes.max(16 * 1024 * 1024))
            .await?;
        let (vm_id, live_ch, state) = if use_live_vz {
            vz_outcome = Some(Self::spawn_live_vz(
                kpath,
                initrd_path.map(PathBuf::from),
                cmdline,
                vcpus.max(1),
                memory_bytes.max(64 * 1024 * 1024),
            ));
            (id, false, "Running (VZ)".to_string())
        } else if use_live_ch {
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
                net_taps: Vec::new(),
            };
            self.slots.boot(id, &spec).await?;
            (id, true, "Running (KVM)".to_string())
        } else {
            (id, false, "Claimed (WarmSlot)".to_string())
        };

        let vm_id_hex = hex_encode(&vm_id);
        let info = DaemonVmInfo {
            vm_id_hex: vm_id_hex.clone(),
            runtime_id: rt.clone(),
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
            unmodified: Some(false),
            enable_gpu: Some(false),
            wg_vip: None,
            standby_shadow: None,
            durable_disk_root_hex: None,
            guest_ip: None,
        };
        self.vms.lock().await.insert(
            vm_id_hex,
            TrackedDaemonVm {
                vm_id,
                room,
                info: info.clone(),
                live_ch,
                live_core_vmm_sock: None,
                core_vmm_net_socket: None,
                core_vmm_cmdline: None,
                guest_origin: None,
                vz_outcome,
                live_vz: None,
                vsock_socket: None,
                fleet_socket: None,
                fleet_shutdown: None,
                workspace_dir: None,
                ephemeral_rootfs: None,
                interactive: false,
                binds: VmBinds::default(),
                last_synced_ws_root: Arc::new(AsyncMutex::new(None)),
                last_local_ws_hash: Arc::new(AsyncMutex::new(None)),
                workspace_log: Arc::default(),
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
            enable_net: true,
            enable_gpu: false,
            mac_address: None,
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
        let (vm_id, live_ch, vz_outcome, live_vz) = {
            let vms = self.vms.lock().await;
            let resolved = if vms.contains_key(vm_id_hex) {
                vm_id_hex.to_string()
            } else {
                vms.iter()
                    .find(|(_, v)| v.info.vm_name.as_deref() == Some(vm_id_hex))
                    .map(|(k, _)| k.clone())
                    .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?
            };
            let vm = &vms[&resolved];
            (vm.vm_id, vm.live_ch, vm.vz_outcome.clone(), vm.live_vz.clone())
        };
        let timeout = Duration::from_millis(timeout_ms);
        if live_ch {
            let exited = self.slots.cloud_hypervisor().wait_exit(vm_id, timeout).await?;
            let serial = self.slots.cloud_hypervisor().read_serial_log(vm_id).await?;
            return Ok((exited, serial));
        }
        if let Some(handle) = live_vz {
            let deadline = tokio::time::Instant::now() + timeout;
            while handle.is_running() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            return Ok((!handle.is_running(), handle.serial_output()));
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

    pub(crate) fn load_persistent_vm_records(&self) -> Vec<PersistentVmRecord> {
        let path = self.persistent_vms_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return Vec::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub(crate) fn save_persistent_vm_records(&self, records: &[PersistentVmRecord]) -> FabricResult<()> {
        let path = self.persistent_vms_path();
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(records)
            .map_err(|e| FabricError::InvalidState(format!("serialize persistent-vms: {e}")))?;
        fs::write(&tmp, &data)
            .map_err(|e| FabricError::Transport(format!("write {}: {e}", tmp.display())))?;
        fs::rename(&tmp, &path)
            .map_err(|e| FabricError::Transport(format!("rename {}: {e}", path.display())))
    }

    pub(crate) fn upsert_persistent_vm_record(&self, rec: PersistentVmRecord) -> FabricResult<()> {
        let mut records = self.load_persistent_vm_records();
        records.retain(|r| r.vm_name != rec.vm_name);
        records.push(rec);
        self.save_persistent_vm_records(&records)
    }

    pub(crate) fn remove_persistent_vm_record(&self, vm_name: &str) {
        let mut records = self.load_persistent_vm_records();
        let before = records.len();
        records.retain(|r| r.vm_name != vm_name);
        if records.len() != before {
            let _ = self.save_persistent_vm_records(&records);
        }
    }

    pub(crate) fn validate_safe_vm_name(name: &str) -> FabricResult<()> {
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

    pub(crate) fn prepare_rootfs_disk(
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

    pub(crate) async fn resolve_local_vm_id(&self, id_or_name: &str) -> Option<String> {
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
            // The snapshot starts the processors again when it is taken.
            let _processors = self.claim_processors(vm_id).await?;
            let (_dir, manifest) = self.slots.cloud_hypervisor().snapshot_to_4kb_cas(vm_id, snap_name).await?;
            manifest.snapshot_root
        } else {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"fabric/warm-vm-snap/v1");
            hasher.update(&vm_id);
            hasher.update(snap_name.as_bytes());
            let d = Digest32(*hasher.finalize().as_bytes());
            self.cas.put_chunk(&d.0).await?;
            d
        };
        if let Some(vm) = self.vms.lock().await.get_mut(&resolved_id) {
            vm.info.last_snapshot_root = Some(digest);
        }
        Ok(digest)
    }

    /// Connect to `port` of the guest behind the vsock proxy at `vsock_sock`, which has `limit` to take the connection.
    #[cfg(unix)]
    pub(crate) async fn vsock_connect_stream(
        vsock_sock: &Path,
        port: u32,
        limit: Duration,
    ) -> FabricResult<UnixStream> {
        let mut stream = UnixStream::connect(vsock_sock).await.map_err(|e| {
            FabricError::Transport(format!("connect vsock proxy {}: {e}", vsock_sock.display()))
        })?;
        let req = format!("CONNECT {port}\n");
        let line = tokio::time::timeout(limit, async {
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
                    return Err(FabricError::Transport(
                        "vsock handshake line too long".into(),
                    ));
                }
                line.push(byte[0]);
            }
            Ok::<Vec<u8>, FabricError>(line)
        })
        .await
        .map_err(|_| FabricError::Transport("vsock CONNECT handshake timed out".into()))??;
        let reply = String::from_utf8_lossy(&line);
        if !reply.starts_with("OK") {
            return Err(FabricError::Transport(format!(
                "vsock CONNECT {port} rejected: {reply}"
            )));
        }
        Ok(stream)
    }

    /// Connect to the agent of the local microVM `vm_id_hex` through `sock`, for someone outside of it. What the guest answers is held while its shadow does not have it.
    #[cfg(unix)]
    pub(crate) async fn connect_guest(&self, vm_id_hex: &str, sock: &Path) -> FabricResult<HeldStream> {
        let stream = Self::vsock_connect_stream(sock, GUEST_AGENT_VSOCK_PORT, guest_agent_limit()).await?;
        Ok(HeldStream::new(stream, self.output_holds.of(vm_id_hex)))
    }

    #[cfg(unix)]
    pub(crate) async fn send_guest_agent_rpc(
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
        let answer = Self::ask_agent_at(&sock, req).await;
        if starts_a_command(req) {
            self.output_holds.of(vm_id_hex).pass().await?;
        }
        answer
    }

    /// Ask the guest agent behind the vsock proxy at `sock`.
    #[cfg(unix)]
    pub(crate) async fn ask_agent_at(sock: &Path, req: &GuestAgentReq) -> FabricResult<GuestAgentResp> {
        let limit = if matches!(req, GuestAgentReq::Ping) { GUEST_PING_LIMIT } else { guest_agent_limit() };
        let mut stream = Self::vsock_connect_stream(sock, GUEST_AGENT_VSOCK_PORT, limit).await?;
        let encoded = minicbor::to_vec(req)
            .map_err(|e| FabricError::InvalidState(format!("encode guest rpc: {e}")))?;
        write_framed_bytes(&mut stream, &encoded).await?;
        let raw = read_framed_bytes(&mut stream).await?;
        minicbor::decode(&raw)
            .map_err(|e| FabricError::InvalidState(format!("decode guest rpc resp: {e}")))
    }

    /// Resolve the default interactive VM runtime for this host:
    /// explicit `runtime_id` > `FABRIC_DEFAULT_RUNTIME` > `core.vmm` (ARM64 when available and
    /// neither Rosetta nor GPU passthrough is requested) > platform fallback (`core.vz` / `core.kvm`).
    pub(crate) fn select_default_interactive_runtime(
        &self,
        runtime_id: Option<String>,
        enable_rosetta: bool,
        enable_gpu: bool,
    ) -> String {
        Self::select_default_runtime_pure(
            runtime_id,
            std::env::var("FABRIC_DEFAULT_RUNTIME").ok().as_deref(),
            cfg!(target_os = "macos"),
            cfg!(target_arch = "aarch64"),
            enable_rosetta,
            enable_gpu,
            self.core_vmm_driver.is_available(),
        )
    }

    pub fn select_default_runtime_pure(
        runtime_id: Option<String>,
        env_override: Option<&str>,
        is_macos: bool,
        is_aarch64: bool,
        enable_rosetta: bool,
        enable_gpu: bool,
        core_vmm_available: bool,
    ) -> String {
        if let Some(rt) = runtime_id {
            return rt;
        }
        if let Some(ov) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
            return ov.to_string();
        }
        if is_aarch64 && !enable_rosetta && !enable_gpu && core_vmm_available {
            return RuntimeId::CORE_VMM.to_string();
        }
        if is_macos {
            RuntimeId::CORE_VZ.to_string()
        } else {
            RuntimeId::CORE_KVM.to_string()
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn vm_boot_interactive(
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
        unmodified: bool,
        enable_gpu: bool,
        network_namespace: Option<PathBuf>,
    ) -> FabricResult<DaemonVmInfo> {
        if let Some(ref name) = vm_name {
            Self::validate_safe_vm_name(name)?;
            self.groups.check_is_free(name)?;
        }
        // Before anything reads the disk, which the holder of the lease may still write.
        let _lease = match vm_name.as_deref().filter(|_| persistent) {
            Some(name) => Some(self.take_vm_lease(name).await?),
            None => None,
        };
        if let Some(ref name) = vm_name {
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

        let rt = match runtime_id {
            None if network_namespace.is_some() => RuntimeId::CORE_KVM.to_string(),
            asked => self.select_default_interactive_runtime(asked, enable_rosetta, enable_gpu),
        };
        if network_namespace.is_some() && (rt != RuntimeId::CORE_KVM || persistent || unmodified) {
            return Err(FabricError::Unsupported(
                "only a core.kvm microVM that has a guest agent and is not persistent can stand for a network namespace".into(),
            ));
        }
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
            let console = if rt == RuntimeId::CORE_VMM {
                "console=ttyAMA0 earlycon=pl011,0x09000000"
            } else if cfg!(target_os = "macos") {
                "console=hvc0"
            } else if cfg!(target_arch = "aarch64") {
                "console=ttyAMA0"
            } else {
                "console=ttyS0"
            };
            full_cmdline = format!("{full_cmdline} {console}").trim().to_string();
        }
        if !unmodified {
            if !full_cmdline.contains("fabric.mode=") {
                full_cmdline.push_str(" fabric.mode=daemon");
            }
            if !full_cmdline.contains("fabric.workspace_tag=") {
                full_cmdline.push_str(" fabric.workspace_tag=workspace");
            }
            if !full_cmdline.contains("fabric.epoch=") {
                if let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                    full_cmdline.push_str(&format!(" fabric.epoch={}", dur.as_secs()));
                }
            }
            if !full_cmdline.contains("fabric.swap_mb=") {
                let local_meta = self.local_meta();
                let local_sample = crate::sizing::HostHeadroomSample {
                    node_name: local_meta.node_name,
                    arch: local_meta.arch,
                    cpu_cores: local_meta.cpu_cores.unwrap_or(2),
                    mem_total_bytes: local_meta.mem_total_bytes.unwrap_or(memory_bytes),
                    mem_free_bytes: local_meta.mem_free_bytes.unwrap_or(memory_bytes),
                    psi_mem_bp: local_meta.psi_mem_some_avg10_bp.unwrap_or(0),
                    is_local: true,
                };
                let swap_ceiling = self
                    .fleet_swap_ceiling(&local_sample, memory_bytes, self.committed_swap_bytes())
                    .await;
                full_cmdline = crate::daemon_m19::set_cmdline_swap_mb(&full_cmdline, swap_ceiling);
            }
            if !full_cmdline.contains("lsm=") {
                full_cmdline.push_str(" lsm=landlock,lockdown,yama,integrity,apparmor,bpf");
            }
        }
        let eff_initrd = if unmodified {
            None
        } else {
            initrd_path.clone()
        };

        let eff_vcpus = vcpus.max(1);
        let requested_rootfs_hint = rootfs_image.is_some() && rootfs_image.as_deref() != Some("none");
        let eff_mem = if persistent || requested_rootfs_hint {
            memory_bytes.max(512 * 1024 * 1024)
        } else {
            memory_bytes.max(128 * 1024 * 1024)
        };
        let room = self.admit_guest(vm_name.as_deref(), eff_vcpus, eff_mem).await?;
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
        let mut guest_network = None;
        let mut guest_origin = None;

        let (
            vm_id,
            vm_id_hex,
            live_ch,
            live_core_vmm_sock,
            core_vmm_net_socket,
            core_vmm_cmdline,
            live_vz,
            vsock_sock,
            fleet_sock,
            fleet_listener,
            ws_dir,
            attached_rootfs,
            ephemeral_rootfs,
            state,
        ) = if rt == RuntimeId::CORE_VMM {
            let (
                id,
                id_hex,
                api_sock,
                net_sock,
                vs_sock,
                fl_path,
                fl_listener,
                ws,
                att_disk,
                eph_disk,
                st_label,
                eff_cmd,
                origin,
            ) = self
                .vm_boot_core_vmm(
                    kpath,
                    eff_initrd.clone(),
                    full_cmdline,
                    eff_vcpus,
                    eff_mem,
                    vm_name.clone(),
                    rootfs_image.clone(),
                    persistent,
                    unmodified,
                    persistent_ws_dir.clone(),
                )
                .await?;
            guest_origin = Some(origin);
            (
                id,
                id_hex,
                false,
                Some(api_sock),
                Some(net_sock),
                Some(eff_cmd),
                None,
                vs_sock,
                fl_path,
                fl_listener,
                ws,
                att_disk,
                eph_disk,
                st_label,
            )
        } else if cfg!(target_os = "macos") && rt == RuntimeId::CORE_VZ {
            let content = SlotContent::boot(&kpath, eff_initrd.as_deref());
            let id = self
                .slots
                .claim(SlotKind::AppleVirtualization, &content, eff_vcpus, eff_mem)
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
                    let _ = self.slots.release(id).await;
                    return Err(e);
                }
            };
            if attached_disk.is_some() {
                if unmodified {
                    if !full_cmdline.contains("root=") {
                        full_cmdline.push_str(" root=/dev/vda rw");
                    }
                } else if !full_cmdline.contains("fabric.rootfs=") {
                    full_cmdline.push_str(" fabric.rootfs=/dev/vda");
                }
            }
            let ws_dir = persistent_ws_dir
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| self.config.state_dir.join("workspaces").join(&id_hex));
            fs::create_dir_all(&ws_dir).map_err(|e| {
                FabricError::Transport(format!("mkdir workspace {}: {e}", ws_dir.display()))
            })?;
            let sock_stem = hex_encode(&blake3::hash(id_hex.as_bytes()).as_bytes()[..8]);
            let sock_dir = self.config.state_dir.join("vz");
            fs::create_dir_all(&sock_dir).map_err(|e| {
                FabricError::Transport(format!("mkdir vz slot {}: {e}", sock_dir.display()))
            })?;
            let candidate = sock_dir.join(format!("{sock_stem}.sock"));
            let vsock_path = if candidate.as_os_str().len() <= 90 {
                candidate
            } else {
                PathBuf::from(format!("/tmp/fbv-{sock_stem}.sock"))
            };
            #[cfg(unix)]
            let (fleet_path, fleet_listener) = if unmodified {
                (None, None)
            } else {
                match Self::bind_guest_fleet_listener(&vsock_path) {
                    Ok((fp, fl)) => (Some(fp), Some(fl)),
                    Err(e) => {
                        if let Some(ref p) = eph_disk {
                            let _ = fs::remove_file(p);
                        }
                        let _ = self.slots.release(id).await;
                        return Err(e);
                    }
                }
            };
            #[cfg(not(unix))]
            let (fleet_path, fleet_listener): (Option<PathBuf>, Option<()>) = (None, None);
            let disk_images = attached_disk
                .iter()
                .map(|p| (p.clone(), false))
                .collect();
            let vz_cfg = fabric_macos_ffi::vz_driver::VzVmConfig {
                kernel_path: kpath,
                initrd_path: eff_initrd.clone().map(PathBuf::from),
                cmdline: full_cmdline,
                vcpus: eff_vcpus,
                memory_bytes: eff_mem,
                virtiofs_shares: vec![("workspace".to_string(), ws_dir.clone(), false)],
                disk_images,
                enable_rosetta,
                enable_vsock: !unmodified,
                enable_nested_virt: false,
                timeout_secs: 86_400,
                enable_net: true,
                enable_gpu,
                mac_address: Some(format_mac(derive_vm_mac(&id))),
            };
            let vsock_clone = vsock_path.clone();
            let g2h_ports: Vec<u32> = if unmodified {
                Vec::new()
            } else {
                vec![HOST_FLEET_VSOCK_PORT]
            };
            let handle = tokio::task::spawn_blocking(move || {
                fabric_macos_ffi::vz_driver::AppleVirtualizationDriver::start_live_vm(
                    &vz_cfg,
                    &vsock_clone,
                    &g2h_ports,
                )
            })
            .await
            .map_err(|e| FabricError::Transport(format!("join vz start: {e}")))?;
            let handle = match handle {
                Ok(h) => h,
                Err(e) => {
                    #[cfg(unix)]
                    if let Some(ref fp) = fleet_path {
                        let _ = fs::remove_file(fp);
                    }
                    if let Some(ref p) = eph_disk {
                        let _ = fs::remove_file(p);
                    }
                    let _ = self.slots.release(id).await;
                    return Err(FabricError::Transport(e));
                }
            };
            let st_label = if unmodified {
                "Running (VZ-Unmodified)".to_string()
            } else {
                "Running (VZ-Interactive)".to_string()
            };
            #[cfg(not(unix))]
            let _ = fleet_listener;
            (
                id,
                id_hex,
                false,
                None,
                None,
                None,
                Some(Arc::new(handle)),
                (!unmodified).then_some(vsock_path),
                fleet_path,
                #[cfg(unix)]
                fleet_listener,
                #[cfg(not(unix))]
                None::<()>,
                ws_dir,
                attached_disk,
                eph_disk,
                st_label,
            )
        } else if rt == RuntimeId::CORE_KVM
            && self.slots.cloud_hypervisor().is_binary_available()
            && Path::new("/dev/kvm").exists()
        {
            let content = SlotContent::boot(&kpath, eff_initrd.as_deref());
            let id = self
                .slots
                .claim(SlotKind::CloudHypervisor, &content, eff_vcpus, eff_mem)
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
                    let _ = self.slots.release(id).await;
                    return Err(e);
                }
            };
            if attached_disk.is_some() {
                if unmodified {
                    if !full_cmdline.contains("root=") {
                        full_cmdline.push_str(" root=/dev/vda rw");
                    }
                } else if !full_cmdline.contains("fabric.rootfs=") {
                    full_cmdline.push_str(" fabric.rootfs=/dev/vda");
                }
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
                let fs_sock = self.slots.share_workspace(id, &ws_dir).await?;
                virtiofs_sockets.push(("workspace".to_string(), fs_sock));
            }
            let bridge = crate::net::host_bridge();
            let mut net_taps = if let Some(path) = &network_namespace {
                match self.slots.cloud_hypervisor().attach_pod_network(id, path).await {
                    Ok(devices) => {
                        guest_network = Some(devices.network);
                        full_cmdline.push(' ');
                        full_cmdline.push_str(NETWORK_GIVEN);
                        devices.taps
                    }
                    Err(e) => {
                        if let Some(ref p) = eph_disk {
                            let _ = fs::remove_file(p);
                        }
                        let _ = self.slots.release(id).await;
                        return Err(e);
                    }
                }
            } else {
                match self.slots.cloud_hypervisor().attach_bridge_tap(id, &bridge).await {
                    Ok(Some(pair)) => vec![pair],
                    Ok(None) => Vec::new(),
                    Err(e) => {
                        eprintln!("fabricd: bridge tap skipped on {bridge}: {e}");
                        Vec::new()
                    }
                }
            };
            // An unmodified guest has no agent that would give the interface its address, and one that stands for a network namespace has the interfaces of that and no other.
            if !unmodified && network_namespace.is_none() && self.tunnel.lock().await.is_some() {
                net_taps.push(fabric_vmm::cloud_hypervisor::fabric_nic(id));
            }
            let vsock_pre = self.slots.cloud_hypervisor().vsock_socket_path(id).await?;
            #[cfg(unix)]
            let (fleet_path, fleet_listener) = if unmodified {
                (None, None)
            } else {
                match Self::bind_guest_fleet_listener(&vsock_pre) {
                    Ok((fp, fl)) => (Some(fp), Some(fl)),
                    Err(e) => {
                        if let Some(ref p) = eph_disk {
                            let _ = fs::remove_file(p);
                        }
                        let _ = self.slots.release(id).await;
                        return Err(e);
                    }
                }
            };
            #[cfg(not(unix))]
            let (fleet_path, fleet_listener): (Option<PathBuf>, Option<()>) = (None, None);
            let disks = attached_disk
                .iter()
                .map(|p| (p.clone(), false))
                .collect();
            let spec = LiveKvmVmSpec {
                kernel_path: kpath,
                initrd_path: eff_initrd.clone().map(PathBuf::from),
                cmdline: full_cmdline,
                vcpus: eff_vcpus,
                memory_bytes: eff_mem,
                seccomp: true,
                enable_vsock: !unmodified,
                disks,
                pmem_files: Vec::new(),
                virtiofs_sockets,
                net_taps,
            };
            if let Err(e) = self.slots.boot(id, &spec).await {
                #[cfg(unix)]
                if let Some(ref fp) = fleet_path {
                    let _ = fs::remove_file(fp);
                }
                if let Some(ref p) = eph_disk {
                    let _ = fs::remove_file(p);
                }
                return Err(e);
            }
            let vsock_path = self.slots.cloud_hypervisor().vsock_socket_path(id).await?;
            let st_label = if unmodified {
                "Running (KVM-Unmodified)".to_string()
            } else {
                "Running (KVM-Interactive)".to_string()
            };
            #[cfg(not(unix))]
            let _ = fleet_listener;
            (
                id,
                id_hex,
                true,
                None,
                None,
                None,
                None,
                (!unmodified).then_some(vsock_path),
                fleet_path,
                #[cfg(unix)]
                fleet_listener,
                #[cfg(not(unix))]
                None::<()>,
                ws_dir,
                attached_disk,
                eph_disk,
                st_label,
            )
        } else {
            return Err(FabricError::Unsupported(format!(
                "interactive microVM runtime '{rt}' unavailable on {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )));
        };

        let fleet_shutdown = Arc::new(StopSignal::default());
        let workspace_log = self.slots.workspace_log(vm_id).await;
        let last_local_ws_hash = compute_local_ws_hash(&ws_dir, owner_store(live_ch)).ok();
        let (vm_vip, _nat46) = vm_name
            .as_deref()
            .map(|n| derive_vm_vip(self.identity.fabric_id, n))
            .map(|(v6, v4)| (Some(v6.to_string()), Some(v4.to_string())))
            .unwrap_or((None, None));
        let info = DaemonVmInfo {
            vm_id_hex: vm_id_hex.clone(),
            runtime_id: rt.clone(),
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
            unmodified: Some(unmodified),
            enable_gpu: Some(enable_gpu),
            wg_vip: vm_vip,
            standby_shadow: None,
            durable_disk_root_hex: None,
            guest_ip: (rt == RuntimeId::CORE_VMM).then(|| "10.200.0.42".to_string()),
        };
        self.vms.lock().await.insert(
            vm_id_hex.clone(),
            TrackedDaemonVm {
                vm_id,
                room,
                info: info.clone(),
                live_ch,
                live_core_vmm_sock,
                core_vmm_net_socket,
                core_vmm_cmdline,
                guest_origin,
                vz_outcome: None,
                live_vz,
                vsock_socket: vsock_sock,
                fleet_socket: fleet_sock,
                fleet_shutdown: Some(Arc::clone(&fleet_shutdown)),
                workspace_dir: Some(ws_dir.clone()),
                ephemeral_rootfs,
                interactive: !unmodified,
                binds: VmBinds::default(),
                last_synced_ws_root: Arc::new(AsyncMutex::new(None)),
                last_local_ws_hash: Arc::new(AsyncMutex::new(last_local_ws_hash)),
                workspace_log,
            },
        );
        #[cfg(unix)]
        if let Some(listener) = fleet_listener {
            self.spawn_guest_fleet_proxy(vm_id_hex.clone(), listener, Arc::clone(&fleet_shutdown));
        }
        self.watch_workspace(&vm_id_hex).await;
        // The address of a persistent microVM goes with its lease.
        if let Some(name) = vm_name.as_deref().filter(|_| !persistent) {
            self.own_vip(name).await;
        }

        if unmodified {
            if persistent {
                let rec = PersistentVmRecord {
                    vm_name: vm_name.clone().unwrap_or_else(|| vm_id_hex.clone()),
                    kernel_path,
                    initrd_path: None,
                    rootfs_image,
                    cmdline: orig_cmdline,
                    vcpus: eff_vcpus,
                    memory_bytes: eff_mem,
                    workspace_dir: Some(ws_dir.display().to_string()),
                    workspace_id,
                    enable_rosetta,
                    unmodified: true,
                    enable_gpu,
                    consumer: None,
                };
                let _ = self.upsert_persistent_vm_record(rec);
            }
            return Ok(info);
        }

        // Wait for the guest AF_VSOCK agent (plus optional ext4 rootfs mount) to answer Ping.
        let deadline = tokio::time::Instant::now() + guest_agent_limit();
        let mut last_err = String::new();
        while tokio::time::Instant::now() < deadline {
            match self.vm_ping_local(&vm_id_hex).await {
                Ok(_) => {
                    if let Some(network) = guest_network {
                        if let Err(e) = self.configure_guest_network(&vm_id_hex, network).await {
                            let _ = self.stop_local_vm_internal(&vm_id_hex, false).await;
                            return Err(e);
                        }
                    }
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
                            unmodified: false,
                            enable_gpu,
                            consumer: None,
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
            self.slots
                .cloud_hypervisor()
                .read_serial_log(vm_id)
                .await
                .unwrap_or_default()
        } else if rt == RuntimeId::CORE_VMM {
            fs::read_to_string(
                self.config
                    .state_dir
                    .join("core-vmm")
                    .join(&vm_id_hex)
                    .join("serial.log"),
            )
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
        unmodified: bool,
        enable_gpu: bool,
        runtime_id: Option<String>,
    ) -> FabricResult<DaemonVmInfo> {
        let reserved = match &target_peer {
            None => self.reserved_target(vm_name.as_deref()).await,
            Some(_) => None,
        };
        let target = match reserved {
            Some(target) => target,
            None => {
                self.select_placement_peer(
                    target_peer.as_deref(),
                    required_arch.as_deref(),
                    required_gpu,
                    vcpus,
                    memory_bytes,
                )
                .await?
            }
        };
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
                let ipath = if unmodified {
                    None
                } else {
                    initrd_path.or_else(|| self.host_caps.default_initrd.clone())
                };
                let boot = self.vm_boot_interactive(
                    kpath,
                    ipath,
                    cmdline,
                    vcpus,
                    memory_bytes,
                    runtime_id,
                    workspace_dir,
                    workspace_id,
                    enable_rosetta,
                    vm_name,
                    rootfs_image,
                    persistent,
                    unmodified,
                    enable_gpu,
                    None,
                );
                self.boot_for(self.identity.host_id, boot).await
            }
            Some(peer) => {
                let req = RemoteVmBootReq {
                    kernel_path,
                    initrd_path: if unmodified { None } else { initrd_path },
                    cmdline,
                    vcpus,
                    memory_bytes,
                    runtime_id,
                    workspace_dir,
                    workspace_id,
                    enable_rosetta,
                    vm_name,
                    rootfs_image,
                    persistent: Some(persistent),
                    unmodified: Some(unmodified),
                    enable_gpu: Some(enable_gpu),
                };
                let payload = minicbor::to_vec(&req)
                    .map_err(|e| FabricError::InvalidState(format!("encode VmBootRemote: {e}")))?;
                let requested_at = BootTime::now();
                let resp = self
                    .call_peer_addr(&peer.connect_addr, PeerFrameOp::VmBootRemote, payload)
                    .await?;
                let mut info: DaemonVmInfo = minicbor::decode(&resp.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmInfo: {e}")))?;
                self.note_borrowed_vm(resp.sender_host_id, &info, requested_at).await?;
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

    pub(crate) async fn vm_list_fleet(&self) -> Vec<DaemonVmInfo> {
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
        for info in &mut all {
            if let Some(ip) = self.resolve_local_guest_ip(&info.vm_id_hex).await {
                info.guest_ip = Some(ip);
            }
            if let Some(ref name) = info.vm_name {
                if let Some((lease, _)) = self.cluster_leases.lock().await.get(name) {
                    info.wg_vip = Some(lease.wg_vip.clone());
                    info.standby_shadow = lease.standby_shadow_node.clone();
                    info.durable_disk_root_hex =
                        lease.latest_disk_root.map(|d| hex_encode(&d.0));
                }
            }
        }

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

    pub(crate) async fn resolve_vm_owner(&self, id_or_name: &str) -> FabricResult<VmLocation> {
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
        if self.dormant_lease(id_or_name).await.is_some() {
            return Err(FabricError::InvalidState(format!("session '{id_or_name}' is dormant until a connection wakes it")));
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

    pub(crate) async fn vm_ping_local(&self, vm_id_hex: &str) -> FabricResult<(String, String, bool)> {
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
        command: VmCommand,
        stdin: Vec<u8>,
    ) -> FabricResult<(i32, Vec<u8>, Vec<u8>)> {
        match self.resolve_vm_owner(vm_id_hex).await? {
            VmLocation::Local(id) => self.vm_exec_local(&id, command, stdin).await,
            VmLocation::Remote(route) => {
                let op = if command.join_pid_namespace.is_some() {
                    PeerFrameOp::VmExecJoinPidNamespaceRemote
                } else if command.pid_namespace {
                    PeerFrameOp::VmExecPidNamespaceRemote
                } else if command.root.is_some() {
                    PeerFrameOp::VmExecRootRemote
                } else if command.needs_process_support() {
                    PeerFrameOp::VmExecProcessRemote
                } else {
                    PeerFrameOp::VmExecRemote
                };
                let payload = minicbor::to_vec(&RemoteVmExecReq {
                    vm_id_hex: route.info.vm_id_hex.clone(),
                    argv: command.argv,
                    cwd: command.cwd,
                    env: command.env,
                    stdin,
                    exec_id: command.exec_id,
                    process: command.process,
                    root: command.root,
                    pid_namespace: command.pid_namespace.then_some(true),
                    join_pid_namespace: command.join_pid_namespace,
                })
                .map_err(|e| FabricError::InvalidState(format!("encode {op:?}: {e}")))?;
                let resp = self
                    .call_peer_addr(&route.connect_addr, op, payload)
                    .await?;
                minicbor::decode(&resp.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode VmExec resp: {e}")))
            }
        }
    }

    async fn vm_exec_local(
        &self,
        vm_id_hex: &str,
        command: VmCommand,
        stdin: Vec<u8>,
    ) -> FabricResult<(i32, Vec<u8>, Vec<u8>)> {
        let request = command.into_exec_request(stdin);
        #[cfg(unix)]
        {
            match self.send_guest_agent_rpc(vm_id_hex, &request).await? {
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
            let _ = (vm_id_hex, request);
            Err(FabricError::Unsupported("vsock exec requires Unix".into()))
        }
    }

    /// Signal the command `exec_id` in a guest, wherever it runs.
    pub(crate) async fn vm_signal(
        &self,
        vm_id_hex: &str,
        exec_id: GuestExecId,
        signal: u32,
        all: bool,
    ) -> FabricResult<()> {
        match self.resolve_vm_owner(vm_id_hex).await? {
            VmLocation::Local(id) => self.vm_signal_local(&id, exec_id, signal, all).await,
            VmLocation::Remote(route) => {
                let payload = minicbor::to_vec(&RemoteVmSignalReq {
                    vm_id_hex: route.info.vm_id_hex.clone(),
                    exec_id,
                    signal,
                    all,
                })
                .map_err(|e| FabricError::InvalidState(format!("encode VmSignalRemote: {e}")))?;
                self.call_peer_addr(&route.connect_addr, PeerFrameOp::VmSignalRemote, payload)
                    .await?;
                Ok(())
            }
        }
    }

    async fn vm_signal_local(
        &self,
        vm_id_hex: &str,
        exec_id: GuestExecId,
        signal: u32,
        all: bool,
    ) -> FabricResult<()> {
        let request = GuestAgentReq::Signal {
            exec_id,
            signal,
            all,
        };
        #[cfg(unix)]
        {
            match self.send_guest_agent_rpc(vm_id_hex, &request).await? {
                GuestAgentResp::Ack => Ok(()),
                GuestAgentResp::Error { message } => Err(FabricError::Transport(message)),
                other => Err(FabricError::Transport(format!(
                    "unexpected guest signal resp: {other:?}"
                ))),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (vm_id_hex, request);
            Err(FabricError::Unsupported("vsock signal requires Unix".into()))
        }
    }

    /// Run a binary in the process sandbox of this host. Fails with `Unsupported`, and has not started it, if it has process state or an id, which only a guest agent applies, or if [`Self::run_in_sandbox`] refuses it.
    pub(crate) async fn run_local_exec_binary(&self, req: &ExecBinaryPayload) -> FabricResult<ExecBinaryOutcome> {
        if req.needs_process_support() {
            return Err(outside_guest(&self.identity.node_name));
        }
        let outcome = self
            .run_in_sandbox(HostCommand {
                argv: &req.argv,
                env: &req.env,
                cwd: req.cwd.as_deref(),
                stdin: &req.stdin,
                timeout: Duration::from_secs(60),
                workspace: req.workspace_manifest.as_ref(),
                binary: Some(&req.binary_bytes),
                gpu: None,
            })
            .await?;
        Ok(ExecBinaryOutcome {
            executed_on_node: self.identity.node_name.clone(),
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            updated_workspace: outcome.updated_workspace,
        })
    }

    fn resolve_local_disk_path(
        &self,
        vm_name: &str,
        init_if_missing: bool,
    ) -> FabricResult<PathBuf> {
        Self::validate_safe_vm_name(vm_name)?;
        let disks_dir = self.config.state_dir.join("disks");
        let dst = disks_dir.join(format!("{vm_name}.ext4"));
        if dst.is_file() {
            return Ok(dst);
        }
        if !init_if_missing {
            return Err(FabricError::NotFound(format!(
                "missing persistent disk for vm '{vm_name}' at {}",
                dst.display()
            )));
        }
        fs::create_dir_all(&disks_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir disks: {e}")))?;
        if let Some(ref src) = self.host_caps.default_rootfs {
            if Path::new(src).is_file() {
                let tmp = disks_dir.join(format!("{vm_name}.ext4.tmp"));
                fs::copy(src, &tmp).map_err(|e| {
                    FabricError::Transport(format!("seed rootfs {src} -> {}: {e}", tmp.display()))
                })?;
                fs::rename(&tmp, &dst)
                    .map_err(|e| FabricError::Transport(format!("rename {}: {e}", dst.display())))?;
                return Ok(dst);
            }
        }
        fs::File::create(&dst)
            .map_err(|e| FabricError::Transport(format!("create {}: {e}", dst.display())))?;
        Ok(dst)
    }

    async fn local_rootfs_block_hashes(
        &self,
        vm_name: &str,
        init_if_missing: bool,
    ) -> FabricResult<(u64, Vec<Digest32>)> {
        let path = self.resolve_local_disk_path(vm_name, init_if_missing)?;
        tokio::task::spawn_blocking(move || compute_file_block_hashes(&path))
            .await
            .map_err(|e| FabricError::Transport(format!("join block hash task: {e}")))?
    }

    fn local_rootfs_write_blocks(
        &self,
        vm_name: &str,
        total_size: u64,
        blocks: &[RootfsBlockChunk],
    ) -> FabricResult<()> {
        let path = self.resolve_local_disk_path(vm_name, true)?;
        let pairs: Vec<(u64, &[u8])> = blocks.iter().map(|b| (b.index, b.data.as_slice())).collect();
        apply_block_deltas(&path, total_size, &pairs)
    }

    fn local_rootfs_read_blocks(
        &self,
        vm_name: &str,
        indices: &[u64],
    ) -> FabricResult<(u64, Vec<RootfsBlockChunk>)> {
        let path = self.resolve_local_disk_path(vm_name, false)?;
        let (total, raw) = read_file_blocks(&path, indices)?;
        let blocks = raw
            .into_iter()
            .map(|(index, data)| RootfsBlockChunk { index, data })
            .collect();
        Ok((total, blocks))
    }

    async fn sync_persistent_rootfs_delta(
        &self,
        vm_name: &str,
        src_peer: Option<&PeerEntry>,
        dst_peer: Option<&PeerEntry>,
    ) -> FabricResult<u64> {
        let (src_size, src_hashes) = match src_peer {
            None => self.local_rootfs_block_hashes(vm_name, false).await?,
            Some(p) => {
                let payload = minicbor::to_vec(RootfsHashesReq {
                    vm_name: vm_name.to_string(),
                    init_if_missing: false,
                })
                .map_err(|e| FabricError::InvalidState(format!("encode RootfsHashesReq: {e}")))?;
                let resp = self
                    .call_peer_addr(&p.connect_addr, PeerFrameOp::RootfsBlockHashes, payload)
                    .await?;
                let parsed: RootfsHashesResp = minicbor::decode(&resp.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode RootfsHashesResp: {e}"))
                })?;
                (parsed.total_size, parsed.block_hashes)
            }
        };
        let (dst_size, dst_hashes) = match dst_peer {
            None => self.local_rootfs_block_hashes(vm_name, true).await?,
            Some(p) => {
                let payload = minicbor::to_vec(RootfsHashesReq {
                    vm_name: vm_name.to_string(),
                    init_if_missing: true,
                })
                .map_err(|e| FabricError::InvalidState(format!("encode RootfsHashesReq: {e}")))?;
                let resp = self
                    .call_peer_addr(&p.connect_addr, PeerFrameOp::RootfsBlockHashes, payload)
                    .await?;
                let parsed: RootfsHashesResp = minicbor::decode(&resp.payload).map_err(|e| {
                    FabricError::InvalidState(format!("decode RootfsHashesResp: {e}"))
                })?;
                (parsed.total_size, parsed.block_hashes)
            }
        };

        let mut dirty = Vec::new();
        for (idx, sh) in src_hashes.iter().enumerate() {
            if dst_hashes.get(idx) != Some(sh) || dst_size != src_size && idx + 1 == src_hashes.len()
            {
                dirty.push(idx as u64);
            }
        }
        let dirty_count = dirty.len() as u64;
        if dirty.is_empty() && dst_size == src_size {
            return Ok(0);
        }

        if dirty.is_empty() {
            match dst_peer {
                None => self.local_rootfs_write_blocks(vm_name, src_size, &[])?,
                Some(p) => {
                    let payload = minicbor::to_vec(RootfsWriteBlocksReq {
                        vm_name: vm_name.to_string(),
                        total_size: src_size,
                        blocks: Vec::new(),
                    })
                    .map_err(|e| {
                        FabricError::InvalidState(format!("encode RootfsWriteBlocksReq: {e}"))
                    })?;
                    let _ = self
                        .call_peer_addr(&p.connect_addr, PeerFrameOp::RootfsWriteBlocks, payload)
                        .await?;
                }
            }
            return Ok(0);
        }

        for batch in dirty.chunks(4) {
            let chunks = match src_peer {
                None => self.local_rootfs_read_blocks(vm_name, batch)?.1,
                Some(p) => {
                    let payload = minicbor::to_vec(RootfsReadBlocksReq {
                        vm_name: vm_name.to_string(),
                        indices: batch.to_vec(),
                    })
                    .map_err(|e| {
                        FabricError::InvalidState(format!("encode RootfsReadBlocksReq: {e}"))
                    })?;
                    let resp = self
                        .call_peer_addr(&p.connect_addr, PeerFrameOp::RootfsReadBlocks, payload)
                        .await?;
                    let parsed: RootfsReadBlocksResp =
                        minicbor::decode(&resp.payload).map_err(|e| {
                            FabricError::InvalidState(format!("decode RootfsReadBlocksResp: {e}"))
                        })?;
                    parsed.blocks
                }
            };
            match dst_peer {
                None => self.local_rootfs_write_blocks(vm_name, src_size, &chunks)?,
                Some(p) => {
                    let payload = minicbor::to_vec(RootfsWriteBlocksReq {
                        vm_name: vm_name.to_string(),
                        total_size: src_size,
                        blocks: chunks,
                    })
                    .map_err(|e| {
                        FabricError::InvalidState(format!("encode RootfsWriteBlocksReq: {e}"))
                    })?;
                    let _ = self
                        .call_peer_addr(&p.connect_addr, PeerFrameOp::RootfsWriteBlocks, payload)
                        .await?;
                }
            }
        }
        Ok(dirty_count)
    }

    /// Hold the local VM `vm_id_hex` for a move to another host. Fails with `HeldNodeBound` while a device is passed through to it.
    pub(crate) async fn hold_vm_for_move(&self, vm_id_hex: &str) -> FabricResult<Option<MoveHold>> {
        let vm_id = self
            .vms
            .lock()
            .await
            .get(vm_id_hex)
            .map(|vm| vm.vm_id)
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        self.slots.hold_for_move(vm_id).await
    }

    /// Move a running local VM to `target_peer`, with its memory, disk, workspace, swap and address. The caller holds the VM for the move.
    pub(crate) async fn vm_migrate_local_live(
        &self,
        vm_id_hex: &str,
        target_peer: &str,
    ) -> FabricResult<DaemonControlResp> {
        let local_id = self
            .resolve_local_vm_id(vm_id_hex)
            .await
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        self.check_can_leave_this_host(&local_id).await?;
        let dst_peer = self.resolve_target_peer(target_peer).await?;
        let (src_is_core_vmm, src_is_live_ch) = self
            .vms
            .lock()
            .await
            .get(&local_id)
            .map(|v| (v.live_core_vmm_sock.is_some(), v.live_ch))
            .unwrap_or((false, false));
        let dst_has_core_vmm = dst_peer.meta.arch == "aarch64"
            && dst_peer
                .meta
                .runtimes
                .as_deref()
                .is_some_and(|rts| rts.iter().any(|r| r == "core.vmm"));
        if src_is_core_vmm && dst_has_core_vmm {
            return self.vm_migrate_live_core_vmm(&local_id, &dst_peer).await;
        }
        let dst_has_kvm = dst_peer.meta.os == "linux"
            && dst_peer.meta.arch == std::env::consts::ARCH
            && dst_peer
                .meta
                .runtimes
                .as_deref()
                .is_some_and(|rts| rts.iter().any(|r| r == "core.kvm"));
        if src_is_live_ch && dst_has_kvm {
            return self.vm_migrate_live_kvm(&local_id, &dst_peer).await;
        }
        Err(FabricError::Unsupported(
            "live pre-copy unsupported for this runtime/target pair".into(),
        ))
    }

    pub(crate) async fn vm_migrate(&self, vm_id_hex: &str, target_peer: &str) -> FabricResult<DaemonControlResp> {
        let src_loc = self.resolve_vm_owner(vm_id_hex).await?;
        let local_name = self.identity.node_name.clone();
        let dst_peer = if self.is_this_node(target_peer).await {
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
        // Before the source stops, which it does before the microVM starts at the target if the move is not live.
        let me = self.identity.host_id;
        let source = match &src_loc {
            VmLocation::Local(_) => me,
            VmLocation::Remote(_) => self.resolve_target_peer(&src_node).await?.meta.host_id,
        };
        self.check_one_fabric(source, dst_peer.as_ref().map_or(me, |peer| peer.meta.host_id))?;
        match &dst_peer {
            Some(peer) => self.check_target(&peer.meta, src_info.vcpus, src_info.memory_bytes)?,
            None => drop(self.admit_guest(None, src_info.vcpus, src_info.memory_bytes).await?),
        }

        let _hold = match &src_loc {
            VmLocation::Local(id) => self.hold_vm_for_move(id).await?,
            VmLocation::Remote(_) => None,
        };

        // Prefer live pre-copy RAM migration on unified ARM64 `core.vmm` pairs (`M21-4`)
        // or same-arch Linux `core.kvm` pairs (`M20-1`), forwarding to the owning peer
        // transparently when invoked from another node.
        if let (VmLocation::Local(ref local_id), Some(ref peer)) = (&src_loc, &dst_peer) {
            match self
                .vm_migrate_local_live(local_id, &peer.meta.node_name)
                .await
            {
                Ok(resp) => return Ok(resp),
                Err(FabricError::Unsupported(_)) => {}
                Err(e) => return Err(e),
            }
        } else if let VmLocation::Remote(ref r) = src_loc {
            // The owner refuses to let a VM go that has something of its host, and does not support the move of a `core.vz` one while it runs.
            if ["core.vmm", "core.kvm", RuntimeId::CORE_VZ].contains(&r.info.runtime_id.as_str()) {
                let req = RemoteVmMigrateReq {
                    vm_id_hex: r.info.vm_id_hex.clone(),
                    target_peer: dst_node.clone(),
                };
                let payload = minicbor::to_vec(&req).map_err(|e| {
                    FabricError::InvalidState(format!("encode VmMigrateRemote: {e}"))
                })?;
                match self
                    .call_peer_addr(&r.connect_addr, PeerFrameOp::VmMigrateRemote, payload)
                    .await
                {
                    Ok(env) => {
                        let resp: DaemonControlResp =
                            minicbor::decode(&env.payload).map_err(|e| {
                                FabricError::InvalidState(format!(
                                    "decode VmMigrateRemote resp: {e}"
                                ))
                            })?;
                        if let DaemonControlResp::VmMigrated {
                            ref new_vm_id_hex, ..
                        } = resp
                        {
                            self.remote_vms.lock().await.remove(&r.info.vm_id_hex);
                            if let Some(ref dp) = dst_peer {
                                let mut moved_info = r.info.clone();
                                moved_info.vm_id_hex = new_vm_id_hex.clone();
                                moved_info.owner_node = Some(dp.meta.node_name.clone());
                                let vip_name = moved_info
                                    .vm_name
                                    .clone()
                                    .unwrap_or_else(|| r.info.vm_id_hex.clone());
                                self.remote_vms.lock().await.insert(
                                    new_vm_id_hex.clone(),
                                    RemoteVmRoute {
                                        owner_node: dp.meta.node_name.clone(),
                                        connect_addr: dp.connect_addr.clone(),
                                        info: moved_info,
                                    },
                                );
                                self.vips
                                    .moved(&vip_name, dp.meta.host_id, &dp.meta.node_name)
                                    .await;
                            }
                        }
                        return Ok(resp);
                    }
                    Err(e) => {
                        let msg = e.to_string().to_ascii_lowercase();
                        let fallback = msg.contains("unsupported")
                            || msg.contains("decode")
                            || msg.contains("unknown");
                        if !fallback {
                            return Err(e);
                        }
                    }
                }
            }
        }

        // 1. Pack source workspace into CAS.
        let manifest = match &src_loc {
            VmLocation::Local(_) => self.pack_workspace_to_boot(&src_vm_id_hex).await?,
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
                self.replicate_object_to_peer(peer, entry.digest).await?;
            }
        }

        // 3. If persistent same-arch rootfs exists, stop source cleanly and delta-sync disk blocks.
        let dst_persistent = src_info.persistent.unwrap_or(false);
        let dst_unmodified = src_info.unmodified.unwrap_or(false);
        let dst_enable_gpu = src_info.enable_gpu.unwrap_or(false);
        let src_peer_entry = if src_node == local_name {
            None
        } else {
            self.resolve_target_peer(&src_node).await.ok()
        };
        let src_arch = src_peer_entry
            .as_ref()
            .map(|p| p.meta.arch.clone())
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let dst_arch = dst_peer
            .as_ref()
            .map(|p| p.meta.arch.clone())
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let mut source_stopped_early = false;
        if dst_persistent && src_info.rootfs_image.is_some() && src_arch == dst_arch {
            if let Some(ref vm_name) = src_info.vm_name {
                let _ = self.vm_stop_by_location(&src_loc, &src_vm_id_hex).await;
                source_stopped_early = true;
                match self
                    .sync_persistent_rootfs_delta(
                        vm_name,
                        src_peer_entry.as_ref(),
                        dst_peer.as_ref(),
                    )
                    .await
                {
                    Ok(blocks) => {
                        eprintln!(
                            "fabricd: synced {blocks} dirty 1 MiB rootfs block(s) for '{vm_name}' ({src_node} -> {dst_node})"
                        );
                    }
                    Err(e) => {
                        eprintln!(
                            "fabricd: rootfs delta sync warning for '{vm_name}': {e}"
                        );
                    }
                }
            }
        }

        // 4. Boot new interactive VM on destination (preserving name, persistent disk policy, and workspace_id).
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
                dst_unmodified,
                dst_enable_gpu,
                Some(src_info.runtime_id.clone()),
            )
            .await?;

        // 5. Hydrate workspace into new VM.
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

        // 6. Stop exact old VM on source host if not already stopped for block-delta copy.
        if !source_stopped_early {
            let _ = self.vm_stop_by_location(&src_loc, &src_vm_id_hex).await;
        }

        Ok(DaemonControlResp::VmMigrated {
            old_vm_id_hex: src_vm_id_hex,
            new_vm_id_hex: new_info.vm_id_hex,
            source_node: src_node,
            target_node: dst_node,
            workspace_root_hex: hex_encode(&manifest.root_digest.0),
            files_migrated,
            live_precopy: Some(false),
            precopy_rounds: None,
            dirty_pages_transferred: None,
            pause_ms: None,
            restore_ms: None,
            free_page_bytes: None,
            known_page_bytes: None,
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
            use fabric_schema::identity::EntityId;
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
                let mem_mib = parts
                    .get(2)
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or_else(|| self.host_caps.mem_total_bytes / (1024 * 1024));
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
                    "driver={driver_ver},cuda_version=12080,mem_mib={mem_mib},nvidia_nodes={},temp_c={temp_c},util={util},pointer_ioctl_fallback_vfio={},seccomp_fail_closed={seccomp_fail_closed}",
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
    pub(crate) fn bind_guest_fleet_listener(vsock_sock: &Path) -> FabricResult<(PathBuf, UnixListener)> {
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
    pub(crate) fn spawn_guest_fleet_proxy(
        &self,
        vm_id_hex: String,
        listener: UnixListener,
        shutdown: Arc<StopSignal>,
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
        let mut stream = match vm_id_hex {
            Some(vm_id_hex) if !stays_on_this_host(&req) => {
                let hold = self.output_holds.of(vm_id_hex);
                // The request itself has effects outside.
                hold.pass().await?;
                HeldStream::new(stream, hold)
            }
            _ => HeldStream::from(stream),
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
                require_gpu,
            } => {
                let resp = match require_gpu {
                    // This guest expects only an outcome, so it cannot start the command itself on a device that it gets.
                    Some(backend) => {
                        let command = GpuCommand { peer, backend, argv, sync_workspace };
                        self.serve_gpu_command(vm_id_hex, command, None).await
                    }
                    None => {
                        let target = OffloadTarget { peer, arch };
                        let command = VmCommand { argv, ..Default::default() };
                        Some(self.serve_fleet_exec(vm_id_hex, target, command, None, sync_workspace).await)
                    }
                };
                if let Some(Ok(b)) = resp.map(send_resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::FleetExecGpu { peer, backend, argv, sync_workspace } => {
                let command = GpuCommand { peer, backend, argv, sync_workspace };
                let resp = self.serve_gpu_command(vm_id_hex, command, Some(&mut stream)).await;
                if let Some(Ok(b)) = resp.map(send_resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::FleetExecProcess {
                peer,
                arch,
                argv,
                sync_workspace,
                exec_id,
                process,
            } => {
                let target = OffloadTarget { peer, arch };
                let command = VmCommand { argv, exec_id, process, ..Default::default() };
                let resp = self
                    .serve_fleet_exec(vm_id_hex, target, command, None, sync_workspace)
                    .await;
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::OtlpStream => return self.serve_guest_otlp(vm_id_hex, stream).await,
            GuestFleetReq::EgressStream => return self.serve_guest_egress(vm_id_hex, stream).await,
            GuestFleetReq::FleetSignal { exec_id, signal, all } => {
                let resp = self.serve_fleet_signal(vm_id_hex, exec_id, signal, all).await;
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
                let manifest = match self.pack_workspace_to_share(vid).await {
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
                let names_this_node = match target_peer.as_deref() {
                    Some(t) => t == "local" || t == "self" || self.is_this_node(t).await,
                    None => false,
                };
                let target_is_local = target_peer.is_none() || names_this_node;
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
                    Some(_) if names_this_node => Vec::new(),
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
                    None => self.member_entries().await,
                };
                let published = match (&manifest.workspace_id, push_targets.is_empty()) {
                    (Some(id), false) => self.publish_workspace(vid, id, &manifest).await.map(|(turn, payload)| (Some(turn), payload)),
                    _ => minicbor::to_vec(&WorkspaceSyncPushReq { workspace_id: None, manifest, publication: None })
                        .map(|payload| (None, payload))
                        .map_err(|e| FabricError::InvalidState(format!("encode WorkspaceSyncPush: {e}"))),
                };
                let (turn, payload) = match published {
                    Ok(published) => published,
                    Err(e) => {
                        if let Ok(b) = send_resp(GuestFleetResp::Error { message: e.to_string() }) {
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
                            if let Some(turn) = turn {
                                turn.give_back().await;
                            }
                            return Ok(());
                        }
                    }
                }
                if let Some(turn) = turn {
                    turn.give_back().await;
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
                let target_peer_opt: FabricResult<Option<PeerEntry>> = if let Some(ref p) = peer {
                    if p == "local" || p == "self" || self.is_this_node(p).await {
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
                        let peers = self.usable_entries().await;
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
            GuestFleetReq::DnsResolve { name } => {
                let ips = self.resolve_fabric_dns(&name).await;
                if let Ok(b) = send_resp(GuestFleetResp::DnsResolved { ips }) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::LoopbackSync { local_ports } => {
                let caller_vm = vm_id_hex.unwrap_or("unknown");
                self.share_guest_ports(caller_vm, &local_ports).await?;
                let routes = self.ports_for_guest(caller_vm).await?;
                if let Ok(b) = send_resp(GuestFleetResp::LoopbackRoutes(routes)) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::FleetExecBinary {
                target_arch,
                binary_bytes,
                argv,
                env,
                cwd,
                stdin,
                sync_workspace,
            } => {
                let command = VmCommand { argv, cwd, env, ..Default::default() };
                let resp = self
                    .serve_fleet_exec_binary(
                        vm_id_hex,
                        &target_arch,
                        binary_bytes,
                        command,
                        stdin,
                        sync_workspace,
                    )
                    .await;
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::FleetExecInWorkspace { argv, env, cwd, stdin, exec_id, process } => {
                let command = VmCommand {
                    argv,
                    env,
                    cwd: Some(cwd),
                    exec_id: Some(exec_id),
                    process: Some(process),
                    ..Default::default()
                };
                // A peer that knows no request with an input still runs a command without one.
                let stdin = (!stdin.is_empty()).then_some(stdin);
                let resp = self
                    .serve_fleet_exec(vm_id_hex, OffloadTarget::default(), command, stdin, true)
                    .await;
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::FleetExecBinaryProcess {
                target_arch,
                binary_bytes,
                argv,
                env,
                cwd,
                stdin,
                sync_workspace,
                exec_id,
                process,
            } => {
                let command = VmCommand { argv, cwd, env, exec_id, process, ..Default::default() };
                let resp = self
                    .serve_fleet_exec_binary(
                        vm_id_hex,
                        &target_arch,
                        binary_bytes,
                        command,
                        stdin,
                        sync_workspace,
                    )
                    .await;
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::FleetTcpConnect { peer, vm_id, addr } => {
                if let Some(vm) = &vm_id {
                    if let Some(port) = self.port_behind(vm, &addr).await? {
                        let ready = send_resp(GuestFleetResp::StreamReady)
                            .map_err(|e| FabricError::InvalidState(format!("encode StreamReady: {e}")))?;
                        write_framed_bytes(&mut stream, &ready).await?;
                        self.bridge_resumable_client(stream, vm, port, crate::resumable::new_stream_id()).await;
                        return Ok(());
                    }
                }
                let is_local = peer == "local" || peer == "self" || self.is_this_node(&peer).await;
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
                        let mut guest = match self.connect_guest(&vid, &sock).await {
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
                    let connecting = self.links.dial(&target_peer.connect_addr, target_peer.meta.host_id, None, &[]);
                    let mut peer_tcp = match tokio::time::timeout(Duration::from_secs(5), connecting).await {
                        Ok(Ok(t)) => t,
                        Ok(Err(e)) => {
                            if let Ok(b) = send_resp(GuestFleetResp::Error {
                                message: e.to_string(),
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
                    if let Err(e) = self
                        .authorize_peer_reply(&reply, Some(target_peer.meta.host_id))
                        .await
                    {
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
                    let (mut pr, mut pw) = tokio::io::split(peer_tcp);
                    let t1 = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut sr, &mut pw).await;
                        let _ = pw.shutdown().await;
                    });
                    let _ = tokio::io::copy(&mut pr, &mut sw).await;
                    let _ = sw.shutdown().await;
                    let _ = t1.await;
                }
            }
            other @ (GuestFleetReq::SwapWrite { .. }
            | GuestFleetReq::SwapRead { .. }
            | GuestFleetReq::SwapDiscard { .. }
            | GuestFleetReq::PipeExec { .. }
            | GuestFleetReq::FleetUdpExchange { .. }
            | GuestFleetReq::FleetUnixConnect { .. }
            | GuestFleetReq::SwapStream) => {
                let _ = self.handle_m17_guest_req(vm_id_hex, other, &mut stream).await?;
            }
            other @ (GuestFleetReq::CudaRpc { .. }
            | GuestFleetReq::MetalCompute { .. }
            | GuestFleetReq::MetalComputeMulti { .. }) => {
                if let Ok(b) = send_resp(self.call_gpu(vm_id_hex, other).await) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::RootfsImage { epoch } => {
                self.serve_rootfs_image(vm_id_hex, epoch, &mut stream).await?;
            }
            GuestFleetReq::ClusterHeadroom => {
                if let Ok(b) = send_resp(self.cluster_headroom().await.into()) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::PoolStatus => {
                let resp = match self.worker_pool().await {
                    Ok(pool) => pool.status(),
                    Err(e) => GuestFleetResp::Error { message: e.to_string() },
                };
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::PoolExec {
                nodes,
                argv,
                sync_workspace,
            } => {
                let command = VmCommand { argv, ..Default::default() };
                let resp = match self.exec_pool(nodes, command, sync_workspace, 120, vm_id_hex).await {
                    Ok(outcome) => GuestFleetResp::PoolExecResult { results: outcome.into_results() },
                    Err(e) => GuestFleetResp::Error {
                        message: e.to_string(),
                    },
                };
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::PoolExecProcess { nodes, argv, sync_workspace, process } => {
                let command = VmCommand { argv, process: Some(process), ..Default::default() };
                let resp = match self.exec_pool(nodes, command, sync_workspace, 120, vm_id_hex).await {
                    Ok(PoolOutcome { results, not_started }) => {
                        GuestFleetResp::PoolExecProcessResult { results, not_started }
                    }
                    Err(e) => crate::offload::refusal(e, true),
                };
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
            GuestFleetReq::PipeExecProcess { stages, peer_a, peer_b, process } => {
                let resp = self.serve_pipe(vm_id_hex, stages, [peer_a, peer_b], &process).await;
                if let Ok(b) = send_resp(resp) {
                    let _ = write_framed_bytes(&mut stream, &b).await;
                }
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    async fn serve_remote_tcp_tunnel_upgrade(
        &self,
        mut peer_stream: PeerStream,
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
        let allowed = match &req.vm_id {
            Some(vm) => self.check_tenant(env.sender_host_id, vm).await,
            None => self.check_member(env.sender_host_id, "a tunnel to what this host reaches"),
        };
        if let Err(e) = allowed {
            return self.refuse_upgrade(&mut peer_stream, env.request_id, &e).await;
        }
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
            let mut guest = match self.connect_guest(&vid, &sock).await {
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

            let (mut pr, mut pw) = tokio::io::split(peer_stream);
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

            let (mut pr, mut pw) = tokio::io::split(peer_stream);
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

    /// Tell a peer why it does not get the connection that its frame `request_id` asked for.
    #[cfg(unix)]
    pub(crate) async fn refuse_upgrade(
        &self,
        peer_stream: &mut PeerStream,
        request_id: u64,
        why: &FabricError,
    ) -> FabricResult<()> {
        let refusal = sign_peer_frame(&self.identity, request_id, PeerFrameOp::Error, why.to_string().into_bytes());
        let refusal =
            minicbor::to_vec(&refusal).map_err(|e| FabricError::InvalidState(format!("encode a refusal: {e}")))?;
        write_framed_bytes(peer_stream, &refusal).await
    }

    #[cfg(unix)]
    async fn serve_remote_vm_shell_upgrade(
        &self,
        mut peer_stream: PeerStream,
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
        if let Err(e) = self.check_tenant(env.sender_host_id, &req.vm_id_hex).await {
            return self.refuse_upgrade(&mut peer_stream, env.request_id, &e).await;
        }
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
        let mut guest = match self.connect_guest(&req.vm_id_hex, &sock).await {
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
        let command = VmCommand {
            argv: req.argv,
            cwd: req.cwd,
            env: req.env.unwrap_or_default(),
            exec_id: req.exec_id,
            process: req.process,
            root: req.root,
            pid_namespace: req.pid_namespace == Some(true),
            join_pid_namespace: req.join_pid_namespace,
        };
        let terminal = VmTerminal {
            tty: req.tty,
            rows: req.rows,
            cols: req.cols,
        };
        let start_bytes = minicbor::to_vec(command.into_shell_request(terminal))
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

        let (mut pr, mut pw) = tokio::io::split(peer_stream);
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
    async fn serve_vm_shell_upgrade(
        &self,
        mut client: UnixStream,
        vm_id_hex: &str,
        command: VmCommand,
        terminal: VmTerminal,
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
                let owner = match self.resolve_target_peer(&route.owner_node).await {
                    Ok(owner) => owner.meta.host_id,
                    Err(e) => {
                        let err = DaemonControlResp::Error { message: e.to_string() };
                        if let Ok(b) = minicbor::to_vec(&err) {
                            let _ = write_framed_bytes(&mut client, &b).await;
                        }
                        return Ok(());
                    }
                };
                let connecting = self.links.dial(&route.connect_addr, owner, None, &[]);
                let mut peer_tcp = match tokio::time::timeout(Duration::from_secs(5), connecting).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        let err = DaemonControlResp::Error {
                            message: e.to_string(),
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
                let req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
                let op = if command.join_pid_namespace.is_some() {
                    PeerFrameOp::VmShellJoinPidNamespaceRemote
                } else if command.pid_namespace {
                    PeerFrameOp::VmShellPidNamespaceRemote
                } else if command.root.is_some() {
                    PeerFrameOp::VmShellRootRemote
                } else if command.needs_process_shell() {
                    PeerFrameOp::VmShellProcessRemote
                } else {
                    PeerFrameOp::VmShellRemote
                };
                let payload = minicbor::to_vec(&RemoteVmShellReq {
                    vm_id_hex: route.info.vm_id_hex.clone(),
                    argv: command.argv,
                    cwd: command.cwd,
                    tty: terminal.tty,
                    rows: terminal.rows,
                    cols: terminal.cols,
                    env: (!command.env.is_empty()).then_some(command.env),
                    exec_id: command.exec_id,
                    process: command.process,
                    root: command.root,
                    pid_namespace: command.pid_namespace.then_some(true),
                    join_pid_namespace: command.join_pid_namespace,
                })
                .map_err(|e| FabricError::InvalidState(format!("encode {op:?}: {e}")))?;
                let env = sign_peer_frame(&self.identity, req_id, op, payload);
                let raw = minicbor::to_vec(&env)
                    .map_err(|e| FabricError::InvalidState(format!("encode env: {e}")))?;
                write_framed_bytes(&mut peer_tcp, &raw).await?;
                let reply_raw = read_framed_bytes(&mut peer_tcp).await?;
                let reply: PeerFrameEnvelope = minicbor::decode(&reply_raw)
                    .map_err(|e| FabricError::InvalidState(format!("decode shell ack: {e}")))?;
                if let Err(e) = self.authorize_peer_reply(&reply, Some(owner)).await {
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
                let (mut pr, mut pw) = tokio::io::split(peer_tcp);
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
        let mut guest = match self.connect_guest(&local_id, &sock).await {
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
        let req_bytes = minicbor::to_vec(command.into_shell_request(terminal))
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
        if self.stop_dormant(vm_id_hex).await? {
            return Ok(());
        }
        let loc = self.resolve_vm_owner(vm_id_hex).await?;
        let exact_id = match &loc {
            VmLocation::Local(id) => id.clone(),
            VmLocation::Remote(r) => r.info.vm_id_hex.clone(),
        };
        self.vm_stop_by_location(&loc, &exact_id).await
    }

    async fn vm_stop_local(&self, vm_id_hex: &str) -> FabricResult<()> {
        if self.stop_dormant_local(vm_id_hex).await? {
            return Ok(());
        }
        let resolved_id = self
            .resolve_local_vm_id(vm_id_hex)
            .await
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        self.stop_local_vm_internal(&resolved_id, true).await
    }

    pub(crate) fn begin_vm_migration_guard(&self, vm_name: &str) -> FabricResult<MigratingVmGuard> {
        let mut set = self
            .migrating_vms
            .lock()
            .map_err(|_| FabricError::InvalidState("migrating_vms lock poisoned".into()))?;
        if !set.insert(vm_name.to_string()) {
            return Err(FabricError::InvalidState(format!(
                "vm '{vm_name}' migration already in progress"
            )));
        }
        Ok(MigratingVmGuard {
            set: Arc::clone(&self.migrating_vms),
            vm_name: vm_name.to_string(),
        })
    }

    pub(crate) fn is_vm_migrating(&self, vm_name: &str) -> bool {
        self.migrating_vms
            .lock()
            .is_ok_and(|set| set.contains(vm_name))
    }

    pub(crate) async fn stop_local_vm_after_migration(&self, vm_id_hex: &str) -> FabricResult<()> {
        // The GPU session has gone with the VM.
        self.gpu_sessions.let_go(vm_id_hex);
        self.stop_local_vm_internal_mode(vm_id_hex, false, false).await
    }

    pub(crate) async fn stop_local_vm_internal(
        &self,
        vm_id_hex: &str,
        forget_persistent: bool,
    ) -> FabricResult<()> {
        self.stop_local_vm_internal_mode(vm_id_hex, forget_persistent, true)
            .await
    }

    pub(crate) async fn stop_local_vm_internal_mode(
        &self,
        vm_id_hex: &str,
        forget_persistent: bool,
        graceful_guest_and_sync: bool,
    ) -> FabricResult<()> {
        let leased = {
            let vms = self.vms.lock().await;
            vms.get(vm_id_hex).and_then(|vm| vm.info.vm_name.clone().filter(|_| vm.info.persistent == Some(true)))
        };
        // Its lease is renewed until nothing of it runs any more.
        let _lease = leased.as_deref().map(|name| self.vm_leases.busy(name));
        let vm = self
            .vms
            .lock()
            .await
            .remove(vm_id_hex)
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        self.rootfs_images.lock().await.remove(vm_id_hex);
        if let Some(ref name) = vm.info.vm_name {
            if let Err(refused) = self.disarm_active_shadow_session(name, "vm-stop").await {
                eprintln!("fabricd: '{name}' stops, and its shadow can still be promoted: {refused}");
                let mig_id = self.shadow_sessions.lock().await.get(name).map(|st| st.mig_id.clone());
                if let Some(mig_id) = mig_id {
                    self.drop_active_shadow_session(name, &mig_id).await;
                }
            }
        }
        self.forget_suspended_standby(vm.vm_id);
        if forget_persistent && vm.info.persistent == Some(true) {
            let key = vm.info.vm_name.as_deref().unwrap_or(vm_id_hex);
            self.remove_persistent_vm_record(key);
        }
        if let Some(name) = vm.info.vm_name.as_deref().filter(|_| forget_persistent) {
            self.revoke_cluster_lease(name).await;
        }
        // Only the guest agent, which needs Unix, shares ports.
        #[cfg(unix)]
        if let Err(e) = self.share_guest_ports(vm_id_hex, &[]).await {
            eprintln!("fabricd: ports of the guest of microVM {vm_id_hex}: {e}");
        }
        // A microVM that moved to another host is still reached by its name, and so is one that goes dormant.
        let goes_dormant = vm.info.vm_name.as_deref().is_some_and(|name| self.sessions.is_moving(name));
        if graceful_guest_and_sync && !goes_dormant {
            let name = vm.info.vm_name.as_deref().unwrap_or(vm_id_hex);
            if let Err(e) = self.unpublish_ports_of(name).await {
                eprintln!("fabricd: ports of microVM {name}: {e}");
            }
        }
        if let Some(stop) = vm.fleet_shutdown {
            stop.stop();
        }
        if let Some(ref fsock) = vm.fleet_socket {
            let _ = fs::remove_file(fsock);
        }
        #[cfg(unix)]
        if graceful_guest_and_sync && vm.interactive {
            if let Some(ref sock) = vm.vsock_socket {
                if let Ok(mut s) =
                    Self::vsock_connect_stream(sock, GUEST_AGENT_VSOCK_PORT, Duration::from_secs(1)).await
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
        let res = if let Some(ref api_sock) = vm.live_core_vmm_sock {
            let _ = self.core_vmm_driver.stop(vm_id_hex).await;
            let _ = fs::remove_file(api_sock);
            if let Some(ref ns) = vm.core_vmm_net_socket {
                let _ = fs::remove_file(ns);
            }
            if let Some(ref vs) = vm.vsock_socket {
                let _ = fs::remove_file(vs);
            }
            self.remove_core_vmm_slot_dir(vm_id_hex);
            Ok(())
        } else if let Some(vz) = vm.live_vz {
            let _ = tokio::task::spawn_blocking(move || vz.stop()).await;
            let unlinked = self.remove_linked_files(vm_id_hex);
            self.slots.release(vm.vm_id).await.and(unlinked)
        } else {
            self.slots.release(vm.vm_id).await
        };
        self.forget_packets(vm_id_hex).await;
        let swap = self.release_swap(vm_id_hex).await;
        let gpu = self.end_gpu_session(vm_id_hex).await;
        if let Some(ref eph) = vm.ephemeral_rootfs {
            let _ = fs::remove_file(eph);
        }
        // Whoever lets a session go dormant has to know whether its disk is stored, and so stores it.
        if graceful_guest_and_sync && !goes_dormant && vm.info.persistent == Some(true) {
            if let Some(ref vm_name) = vm.info.vm_name {
                let _ = self.sync_durable_disk_once(vm_name).await;
            }
        }
        if let Some(name) = leased {
            if forget_persistent {
                self.give_up_vm_lease(&name).await;
            } else if !(graceful_guest_and_sync && goes_dormant) {
                // After a stop of the daemon the microVM starts here again, and otherwise another host may have it. Whoever lets a session go dormant still writes its disk.
                self.vm_leases.stop_renewing(&name, graceful_guest_and_sync).await;
            }
        }
        res.and(swap).and(gpu)
    }

    /// Gracefully shut down all local microVMs so persistent ext4 rootfs disks flush cleanly
    /// while preserving `persistent-vms.json` for automatic startup reconciliation.
    pub async fn stop_all_local_vms_for_shutdown(&self) {
        let ids: Vec<String> = self.vms.lock().await.keys().cloned().collect();
        for id in ids {
            let _ = self.stop_local_vm_internal(&id, false).await;
        }
    }

    /// Takes the tunnel between virtual machines down, if this host has one.
    pub async fn close_tunnel(&self) {
        if let Some(tunnel) = self.tunnel.lock().await.take() {
            tunnel.close().await;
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

    /// The key that this host encrypts the keys of its own sessions with. It follows from the secret half of the identity of the host, so no other host can make it.
    pub(crate) fn derive_standalone_kek(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key(
            "fabric/roaming/daemon-standalone-kek",
            &*Zeroizing::new(self.identity.signing_key().to_bytes()),
        ))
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

    async fn daemon_roaming_untether(
        &self,
        session_id: &str,
        hydration_dir: Option<&str>,
        ttl_ms: Option<u64>,
    ) -> FabricResult<(Digest32, Vec<String>)> {
        let id = Self::parse_roaming_session_id(session_id);
        let standalone_kek = self.derive_standalone_kek();
        if self.roaming.get_session(id).is_err() {
            let mut dek = Zeroizing::new([0u8; 32]);
            getrandom::fill(dek.as_mut())
                .map_err(|e| FabricError::InvalidState(format!("no randomness for a session key: {e}")))?;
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
        let mut vaults = self.session_vaults.lock().await;
        // Before the session leaves, because it may not reach the holders any more after that.
        let fleet_kek = match vaults.get(&id) {
            Some(vault) => Some(self.open_session_vault(id, vault).await?),
            None => None,
        };
        let receipt = match hydration_dir {
            Some(dir) => self.roaming.untether_to_disk(id, Path::new(dir), now)?,
            None => self.roaming.untether(id, now)?,
        };
        if let Some(fleet_kek) = fleet_kek {
            self.roaming.take_key_home(id, fleet_kek.as_bytes(), &standalone_kek)?;
            if let Some(vault) = vaults.remove(&id) {
                self.drop_session_vault(id, &vault).await;
            }
        }
        self.persist_roaming_state(session_id, id, receipt.phase, hydration_dir)?;
        Ok((receipt.hydrated_cas_root, receipt.stripped_vault_secret_refs))
    }

    async fn daemon_roaming_tether(
        &self,
        session_id: &str,
        target_fabric_id_hex: &str,
        hydration_dir: Option<&str>,
        explicit_approval: bool,
    ) -> FabricResult<DaemonControlResp> {
        let id = Self::parse_roaming_session_id(session_id);
        let target_fabric = FabricId::from_hex(target_fabric_id_hex)?;
        let standalone_kek = self.derive_standalone_kek();
        let sk = self.identity.signing_key();
        let own_key = sk.verifying_key();
        let invite = FleetPolicy::load(&self.config.state_dir)?.invite(target_fabric).sign(&sk)?;
        let owned_hosts = self.owned_hosts().await;
        let admission = TetherAdmission {
            session_id: id,
            target_fabric_id: target_fabric,
            explicit_user_approval: explicit_approval,
            fleet_invite: &invite,
            fleet_verifying_key: &own_key,
            host: self.identity.host_id,
            owned_hosts: &owned_hosts,
            // The microVM of a session runs on where it is.
            start: TetherStart::Live,
            evidence: None,
            now_boot: BootTime::now(),
        };
        // Before the vaults change, so that a session that is refused keeps the one that it has.
        self.roaming.admit(&admission)?;
        let mut vaults = self.session_vaults.lock().await;
        // A session that changes from one fleet to another.
        if let Some(vault) = vaults.get(&id) {
            let fleet_kek = self.open_session_vault(id, vault).await?;
            self.roaming.take_key_home(id, fleet_kek.as_bytes(), &standalone_kek)?;
            vaults.remove(&id);
        }
        let (fleet_kek, vault) = self.create_session_vault(id).await?;
        let keys = TetherKeys { standalone_kek: &standalone_kek, fleet_kek: fleet_kek.as_bytes() };
        let tethered = match hydration_dir {
            Some(dir) => self.roaming.tether_from_disk(Path::new(dir), &admission, &keys),
            None => self.roaming.tether(&admission, &keys),
        };
        let receipt = match tethered {
            Ok(receipt) => receipt,
            Err(e) => {
                self.drop_session_vault(id, &vault).await;
                return Err(e);
            }
        };
        vaults.insert(id, vault);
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

/// Compute a deterministic BLAKE3 hash over the directories and regular files of a workspace, with their modes and the owners that `owners` has for them.
pub fn compute_local_ws_hash(ws_dir: &Path, owners: OwnerStore) -> FabricResult<Digest32> {
    Ok(WorkspaceState::read(ws_dir, owners)?.hash())
}

/// Compute 1 MiB BLAKE3 block hashes for a persistent ext4 rootfs image.
pub fn compute_file_block_hashes(path: &Path) -> FabricResult<(u64, Vec<Digest32>)> {
    use std::io::Read;
    let mut f = fs::File::open(path)
        .map_err(|e| FabricError::Transport(format!("open {}: {e}", path.display())))?;
    let total_size = f
        .metadata()
        .map_err(|e| FabricError::Transport(format!("stat {}: {e}", path.display())))?
        .len();
    let mut hashes = Vec::new();
    let mut buf = vec![0u8; ROOTFS_BLOCK_SIZE];
    loop {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = f
                .read(&mut buf[filled..])
                .map_err(|e| FabricError::Transport(format!("read {}: {e}", path.display())))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        hashes.push(Digest32(*blake3::hash(&buf[..filled]).as_bytes()));
        if filled < buf.len() {
            break;
        }
    }
    Ok((total_size, hashes))
}

/// Indexed 1 MiB file blocks returned by [`read_file_blocks`] alongside the total image length.
pub type ReadBlocksResult = (u64, Vec<(u64, Vec<u8>)>);

/// Read specific 1 MiB blocks from a persistent ext4 rootfs image.
pub fn read_file_blocks(path: &Path, indices: &[u64]) -> FabricResult<ReadBlocksResult> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = fs::File::open(path)
        .map_err(|e| FabricError::Transport(format!("open {}: {e}", path.display())))?;
    let total_size = f
        .metadata()
        .map_err(|e| FabricError::Transport(format!("stat {}: {e}", path.display())))?
        .len();
    let mut out = Vec::with_capacity(indices.len());
    for &idx in indices {
        let offset = idx.saturating_mul(ROOTFS_BLOCK_SIZE as u64);
        if offset >= total_size {
            continue;
        }
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| FabricError::Transport(format!("seek {}: {e}", path.display())))?;
        let to_read = (total_size - offset).min(ROOTFS_BLOCK_SIZE as u64) as usize;
        let mut buf = vec![0u8; to_read];
        f.read_exact(&mut buf)
            .map_err(|e| FabricError::Transport(format!("read block {idx}: {e}")))?;
        out.push((idx, buf));
    }
    Ok((total_size, out))
}

/// Apply 1 MiB dirty block deltas to a persistent ext4 rootfs image and truncate/extend to `total_size`.
pub fn apply_block_deltas(
    path: &Path,
    total_size: u64,
    blocks: &[(u64, &[u8])],
) -> FabricResult<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| FabricError::Transport(format!("open write {}: {e}", path.display())))?;
    for &(idx, data) in blocks {
        let offset = idx.saturating_mul(ROOTFS_BLOCK_SIZE as u64);
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| FabricError::Transport(format!("seek {}: {e}", path.display())))?;
        f.write_all(data)
            .map_err(|e| FabricError::Transport(format!("write block {idx}: {e}")))?;
    }
    f.set_len(total_size)
        .map_err(|e| FabricError::Transport(format!("set_len {}: {e}", path.display())))?;
    f.sync_all()
        .map_err(|e| FabricError::Transport(format!("sync {}: {e}", path.display())))?;
    Ok(())
}

/// Fail with `Unsupported` unless the daemon at `socket_path` understands every field that `request` sets. It would skip what it does not: run a command as another user, in another root or among other processes, or enroll a host without its owner.
#[cfg(unix)]
async fn check_understood(socket_path: &Path, request: &DaemonControlReq) -> FabricResult<()> {
    let needed = crate::capabilities::needed_by(request)?;
    if needed.is_empty() {
        return Ok(());
    }
    let answer = exchange_with_daemon(socket_path, &DaemonControlReq::Status).await?;
    let DaemonControlResp::Status(status) = answer else {
        return Err(FabricError::Transport(format!("unexpected status response: {answer:?}")));
    };
    let known = status.capabilities.unwrap_or_default();
    match needed.iter().find(|name| !known.iter().any(|known| known == *name)) {
        Some(name) => Err(FabricError::Unsupported(format!(
            "daemon {} does not report {name}",
            status.node_name
        ))),
        None => Ok(()),
    }
}

/// Open a streaming bidirectional `ShellFrame` socket for an interactive VM shell session. Fails with `Unsupported` if the daemon does not understand everything `command` has.
#[cfg(unix)]
pub async fn open_daemon_vm_shell(
    socket_path: &Path,
    vm_id_hex: &str,
    command: VmCommand,
    terminal: VmTerminal,
) -> FabricResult<UnixStream> {
    let req = DaemonControlReq::VmShell {
        vm_id_hex: vm_id_hex.to_string(),
        argv: command.argv,
        cwd: command.cwd,
        tty: terminal.tty,
        rows: terminal.rows,
        cols: terminal.cols,
        env: (!command.env.is_empty()).then_some(command.env),
        exec_id: command.exec_id,
        process: command.process,
        root: command.root,
        pid_namespace: command.pid_namespace.then_some(true),
        join_pid_namespace: command.join_pid_namespace,
    };
    check_understood(socket_path, &req).await?;
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| FabricError::Transport(format!("connect {}: {e}", socket_path.display())))?;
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

/// Send a single `DaemonControlReq` over the local `fabricd.sock` Unix domain socket. Fails with `Unsupported` if the daemon does not understand every field that `req` sets.
#[cfg(unix)]
pub async fn send_daemon_request(
    socket_path: &Path,
    req: &DaemonControlReq,
) -> FabricResult<DaemonControlResp> {
    check_understood(socket_path, req).await?;
    exchange_with_daemon(socket_path, req).await
}

#[cfg(unix)]
async fn exchange_with_daemon(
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
pub(crate) mod tests {
    use super::*;
    use crate::enrolment::tests::signed_ownership;
    use crate::membership::tests::found_one_fabric;
    #[cfg(unix)]
    use crate::peer_paths::tests::near_once_open;
    #[cfg(unix)]
    use fabric_schema::exec::{DroppedCapabilities, ResourceLimit, SignalState};

    #[cfg(unix)]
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
        found_one_fabric(tmp.path(), &["node-a", "node-b"]);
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
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();
        daemon_a.enroll_peer(daemon_b.identity().host_id).await.unwrap();
        daemon_b.enroll_peer(daemon_a.identity().host_id).await.unwrap();
        daemon_b.join_peer(&daemon_a.listen_addr().to_string()).await.unwrap();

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
            unmodified: false,
            enable_gpu: false,
            consumer: None,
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
        let room = daemon_a.admit_guest(None, 1, 256 << 20).await.unwrap();
        daemon_a.vms.lock().await.insert(
            fake_hex.clone(),
            TrackedDaemonVm {
                vm_id: fake_id,
                room,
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
                    unmodified: Some(false),
                    enable_gpu: Some(false),
                    wg_vip: None,
                    standby_shadow: None,
                    durable_disk_root_hex: None,
                    guest_ip: None,
                },
                live_ch: false,
                live_core_vmm_sock: None,
                core_vmm_net_socket: None,
                core_vmm_cmdline: None,
                guest_origin: None,
                vz_outcome: None,
                live_vz: None,
                vsock_socket: None,
                fleet_socket: None,
                fleet_shutdown: None,
                workspace_dir: None,
                ephemeral_rootfs: None,
                interactive: false,
                binds: VmBinds::default(),
                last_synced_ws_root: Arc::new(AsyncMutex::new(None)),
                last_local_ws_hash: Arc::new(AsyncMutex::new(None)),
                workspace_log: Arc::default(),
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

    async fn send_signed_peer_op(
        addr: SocketAddr,
        sender: &HostIdentityAnchor,
        request_id: u64,
        op: PeerFrameOp,
        payload: Vec<u8>,
    ) -> PeerFrameEnvelope {
        let anyone = PeerLinks::new(sender).expect("a certificate");
        let mut stream = anyone.dial_anyone(&addr.to_string()).await.expect("connect to the peer");
        let env = sign_peer_frame(sender, request_id, op, payload);
        let raw = minicbor::to_vec(&env).expect("encode envelope");
        write_framed_bytes(&mut stream, &raw)
            .await
            .expect("write envelope");
        let reply_raw = read_framed_bytes(&mut stream)
            .await
            .expect("read reply envelope");
        minicbor::decode(&reply_raw).expect("decode reply envelope")
    }

    #[tokio::test]
    async fn unenrolled_peer_is_refused_for_all_ops_including_hello_and_upgrades() {
        let tmp = tempfile::tempdir().unwrap();
        let daemon = FabricDaemon::start(DaemonConfig {
            state_dir: tmp.path().join("srv"),
            node_name: "srv".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: tmp.path().join("srv.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();
        let addr = daemon.listen_addr();

        let outsider_dir = tempfile::tempdir().unwrap();
        let outsider = load_or_create_host_identity(outsider_dir.path(), "outsider").unwrap();
        let outsider_meta = PeerMeta {
            node_name: "outsider".into(),
            host_id: outsider.host_id,
            hw_pubkey: outsider.hw_pubkey,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            clock_source: ClockSourceKind::host_default(),
            listen_addr: "127.0.0.1:1".into(),
            runtimes: None,
            gpus: None,
            default_kernel: None,
            default_initrd: None,
            cpu_cores: None,
            mem_total_bytes: None,
            default_rootfs: None,
            underlays: None,
            mem_free_bytes: None,
            psi_mem_some_avg10_bp: None,
            psi_cpu_some_avg10_bp: None,
            warm_slots_ready: None,
            capabilities: None,
            guests: None,
            fabric_id: None,
            tunnel: None,
            storage_domain: None,
            core_vmm: None,
            wifi_interfaces: None,
            site: None,
            power_domain: None,
            asn: None,
        };

        let cases: Vec<(PeerFrameOp, Vec<u8>)> = vec![
            (
                PeerFrameOp::PeerHello,
                minicbor::to_vec(&outsider_meta).unwrap(),
            ),
            (
                PeerFrameOp::ExecRun,
                minicbor::to_vec(ExecRunPayload {
                    command: vec!["/bin/echo".into(), "refused".into()],
                    timeout_secs: 5,
                    workspace_manifest: None,
                    source_vm_name: None,
                    rootfs_digest: None,
                    rootfs_epoch: None,
                    env: None,
                    cwd: None,
                    gpu_native: None,
                    exec_id: None,
                    process: None,
                    stdin: None,
                    attestation: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::ExecBinaryRemote,
                minicbor::to_vec(ExecBinaryPayload {
                    binary_bytes: b"stub".to_vec(),
                    argv: vec!["stub".into()],
                    env: Vec::new(),
                    cwd: None,
                    stdin: Vec::new(),
                    workspace_manifest: None,
                    exec_id: None,
                    process: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::ExecRunProcess,
                minicbor::to_vec(ExecRunPayload {
                    command: vec!["/bin/echo".into(), "refused".into()],
                    timeout_secs: 5,
                    workspace_manifest: None,
                    source_vm_name: None,
                    rootfs_digest: None,
                    rootfs_epoch: None,
                    env: None,
                    cwd: None,
                    gpu_native: None,
                    exec_id: None,
                    process: Some(ProcessAttributes::default()),
                    stdin: None,
                    attestation: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::ExecBinaryProcessRemote,
                minicbor::to_vec(ExecBinaryPayload {
                    binary_bytes: b"stub".to_vec(),
                    argv: vec!["stub".into()],
                    env: Vec::new(),
                    cwd: None,
                    stdin: Vec::new(),
                    workspace_manifest: None,
                    exec_id: None,
                    process: Some(ProcessAttributes::default()),
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::PipeCutThrough,
                minicbor::to_vec(crate::daemon_m17::PipeStageReq {
                    argv: vec!["/bin/echo".into(), "refused".into()],
                    stdin: Vec::new(),
                    timeout_secs: 5,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::UdpExchangeRemote,
                minicbor::to_vec(crate::daemon_m17::UdpExchangeReq {
                    port: 1,
                    payload: b"ping".to_vec(),
                })
                .unwrap(),
            ),
            (PeerFrameOp::PeerList, Vec::new()),
            (
                PeerFrameOp::CasPutChunk,
                minicbor::to_vec(CasPutChunkPayload {
                    digest: Digest32(*blake3::hash(b"data").as_bytes()),
                    data: b"data".to_vec(),
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::CasGetChunk,
                minicbor::to_vec(Digest32([0u8; 32])).unwrap(),
            ),
            (PeerFrameOp::VmListRemote, Vec::new()),
            (
                PeerFrameOp::PeerTcpTunnel,
                minicbor::to_vec(PeerTcpTunnelReq {
                    vm_id: None,
                    addr: "127.0.0.1:22".into(),
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmShellRemote,
                minicbor::to_vec(RemoteVmShellReq {
                    vm_id_hex: "missing".into(),
                    argv: vec!["/bin/sh".into()],
                    cwd: None,
                    tty: Some(false),
                    rows: None,
                    cols: None,
                    env: None,
                    exec_id: None,
                    process: None,
                    root: None,
                    pid_namespace: None,
                    join_pid_namespace: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmExecProcessRemote,
                minicbor::to_vec(RemoteVmExecReq {
                    vm_id_hex: "missing".into(),
                    argv: vec!["/bin/echo".into(), "refused".into()],
                    cwd: None,
                    env: Vec::new(),
                    stdin: Vec::new(),
                    exec_id: None,
                    process: Some(ProcessAttributes::default()),
                    root: None,
                    pid_namespace: None,
                    join_pid_namespace: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmShellProcessRemote,
                minicbor::to_vec(RemoteVmShellReq {
                    vm_id_hex: "missing".into(),
                    argv: vec!["/bin/sh".into()],
                    cwd: None,
                    tty: Some(false),
                    rows: None,
                    cols: None,
                    env: None,
                    exec_id: None,
                    process: Some(ProcessAttributes::default()),
                    root: None,
                    pid_namespace: None,
                    join_pid_namespace: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmExecRootRemote,
                minicbor::to_vec(RemoteVmExecReq {
                    vm_id_hex: "missing".into(),
                    argv: vec!["/bin/echo".into(), "refused".into()],
                    cwd: None,
                    env: Vec::new(),
                    stdin: Vec::new(),
                    exec_id: None,
                    process: None,
                    root: Some("/".into()),
                    pid_namespace: Some(true),
                    join_pid_namespace: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmShellRootRemote,
                minicbor::to_vec(RemoteVmShellReq {
                    vm_id_hex: "missing".into(),
                    argv: vec!["/bin/sh".into()],
                    cwd: None,
                    tty: Some(false),
                    rows: None,
                    cols: None,
                    env: None,
                    exec_id: None,
                    process: None,
                    root: Some("/".into()),
                    pid_namespace: Some(true),
                    join_pid_namespace: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmExecPidNamespaceRemote,
                minicbor::to_vec(RemoteVmExecReq {
                    vm_id_hex: "missing".into(),
                    argv: vec!["/bin/echo".into(), "refused".into()],
                    cwd: None,
                    env: Vec::new(),
                    stdin: Vec::new(),
                    exec_id: None,
                    process: None,
                    root: Some("/".into()),
                    pid_namespace: Some(true),
                    join_pid_namespace: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmShellPidNamespaceRemote,
                minicbor::to_vec(RemoteVmShellReq {
                    vm_id_hex: "missing".into(),
                    argv: vec!["/bin/sh".into()],
                    cwd: None,
                    tty: Some(false),
                    rows: None,
                    cols: None,
                    env: None,
                    exec_id: None,
                    process: None,
                    root: Some("/".into()),
                    pid_namespace: Some(true),
                    join_pid_namespace: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmExecJoinPidNamespaceRemote,
                minicbor::to_vec(RemoteVmExecReq {
                    vm_id_hex: "missing".into(),
                    argv: vec!["/bin/echo".into(), "refused".into()],
                    cwd: None,
                    env: Vec::new(),
                    stdin: Vec::new(),
                    exec_id: None,
                    process: None,
                    root: Some("/".into()),
                    pid_namespace: None,
                    join_pid_namespace: Some(GuestExecId([1; 16])),
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmShellJoinPidNamespaceRemote,
                minicbor::to_vec(RemoteVmShellReq {
                    vm_id_hex: "missing".into(),
                    argv: vec!["/bin/sh".into()],
                    cwd: None,
                    tty: Some(false),
                    rows: None,
                    cols: None,
                    env: None,
                    exec_id: None,
                    process: None,
                    root: Some("/".into()),
                    pid_namespace: None,
                    join_pid_namespace: Some(GuestExecId([1; 16])),
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmSignalRemote,
                minicbor::to_vec(RemoteVmSignalReq {
                    vm_id_hex: "missing".into(),
                    exec_id: GuestExecId([1; 16]),
                    signal: 15,
                    all: false,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::VmTcpProxy,
                minicbor::to_vec(crate::ssh_proxy::VmTcpProxyReq {
                    vm_name_or_id: "default".into(),
                    port: 22,
                    stream_id: [1u8; 16],
                    resume_key: None,
                    resume: None,
                    ack_seq: None,
                    resume_mac: None,
                })
                .unwrap(),
            ),
            (
                PeerFrameOp::CoreVmmNetBridge,
                minicbor::to_vec(crate::daemon_m21::CoreVmmNetBridgeReq {
                    vm_name_or_id: "default".into(),
                })
                .unwrap(),
            ),
        ];

        for (idx, (op, payload)) in cases.into_iter().enumerate() {
            let reply = send_signed_peer_op(addr, &outsider, idx as u64 + 1, op, payload).await;
            assert_eq!(
                reply.op,
                PeerFrameOp::Error,
                "expected Error for unenrolled {op:?}, got {:?}",
                reply.op
            );
            let msg = String::from_utf8_lossy(&reply.payload);
            assert!(
                msg.contains("not an enrolled"),
                "expected enrollment denial for {op:?}, got: {msg}"
            );
        }

        // Self-signed frame claiming the daemon's own identity must also be refused.
        let self_reply = send_signed_peer_op(
            addr,
            daemon.identity(),
            999,
            PeerFrameOp::PeerList,
            Vec::new(),
        )
        .await;
        assert_eq!(self_reply.op, PeerFrameOp::Error);
        assert!(
            daemon.status().await.unwrap().peers.is_empty(),
            "PeerHello must not enrol an unknown peer"
        );
        daemon.shutdown();
    }

    #[tokio::test]
    #[ignore = "requires FABRIC_PROBE_ADDR=<host:port> live fabricd target"]
    async fn probe_unenrolled_peer_refused_live() {
        let raw_addr = std::env::var("FABRIC_PROBE_ADDR").expect("FABRIC_PROBE_ADDR");
        let addr: SocketAddr = tokio::net::lookup_host(&raw_addr)
            .await
            .expect("resolve FABRIC_PROBE_ADDR")
            .next()
            .expect("resolved addr");

        let tmp = tempfile::tempdir().unwrap();
        let probe = load_or_create_host_identity(tmp.path(), "probe").unwrap();
        let probe_meta = PeerMeta {
            node_name: "probe".into(),
            host_id: probe.host_id,
            hw_pubkey: probe.hw_pubkey,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            clock_source: ClockSourceKind::host_default(),
            listen_addr: "127.0.0.1:1".into(),
            runtimes: None,
            gpus: None,
            default_kernel: None,
            default_initrd: None,
            cpu_cores: None,
            mem_total_bytes: None,
            default_rootfs: None,
            underlays: None,
            mem_free_bytes: None,
            psi_mem_some_avg10_bp: None,
            psi_cpu_some_avg10_bp: None,
            warm_slots_ready: None,
            capabilities: None,
            guests: None,
            fabric_id: None,
            tunnel: None,
            storage_domain: None,
            core_vmm: None,
            wifi_interfaces: None,
            site: None,
            power_domain: None,
            asn: None,
        };

        let ops = vec![
            (PeerFrameOp::PeerHello, minicbor::to_vec(&probe_meta).unwrap()),
            (
                PeerFrameOp::ExecRun,
                minicbor::to_vec(ExecRunPayload {
                    command: vec!["/usr/bin/id".into()],
                    timeout_secs: 5,
                    workspace_manifest: None,
                    source_vm_name: None,
                    rootfs_digest: None,
                    rootfs_epoch: None,
                    env: None,
                    cwd: None,
                    gpu_native: None,
                    exec_id: None,
                    process: None,
                    stdin: None,
                    attestation: None,
                })
                .unwrap(),
            ),
            (PeerFrameOp::PeerList, Vec::new()),
            (
                PeerFrameOp::PeerTcpTunnel,
                minicbor::to_vec(PeerTcpTunnelReq {
                    vm_id: None,
                    addr: "127.0.0.1:22".into(),
                })
                .unwrap(),
            ),
        ];
        for (idx, (op, payload)) in ops.into_iter().enumerate() {
            let reply = send_signed_peer_op(addr, &probe, idx as u64 + 1, op, payload).await;
            let msg = String::from_utf8_lossy(&reply.payload).to_string();
            assert_eq!(
                reply.op,
                PeerFrameOp::Error,
                "live {raw_addr} accepted unenrolled {op:?}: {msg}"
            );
            assert!(
                msg.contains("not an enrolled"),
                "live {raw_addr} {op:?} unexpected error: {msg}"
            );
        }
        println!("PROBE_OK addr={raw_addr}");
    }

    #[tokio::test]
    async fn enrolled_peer_allowed_revoked_and_persisted_across_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("a");
        let dir_b = tmp.path().join("b");
        found_one_fabric(tmp.path(), &["a", "b"]);
        let a = FabricDaemon::start(DaemonConfig {
            state_dir: dir_a.clone(),
            node_name: "alpha".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir_a.join("a.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();
        let b = FabricDaemon::start(DaemonConfig {
            state_dir: dir_b.clone(),
            node_name: "beta".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir_b.join("b.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();

        assert!(b.join_peer(&a.listen_addr().to_string()).await.is_err());
        a.enroll_peer(b.identity().host_id).await.unwrap();
        b.enroll_peer(a.identity().host_id).await.unwrap();
        b.join_peer(&a.listen_addr().to_string()).await.unwrap();
        a.join_peer(&b.listen_addr().to_string()).await.unwrap();

        let out = a
            .exec_remote(
                Some("beta".into()),
                vec!["/bin/echo".into(), "ok".into()],
                10,
            )
            .await;
        if cfg!(unix) {
            let out = out.unwrap();
            assert_eq!(out.exit_code, 0);
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");
        } else {
            let refused = matches!(&out, Err(e) if e.to_string().contains("no process sandbox"));
            assert!(refused, "{out:?}");
        }

        // Revocation takes effect immediately on active peer state and incoming frames.
        a.revoke_peer(b.identity().host_id).await.unwrap();
        assert!(a.status().await.unwrap().peers.is_empty());
        let refused = send_signed_peer_op(
            a.listen_addr(),
            b.identity(),
            77,
            PeerFrameOp::PeerList,
            Vec::new(),
        )
        .await;
        assert_eq!(refused.op, PeerFrameOp::Error);

        // Enrollment persists across daemon restart.
        let b_id = b.identity().host_id;
        let a_id = a.identity().host_id;
        b.shutdown();
        let b2 = FabricDaemon::start(DaemonConfig {
            state_dir: dir_b,
            node_name: "beta".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: tmp.path().join("b2.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();
        assert!(b2.is_peer_enrolled(&a_id).await);
        assert_eq!(b2.identity().host_id, b_id);

        a.shutdown();
        b2.shutdown();
    }

    /// Bytes whose 4 KiB chunks all differ, long enough that the manifest listing them needs several chunks of its own.
    #[cfg(unix)]
    fn payload_with_a_long_manifest() -> Vec<u8> {
        let chunks = 4 * CAS_CHUNK_BYTES / size_of::<Digest32>();
        (0..chunks as u32)
            .flat_map(|chunk| chunk.to_le_bytes().repeat(CAS_CHUNK_BYTES / size_of::<u32>()))
            .collect()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_object_whose_manifest_exceeds_one_chunk_is_read_back_here_and_by_a_peer() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        a.peers.lock().await.clear();
        let payload = payload_with_a_long_manifest();
        let (digest, payload_digest, replicated) = a.cas_put(&payload).await.unwrap();
        assert_eq!(replicated, 0, "nothing may reach the peer ahead of its read");
        assert_eq!(payload_digest, Digest32(*blake3::hash(&payload).as_bytes()));
        assert!(a.cas_get(digest).await.unwrap() == payload);
        for chunk in a.read_cas_object(digest).await.unwrap().chunks {
            assert!(a.chunk_here(chunk).await.unwrap().len() <= CAS_CHUNK_BYTES);
        }

        assert!(b.cas_get(digest).await.unwrap() == payload);
        a.shutdown();
        b.shutdown();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_replicated_object_is_whole_on_a_peer_that_can_reach_no_one() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        a.peers.lock().await.clear();
        let payload = payload_with_a_long_manifest();
        let (digest, _, _) = a.cas_put(&payload).await.unwrap();
        a.join_peer(&b.listen_addr().to_string()).await.unwrap();
        let peer = a.resolve_target_peer("b").await.unwrap();
        a.replicate_object_to_peer(&peer, digest).await.unwrap();

        a.shutdown();
        b.peers.lock().await.clear();
        assert!(b.cas_get(digest).await.unwrap() == payload);
        b.shutdown();
    }

    /// The wire format before commands carried process state and enrolments an owner, as a peer or client built then encodes it.
    #[derive(Debug, PartialEq, Encode, Decode)]
    enum EarlierControlReq {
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
        #[n(30)]
        EnrollPeer {
            #[n(0)]
            host_id_hex: String,
        },
    }

    #[test]
    fn requests_without_later_fields_keep_their_encoding() {
        let exec = EarlierControlReq::VmExec {
            vm_id_hex: "vm".into(),
            argv: vec!["id".into()],
            cwd: None,
            env: vec![("A".into(), "1".into())],
            stdin: b"in".to_vec(),
        };
        let shell = EarlierControlReq::VmShell {
            vm_id_hex: "vm".into(),
            argv: vec!["sh".into()],
            cwd: Some("/".into()),
            tty: Some(true),
            rows: Some(1),
            cols: Some(2),
        };
        let enroll = EarlierControlReq::EnrollPeer { host_id_hex: "ab".repeat(32) };
        for earlier in [exec, shell, enroll] {
            let bytes = minicbor::to_vec(&earlier).unwrap();
            let now: DaemonControlReq = minicbor::decode(&bytes).unwrap();
            assert_eq!(minicbor::to_vec(&now).unwrap(), bytes, "{earlier:?}");
        }
    }

    /// Request index and the encoded field at `position` of a control request.
    fn wire_field(request: &DaemonControlReq, position: usize) -> (u32, Vec<u8>) {
        let bytes = minicbor::to_vec(request).unwrap();
        let mut decoder = minicbor::Decoder::new(&bytes);
        assert_eq!(decoder.array().unwrap(), Some(2));
        let index = decoder.u32().unwrap();
        assert!(decoder.array().unwrap().unwrap() > position as u64);
        for _ in 0..position {
            decoder.skip().unwrap();
        }
        let start = decoder.position();
        decoder.skip().unwrap();
        (index, bytes[start..decoder.position()].to_vec())
    }

    /// Clients outside this repository encode these requests themselves, so the places of the fields are fixed.
    #[test]
    fn later_fields_and_signals_have_fixed_places_on_the_wire() {
        let id = GuestExecId([7; 16]);
        let id_bytes = [vec![0x50], vec![7; 16]].concat();
        let target = GuestExecId([9; 16]);
        let target_bytes = [vec![0x50], vec![9; 16]].concat();
        let process = ProcessAttributes { uid: 1000, ..Default::default() };
        let process_bytes = minicbor::to_vec(&process).unwrap();
        let env = vec![("A".to_string(), "1".to_string())];

        let exec = DaemonControlReq::VmExec {
            vm_id_hex: "vm".into(),
            argv: Vec::new(),
            cwd: None,
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: Some(id),
            process: Some(process.clone()),
            root: Some("/r".into()),
            pid_namespace: Some(true),
            join_pid_namespace: Some(target),
        };
        assert_eq!(wire_field(&exec, 5), (18, id_bytes.clone()));
        assert_eq!(wire_field(&exec, 7), (18, b"\x62/r".to_vec()));
        assert_eq!(wire_field(&exec, 8), (18, vec![0xf5]));
        assert_eq!(wire_field(&exec, 6), (18, process_bytes.clone()));
        assert_eq!(wire_field(&exec, 9), (18, target_bytes.clone()));

        let shell = DaemonControlReq::VmShell {
            vm_id_hex: "vm".into(),
            argv: Vec::new(),
            cwd: None,
            tty: None,
            rows: None,
            cols: None,
            env: Some(env.clone()),
            exec_id: Some(id),
            process: Some(process),
            root: Some("/r".into()),
            pid_namespace: Some(true),
            join_pid_namespace: Some(target),
        };
        assert_eq!(wire_field(&shell, 9), (19, b"\x62/r".to_vec()));
        assert_eq!(wire_field(&shell, 10), (19, vec![0xf5]));
        assert_eq!(wire_field(&shell, 11), (19, target_bytes));
        assert_eq!(wire_field(&shell, 6), (19, minicbor::to_vec(&env).unwrap()));
        assert_eq!(wire_field(&shell, 7), (19, id_bytes.clone()));
        assert_eq!(wire_field(&shell, 8), (19, process_bytes));

        let signal = DaemonControlReq::VmSignal {
            vm_id_hex: "vm".into(),
            exec_id: id,
            signal: 15,
            all: true,
        };
        assert_eq!(wire_field(&signal, 1), (36, id_bytes));
        assert_eq!(wire_field(&signal, 2), (36, vec![15]));
        assert_eq!(wire_field(&signal, 3), (36, vec![0xf5]));

        let enroll = DaemonControlReq::EnrollPeer {
            host_id_hex: "ab".repeat(32),
            owner: Some(PrincipalId("org".into())),
            signed: Some(signed_ownership()),
            fabric: Some(FabricId([1; 5])),
        };
        assert_eq!(wire_field(&enroll, 1), (30, b"\x63org".to_vec()));
        assert_eq!(wire_field(&enroll, 2), (30, minicbor::to_vec(signed_ownership()).unwrap()));
        assert_eq!(wire_field(&enroll, 3), (30, b"\x45\x01\x01\x01\x01\x01".to_vec()));

        let secrets = DaemonControlReq::VmReplaceSecrets {
            vm_id_hex: "vm".into(),
            secrets: vec![SecretFile {
                name: "k".into(),
                value: vec![1, 2],
            }],
        };
        assert_eq!(wire_field(&secrets, 0), (38, b"\x62vm".to_vec()));
        assert_eq!(
            wire_field(&secrets, 1),
            (38, b"\x81\xa2\x00\x61k\x01\x42\x01\x02".to_vec())
        );
        let publish = DaemonControlReq::VmPublishPort {
            vm_id_hex: "vm".into(),
            host_port: 1,
            guest_port: 2,
            scope: LoopbackScope::MeshShared,
        };
        for (position, bytes) in [&b"\x62vm"[..], &[1], &[2], &[1]].into_iter().enumerate() {
            assert_eq!(wire_field(&publish, position), (40, bytes.to_vec()));
        }

        let bind = DaemonControlReq::VmAttachBind {
            vm_id_hex: "vm".into(),
            source: "/s".into(),
            target: "/t".into(),
            read_only: true,
            root: Some("/r".into()),
        };
        let expected = [&b"\x62vm"[..], b"\x62/s", b"\x62/t", b"\xf5", b"\x62/r"];
        for (field, bytes) in expected.into_iter().enumerate() {
            assert_eq!(wire_field(&bind, field), (39, bytes.to_vec()));
        }
        let put = DaemonControlReq::ProxyRoutePut {
            route: Route::Egress(fabric_proxy::egress::EgressRoute {
                name: "r".into(),
                server: "s".into(),
                base_path: "/p".into(),
                injection: fabric_proxy::egress::Injection::Basic { user: "u".into() },
                vms: BTreeSet::from(["v".to_owned()]),
                gateways: BTreeSet::from([HostId([1; 32])]),
                agent: None,
            }),
            secret: Some(RouteSecret {
                value: crate::routes::Secret(vec![5]),
                threshold: 1,
                holders: BTreeSet::from([HostId([1; 32])]),
            }),
        };
        let host_set = [&b"\x81\x58\x20"[..], &[1; 32]].concat();
        let route = [
            &b"\x82\x00\x81\xa6\x00\x61r\x01\x61s\x02\x62/p\x03\x82\x01\x81\x61u\x04\x81\x61v\x05"[..],
            &host_set,
        ]
        .concat();
        let secret = [&b"\xa3\x00\x41\x05\x01\x01\x02"[..], &host_set].concat();
        assert_eq!(wire_field(&put, 0), (41, route));
        assert_eq!(wire_field(&put, 1), (41, secret));
        let remove = DaemonControlReq::ProxyRouteRemove {
            key: RouteKey { direction: crate::routes::Direction::Ingress, name: "r".into() },
        };
        assert_eq!(wire_field(&remove, 0), (42, b"\xa2\x00\x01\x01\x61r".to_vec()));

        let ingress = DaemonControlReq::ProxyRoutePut {
            route: Route::Ingress(fabric_proxy::ingress::IngressRoute {
                name: "r".into(),
                listeners: BTreeMap::from([(HostId([1; 32]), "[::]:443".parse().unwrap())]),
                tls: Some(fabric_proxy::ingress::IngressTls {
                    server_names: BTreeSet::from(["n".to_owned()]),
                    certificates: vec![vec![7].into()],
                    protocols: vec!["h2".into()],
                }),
                group: "v".into(),
                port: 80,
                http: false,
            }),
            secret: None,
        };
        let route = [
            &b"\x82\x01\x81\xa6\x00\x61r\x01\xa1\x58\x20"[..],
            &[1; 32],
            b"\x68[::]:443\x02\xa3\x00\x81\x61n\x01\x81\x41\x07\x02\x81\x62h2\x03\x61v\x04\x18\x50\x05\xf4",
        ]
        .concat();
        assert_eq!(wire_field(&ingress, 0), (41, route));
        let unbind = DaemonControlReq::VmDetachBind {
            vm_id_hex: "vm".into(),
            target: "/t".into(),
            root: Some("/r".into()),
        };
        for (field, bytes) in [&b"\x62vm"[..], b"\x62/t", b"\x62/r"].into_iter().enumerate() {
            assert_eq!(wire_field(&unbind, field), (57, bytes.to_vec()));
        }
        assert_eq!(wire_field(&boot_in("/n", None, false, false), 13), (17, b"\x62/n".to_vec()));
    }

    /// A request for a VM that stands for the network namespace at `path`.
    fn boot_in(path: &str, runtime: Option<&str>, persistent: bool, unmodified: bool) -> DaemonControlReq {
        DaemonControlReq::VmBootInteractive {
            kernel_path: "/absent".into(),
            initrd_path: None,
            cmdline: String::new(),
            vcpus: 1,
            memory_bytes: 1 << 27,
            runtime_id: runtime.map(str::to_owned),
            workspace_dir: None,
            enable_rosetta: false,
            vm_name: None,
            rootfs_image: None,
            persistent: Some(persistent),
            unmodified: Some(unmodified),
            enable_gpu: None,
            network_namespace: Some(path.into()),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_a_vm_that_can_stand_for_a_network_namespace_is_given_one() {
        let tmp = tempfile::tempdir().unwrap();
        let [daemon, _] = &enrolled_pair(tmp.path()).await;
        let refusal = |request| async move {
            match send_daemon_request(daemon.socket_path(), &request).await.unwrap() {
                DaemonControlResp::Error { message } => message,
                other => panic!("not refused: {other:?}"),
            }
        };
        for (runtime, persistent, unmodified) in [
            (Some(RuntimeId::CORE_VMM), false, false),
            (Some(RuntimeId::CORE_VZ), false, false),
            (None, true, false),
            (None, false, true),
        ] {
            let refused = refusal(boot_in("/n", runtime, persistent, unmodified)).await;
            assert!(refused.contains("network namespace"), "{refused}");
        }
        // This one gets as far as its kernel.
        let refused = refusal(boot_in("/n", None, false, false)).await;
        assert!(refused.contains("kernel"), "{refused}");
    }

    /// Clients outside this repository read the list, so its place is fixed too.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_reports_what_it_understands() {
        let tmp = tempfile::tempdir().unwrap();
        let _daemons = enrolled_pair(tmp.path()).await;
        let answer = send_daemon_request(&tmp.path().join("a.sock"), &DaemonControlReq::Status)
            .await
            .unwrap();
        let DaemonControlResp::Status(report) = answer else { panic!("{answer:?}") };
        let names = report.capabilities.clone().unwrap();
        for name in ["process_state", "vm_signal", "exec_root", "pid_namespace", "join_pid_namespace", "enroll_owner", "signed_ownership"] {
            assert!(names.iter().any(|known| known == name), "{name} is not in {names:?}");
        }
        assert_eq!(report.peers[0].capabilities.as_ref(), Some(&names), "peers are told as well");

        let bytes = minicbor::to_vec(&report).unwrap();
        let mut decoder = minicbor::Decoder::new(&bytes);
        let mut listed = None;
        for _ in 0..decoder.map().unwrap().unwrap() {
            if decoder.u32().unwrap() == 17 {
                listed = Some(decoder.decode::<Vec<String>>().unwrap());
            } else {
                decoder.skip().unwrap();
            }
        }
        assert_eq!(listed, Some(names));

        // A daemon from before the list sends none.
        let older = DaemonStatusReport { capabilities: None, ..report };
        let decoded: DaemonStatusReport =
            minicbor::decode(&minicbor::to_vec(&older).unwrap()).unwrap();
        assert_eq!(decoded.capabilities, None);
    }

    /// The daemon would skip the field and run the command in the wrong root, as the user it asked for, or out of reach of its signals.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_shell_is_not_opened_by_a_daemon_that_would_skip_a_field() {
        let tmp = tempfile::tempdir().unwrap();
        let [daemon, _] = &enrolled_pair(tmp.path()).await;
        let mut older = daemon.status().await.unwrap();
        let sock = tmp.path().join("older.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let terminal = VmTerminal::default();
        let rooted = VmCommand { root: Some("/srv/image".into()), ..Default::default() };
        let own_pids = VmCommand { pid_namespace: true, ..Default::default() };
        let as_user = VmCommand { process: Some(ProcessAttributes::default()), ..Default::default() };
        let with_env = VmCommand { env: vec![("A".into(), "1".into())], ..Default::default() };
        let signalled = VmCommand { exec_id: Some(GuestExecId([1; 16])), ..Default::default() };
        let joining =
            VmCommand { join_pid_namespace: Some(GuestExecId([1; 16])), ..Default::default() };
        let process_state = || Some(vec!["process_state".to_string()]);
        let all_but = |name: &str| {
            let others = crate::capabilities::names().into_iter().filter(|known| known != name);
            Some(others.collect::<Vec<String>>())
        };
        // Each field has the name that a daemon has to report for it, and a daemon that reports every other name is no excuse.
        let by_field = [
            (&rooted, "exec_root"),
            (&own_pids, "pid_namespace"),
            (&as_user, "process_state"),
            (&with_env, "process_state"),
            (&signalled, "vm_signal"),
            (&joining, "join_pid_namespace"),
        ];
        let mut refused = vec![
            (None, &rooted, "exec_root"),
            (process_state(), &rooted, "exec_root"),
            (process_state(), &own_pids, "pid_namespace"),
        ];
        for (command, name) in by_field {
            refused.push((None, command, name));
            refused.push((all_but(name), command, name));
        }
        let mut wrong = Vec::new();
        for (capabilities, command, missing) in refused {
            older.capabilities = capabilities;
            let answer = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_framed_bytes(&mut stream).await.unwrap();
                let request: DaemonControlReq = minicbor::decode(&request).unwrap();
                let status = DaemonControlResp::Status(older.clone());
                write_framed_bytes(&mut stream, &minicbor::to_vec(status).unwrap()).await.unwrap();
                request
            };
            let (opened, asked) =
                tokio::join!(open_daemon_vm_shell(&sock, "vm", command.clone(), terminal), answer);
            if asked != DaemonControlReq::Status {
                wrong.push(format!("{missing}: the daemon was sent {asked:?}"));
            }
            if !matches!(&opened, Err(FabricError::Unsupported(why)) if why.ends_with(missing)) {
                wrong.push(format!("{missing}: {opened:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The same for the other requests with later fields. The environment of a command that is not a shell is as old as the request, and a host enrolled without its owner would look enrolled as asked.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_request_is_not_sent_to_a_daemon_that_would_skip_a_field() {
        let tmp = tempfile::tempdir().unwrap();
        let [daemon, _] = &enrolled_pair(tmp.path()).await;
        let mut older = daemon.status().await.unwrap();
        let sock = tmp.path().join("older.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let id = Some(GuestExecId([1; 16]));
        let enroll =
            |owner, signed, fabric| DaemonControlReq::EnrollPeer { host_id_hex: "ab".repeat(32), owner, signed, fabric };
        let mut requests = vec![
            ("enroll_owner", enroll(Some(PrincipalId("alice".into())), None, None)),
            ("signed_ownership", enroll(None, Some(signed_ownership()), None)),
            ("enrolment_fabric", enroll(None, None, Some(FabricId([1; 5])))),
        ];
        for name in ["vm_signal", "process_state", "exec_root", "pid_namespace", "join_pid_namespace"] {
            let exec = DaemonControlReq::VmExec {
                vm_id_hex: "vm".into(),
                argv: vec!["id".into()],
                cwd: None,
                env: Vec::new(),
                stdin: Vec::new(),
                exec_id: id.filter(|_| name == "vm_signal"),
                process: (name == "process_state").then(ProcessAttributes::default),
                root: (name == "exec_root").then(|| "/srv/image".into()),
                pid_namespace: (name == "pid_namespace").then_some(true),
                join_pid_namespace: id.filter(|_| name == "join_pid_namespace"),
            };
            requests.push((name, exec));
        }
        let mut wrong = Vec::new();
        for (name, request) in &requests {
            let mut others = crate::capabilities::names();
            others.retain(|known| known != *name);
            for capabilities in [None, Some(others)] {
                older.capabilities = capabilities;
                let answer = async {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let request = read_framed_bytes(&mut stream).await.unwrap();
                    let request: DaemonControlReq = minicbor::decode(&request).unwrap();
                    let status = DaemonControlResp::Status(older.clone());
                    write_framed_bytes(&mut stream, &minicbor::to_vec(status).unwrap()).await.unwrap();
                    request
                };
                let (sent, asked) = tokio::join!(send_daemon_request(&sock, request), answer);
                if asked != DaemonControlReq::Status {
                    wrong.push(format!("{name}: the daemon was sent {asked:?}"));
                }
                if !matches!(&sent, Err(FabricError::Unsupported(why)) if why.ends_with(name)) {
                    wrong.push(format!("{name}: {sent:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Answer guest agent requests on `sock` as a guest would, passing each one on first. The command `wait` runs until the command `known` is signalled, and signals to any other are refused. A command with the argument `hang up` that is to be isolated or has a root gets no answer, as from an agent that does not know the request.
    #[cfg(unix)]
    pub(crate) fn serve_fake_guest(
        sock: &Path,
        known: GuestExecId,
    ) -> tokio::sync::mpsc::UnboundedReceiver<GuestAgentReq> {
        serve_fake_guest_that_exits(sock, known, 7)
    }

    /// [`serve_fake_guest`] with an `exit_code` for its commands.
    #[cfg(unix)]
    pub(crate) fn serve_fake_guest_that_exits(
        sock: &Path,
        known: GuestExecId,
        exit_code: i32,
    ) -> tokio::sync::mpsc::UnboundedReceiver<GuestAgentReq> {
        let (seen, requests) = tokio::sync::mpsc::unbounded_channel();
        serve_fake_guest_to(sock, known, exit_code, seen);
        requests
    }

    /// [`serve_fake_guest_that_exits`], which passes the requests on to `seen`.
    #[cfg(unix)]
    pub(crate) fn serve_fake_guest_to(
        sock: &Path,
        known: GuestExecId,
        exit_code: i32,
        seen: tokio::sync::mpsc::UnboundedSender<GuestAgentReq>,
    ) {
        let listener = UnixListener::bind(sock).unwrap();
        let signalled = Arc::new(tokio::sync::Notify::new());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (seen, signalled) = (seen.clone(), Arc::clone(&signalled));
                tokio::spawn(async move {
                    let mut handshake = [0u8; b"CONNECT 5000\n".len()];
                    stream.read_exact(&mut handshake).await.unwrap();
                    assert_eq!(&handshake, b"CONNECT 5000\n");
                    stream.write_all(b"OK 5000\n").await.unwrap();
                    let raw = read_framed_bytes(&mut stream).await.unwrap();
                    let request: GuestAgentReq = minicbor::decode(&raw).unwrap();
                    let _ = seen.send(request.clone());
                    let request = match request {
                        GuestAgentReq::InPidNamespace { request }
                        | GuestAgentReq::JoinPidNamespace { request, .. } => match *request {
                            GuestAgentReq::InRoot { request, .. } => *request,
                            request => request,
                        },
                        GuestAgentReq::InRoot { request, .. } => match *request {
                            GuestAgentReq::ExecProcess { argv, .. }
                                if argv.iter().any(|argument| argument == "hang up") =>
                            {
                                return;
                            }
                            request => request,
                        },
                        request => request,
                    };
                    let reply = match request {
                        GuestAgentReq::ExecIsolated { argv, .. }
                        | GuestAgentReq::ExecIsolatedProcess { argv, .. }
                            if argv.iter().any(|argument| argument == "hang up") =>
                        {
                            return;
                        }
                        GuestAgentReq::Exec { argv, .. }
                        | GuestAgentReq::ExecProcess { argv, .. }
                        | GuestAgentReq::ExecIsolated { argv, .. }
                        | GuestAgentReq::ExecIsolatedProcess { argv, .. } => {
                            if argv == ["wait"] {
                                signalled.notified().await;
                            }
                            GuestAgentResp::ExecResult {
                                exit_code,
                                stdout: b"out".to_vec(),
                                stderr: b"err".to_vec(),
                            }
                        }
                        GuestAgentReq::ShellStart { .. }
                        | GuestAgentReq::ShellStartProcess { .. } => GuestAgentResp::StreamReady,
                        // A later epoch stands for a guest kernel that does not have the barrier.
                        GuestAgentReq::AdvanceRootfs { epoch, .. } if epoch < 100 => {
                            GuestAgentResp::RootfsAdvanced { epoch }
                        }
                        GuestAgentReq::Signal { exec_id, .. } if exec_id == known => {
                            signalled.notify_one();
                            GuestAgentResp::Ack
                        }
                        GuestAgentReq::ReplaceSecrets { .. } => GuestAgentResp::Ack,
                        GuestAgentReq::AttachBind { bind } if bind.target != "/refused" => {
                            GuestAgentResp::Ack
                        }
                        GuestAgentReq::DetachBind { target, .. } if target != "/busy" => {
                            GuestAgentResp::Ack
                        }
                        // One without anything stands for a network that the guest refuses.
                        GuestAgentReq::ConfigureNetwork { network } if network != Default::default() => {
                            GuestAgentResp::Ack
                        }
                        other => GuestAgentResp::Error { message: format!("refused {other:?}") },
                    };
                    write_framed_bytes(&mut stream, &minicbor::to_vec(&reply).unwrap())
                        .await
                        .unwrap();
                });
            }
        });
    }

    /// The daemons `a` and `b`, enrolled with each other, whose state and control sockets are in `dir`.
    #[cfg(unix)]
    pub(crate) async fn enrolled_pair(dir: &Path) -> [FabricDaemon; 2] {
        enrolled_pair_on(dir, [LocalHostCapabilities::probe(), LocalHostCapabilities::probe()]).await
    }

    /// The same as [`enrolled_pair`], on hosts without a default rootfs, which the first sync of a disk would read in full.
    #[cfg(unix)]
    pub(crate) async fn enrolled_pair_without_rootfs(dir: &Path) -> [FabricDaemon; 2] {
        let host_caps = || LocalHostCapabilities {
            default_rootfs: None,
            ..LocalHostCapabilities::probe()
        };
        enrolled_pair_on(dir, [host_caps(), host_caps()]).await
    }

    /// The same as [`enrolled_pair`], on hosts that have `host_caps`.
    #[cfg(unix)]
    pub(crate) async fn enrolled_pair_on(
        dir: &Path,
        host_caps: [LocalHostCapabilities; 2],
    ) -> [FabricDaemon; 2] {
        enrolled_pair_with(dir, host_caps, [Arc::new(WithHostKernel), Arc::new(WithHostKernel)]).await
    }

    /// The same as [`enrolled_pair_on`], with what starts the warm microVMs and dormant sessions of each.
    #[cfg(unix)]
    pub(crate) async fn enrolled_pair_with(
        dir: &Path,
        host_caps: [LocalHostCapabilities; 2],
        starters: [Arc<dyn StartVm>; 2],
    ) -> [FabricDaemon; 2] {
        found_one_fabric(dir, &["a", "b"]);
        start_pair(dir, host_caps, starters).await
    }

    /// The same as [`enrolled_pair`], but each of the two is a fabric of its own.
    #[cfg(unix)]
    pub(crate) async fn pair_of_two_fabrics(dir: &Path) -> [FabricDaemon; 2] {
        let host_caps = [LocalHostCapabilities::probe(), LocalHostCapabilities::probe()];
        start_pair(dir, host_caps, [Arc::new(WithHostKernel), Arc::new(WithHostKernel)]).await
    }

    #[cfg(unix)]
    async fn start_pair(
        dir: &Path,
        host_caps: [LocalHostCapabilities; 2],
        starters: [Arc<dyn StartVm>; 2],
    ) -> [FabricDaemon; 2] {
        let start = |name: &str, host_caps, starter| {
            let config = DaemonConfig {
                state_dir: dir.join(name),
                node_name: name.into(),
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                socket_path: dir.join(format!("{name}.sock")),
                bootstrap_peers: Vec::new(),
            };
            FabricDaemon::start_with_links(config, None, Vec::new(), host_caps, starter, near_once_open)
        };
        let [of_a, of_b] = host_caps;
        let [on_a, on_b] = starters;
        let pair = [start("a", of_a, on_a).await.unwrap(), start("b", of_b, on_b).await.unwrap()];
        let [a, b] = &pair;
        a.enroll_peer(b.identity().host_id).await.unwrap();
        b.enroll_peer(a.identity().host_id).await.unwrap();
        b.join_peer(&a.listen_addr().to_string()).await.unwrap();
        pair
    }

    /// A third daemon `c` of the fabric of [`enrolled_pair`], enrolled with both of `pair`, as a witness has to be.
    #[cfg(unix)]
    pub(crate) async fn enrolled_witness(dir: &Path, pair: &[FabricDaemon; 2]) -> FabricDaemon {
        found_one_fabric(dir, &["c"]);
        let config = DaemonConfig {
            state_dir: dir.join("c"),
            node_name: "c".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir.join("c.sock"),
            bootstrap_peers: Vec::new(),
        };
        let caps = LocalHostCapabilities::probe();
        let c = FabricDaemon::start_with_links(config, None, Vec::new(), caps, Arc::new(WithHostKernel), near_once_open).await.unwrap();
        for known in pair {
            known.enroll_peer(c.identity().host_id).await.unwrap();
            c.enroll_peer(known.identity().host_id).await.unwrap();
            c.join_peer(&known.listen_addr().to_string()).await.unwrap();
        }
        c
    }

    #[cfg(unix)]
    /// Every operation on the microVM `vm`, with a payload that names it.
    #[cfg(unix)]
    fn requests_about(vm: &str) -> Vec<(PeerFrameOp, Vec<u8>)> {
        fn encoded<T: Encode<()>>(request: T) -> Vec<u8> {
            minicbor::to_vec(request).unwrap()
        }
        let vm_id_hex = vm.to_string();
        let exec = encoded(RemoteVmExecReq {
            vm_id_hex: vm_id_hex.clone(),
            argv: vec!["/bin/true".into()],
            cwd: None,
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: None,
            process: None,
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        });
        let shell = encoded(RemoteVmShellReq {
            vm_id_hex: vm_id_hex.clone(),
            argv: vec!["/bin/sh".into()],
            cwd: None,
            tty: None,
            rows: None,
            cols: None,
            env: None,
            exec_id: None,
            process: None,
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        });
        let hydrate = encoded(WorkspaceHydrateReq {
            vm_id_hex: vm_id_hex.clone(),
            manifest: WorkspaceBundleManifest {
                workspace_id: None,
                root_digest: Digest32([0; 32]),
                files: Vec::new(),
                dirs: None,
                owner: None,
            },
        });
        let signal = RemoteVmSignalReq { vm_id_hex: vm_id_hex.clone(), exec_id: GuestExecId([1; 16]), signal: 9, all: false };
        let migrate = RemoteVmMigrateReq { vm_id_hex: vm_id_hex.clone(), target_peer: "c".into() };
        let tunnel = PeerTcpTunnelReq { vm_id: Some(vm_id_hex.clone()), addr: "127.0.0.1:1".into() };
        let proxy = crate::ssh_proxy::VmTcpProxyReq {
            vm_name_or_id: vm_id_hex.clone(),
            port: 80,
            stream_id: [0; 16],
            resume_key: None,
            resume: None,
            ack_seq: None,
            resume_mac: None,
        };
        let bridge = crate::daemon_m21::CoreVmmNetBridgeReq { vm_name_or_id: vm_id_hex.clone() };
        let mut requests = vec![
            (PeerFrameOp::VmPingRemote, encoded(vm)),
            (PeerFrameOp::VmStopRemote, encoded(vm)),
            (PeerFrameOp::VmDormantRemote, encoded(vm)),
            (PeerFrameOp::WorkspacePackRemote, encoded(vm)),
            (PeerFrameOp::WorkspaceHydrateRemote, hydrate),
            (PeerFrameOp::VmSignalRemote, encoded(signal)),
            (PeerFrameOp::VmMigrateRemote, encoded(migrate)),
            (PeerFrameOp::PeerTcpTunnel, encoded(tunnel)),
            (PeerFrameOp::VmTcpProxy, encoded(proxy)),
            (PeerFrameOp::CoreVmmNetBridge, encoded(bridge)),
        ];
        requests.extend(PEER_EXEC_OPS.map(|op| (op, exec.clone())));
        requests.extend(PEER_SHELL_OPS.map(|op| (op, shell.clone())));
        let steps: [fn(String) -> StackMemberReq; 5] = [
            StackMemberReq::IsRunning,
            StackMemberReq::DrainIngress,
            StackMemberReq::OpenIngress,
            StackMemberReq::SnapshotVolumes,
            StackMemberReq::Stop,
        ];
        requests.extend(steps.map(|step| (PeerFrameOp::StackMember, encoded(step(vm_id_hex.clone())))));
        requests
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_host_of_another_fabric_reaches_only_the_microvms_that_were_booted_for_it() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &pair_of_two_fabrics(tmp.path()).await;
        let own = track_fake_vm(b, [1; 16], Some("own"), tmp.path().join("own.sock")).await;
        let lent = track_fake_vm(b, [2; 16], Some("lent"), tmp.path().join("lent.sock")).await;
        let info = b.vms.lock().await[&lent].info.clone();
        let tenant = a.identity().host_id;
        b.boot_for(tenant, async { Ok(info) }).await.unwrap();

        let peer = a.peers.lock().await[&b.identity().host_id].clone();
        for vm in [own.as_str(), "own", "none"] {
            for (op, payload) in requests_about(vm) {
                let answer = a.call_peer_entry(&peer, op, payload).await.map(|reply| reply.op);
                let is_refused = answer.as_ref().is_err_and(|e| e.to_string().contains("booted no microVM"));
                assert!(is_refused, "{op:?} of {vm}: {answer:?}");
            }
        }
        assert!(b.vms.lock().await.contains_key(&own));
        // Without a microVM, the tunnel would lead to an address that `b` reaches, such as its loopback.
        let tunnel = PeerTcpTunnelReq { vm_id: None, addr: b.listen_addr().to_string() };
        let answer = a.call_peer_entry(&peer, PeerFrameOp::PeerTcpTunnel, minicbor::to_vec(tunnel).unwrap()).await;
        assert!(answer.is_err_and(|e| e.to_string().contains("only for hosts of one fabric")));
        for vm in [lent.as_str(), "lent"] {
            b.check_tenant(tenant, vm).await.unwrap();
        }
        let reply = a.call_peer_entry(&peer, PeerFrameOp::VmListRemote, Vec::new()).await.unwrap();
        let shown: Vec<DaemonVmInfo> = minicbor::decode(&reply.payload).unwrap();
        assert_eq!(shown.iter().map(|vm| &vm.vm_id_hex).collect::<Vec<_>>(), [&lent]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_node_is_found_by_its_name_before_the_id_of_another() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let start_of_own_id = hex_encode(&a.identity.host_id.0[..8]);
        assert!(a.is_this_node("a").await);
        assert!(a.is_this_node(&start_of_own_id).await);

        // Entries in the order of their ids, so the one whose id has the start comes first.
        let known = a.peers.lock().await[&b.identity.host_id].clone();
        let others = [
            ([0xaa; 32], "other"),
            ([0xcc; 32], "x"),
            ([0xdd; 32], "cc"),
            ([0xee; 32], start_of_own_id.as_str()),
        ];
        for (id, name) in others {
            let mut peer = known.clone();
            peer.meta.host_id = HostId(id);
            peer.meta.node_name = name.into();
            a.peers.lock().await.insert(peer.meta.host_id, peer);
        }
        let id_of = async |target: &str| a.resolve_target_peer(target).await.map(|peer| peer.meta.host_id.0);
        assert_eq!(id_of("cc").await.unwrap(), [0xdd; 32]);
        // As many digits as rule out the random id of `b`, which is among the peers too.
        assert_eq!(id_of(&"cc".repeat(8)).await.unwrap(), [0xcc; 32]);
        assert_eq!(id_of(&start_of_own_id).await.unwrap(), [0xee; 32]);
        assert!(!a.is_this_node(&start_of_own_id).await);
        // The id of `other` starts with the name of this node.
        assert!(id_of("a").await.is_err());
        assert_eq!(id_of(&"aa".repeat(8)).await.unwrap(), [0xaa; 32]);
    }

    /// What the fleet lists of a running microVM that `owner_node` holds.
    #[cfg(unix)]
    fn fake_vm_info(vm_id_hex: &str, owner_node: &str, vm_name: Option<&str>) -> DaemonVmInfo {
        DaemonVmInfo {
            vm_id_hex: vm_id_hex.to_string(),
            runtime_id: RuntimeId::CORE_KVM.into(),
            state: "Running".into(),
            vcpus: 1,
            memory_bytes: 256 << 20,
            started_at_boot_ms: 1,
            last_snapshot_root: None,
            owner_node: Some(owner_node.to_string()),
            workspace_id: None,
            vm_name: vm_name.map(ToString::to_string),
            rootfs_image: None,
            persistent: None,
            unmodified: None,
            enable_gpu: None,
            wg_vip: None,
            standby_shadow: None,
            durable_disk_root_hex: None,
            guest_ip: None,
        }
    }

    /// Have `daemon` run a microVM that is only the guest agent at `vsock`, and return its id.
    #[cfg(unix)]
    pub(crate) async fn track_fake_vm(
        daemon: &FabricDaemon,
        vm_id: [u8; 16],
        vm_name: Option<&str>,
        vsock: PathBuf,
    ) -> String {
        let vm_id_hex = hex_encode(&vm_id);
        let info = fake_vm_info(&vm_id_hex, &daemon.identity.node_name, vm_name);
        let room = daemon.admit_guest(vm_name, info.vcpus, info.memory_bytes).await.unwrap();
        daemon.vms.lock().await.insert(
            vm_id_hex.clone(),
            TrackedDaemonVm {
                vm_id,
                room,
                info,
                live_ch: false,
                live_core_vmm_sock: None,
                core_vmm_net_socket: None,
                core_vmm_cmdline: None,
                guest_origin: None,
                vz_outcome: None,
                live_vz: None,
                vsock_socket: Some(vsock),
                fleet_socket: None,
                fleet_shutdown: None,
                workspace_dir: None,
                ephemeral_rootfs: None,
                interactive: false,
                binds: VmBinds::default(),
                last_synced_ws_root: Arc::new(AsyncMutex::new(None)),
                last_local_ws_hash: Arc::new(AsyncMutex::new(None)),
                workspace_log: Arc::default(),
            },
        );
        vm_id_hex
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_state_and_signals_reach_the_guest_from_this_host_and_from_a_peer() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, peer] = &enrolled_pair(tmp.path()).await;

        let id = GuestExecId([7; 16]);
        let vsock = tmp.path().join("guest.sock");
        let mut guest = serve_fake_guest(&vsock, id);
        let vm_id_hex = track_fake_vm(owner, [0xcd; 16], None, vsock).await;

        let process = ProcessAttributes {
            uid: 1000,
            gid: 1001,
            groups: vec![10, 20],
            umask: 0o027,
            signals: SignalState { blocked: 1 << 9, ignored: 1 << 63 },
            rlimits: vec![ResourceLimit { resource: 7, soft: 256, hard: 512 }],
            dropped_caps: DroppedCapabilities { bounding: 1, inheritable: 2, ambient: 4 },
        };
        let plain = VmCommand { argv: vec!["id".into()], ..Default::default() };
        let env = vec![("A".to_string(), "1".to_string())];
        let with_env = VmCommand { env: env.clone(), ..plain.clone() };
        let with_state = VmCommand {
            cwd: Some("/tmp".into()),
            exec_id: Some(id),
            process: Some(process.clone()),
            ..with_env.clone()
        };
        let with_root = VmCommand { root: Some("/srv/image".into()), ..with_state.clone() };
        let with_pids = VmCommand { pid_namespace: true, ..with_root.clone() };
        let target = GuestExecId([9; 16]);
        let joining = VmCommand { join_pid_namespace: Some(target), ..with_root.clone() };
        let in_root = |request| GuestAgentReq::InRoot {
            root: "/srv/image".into(),
            request: Box::new(request),
        };
        let terminal = VmTerminal { tty: Some(true), rows: Some(3), cols: Some(4) };

        for name in ["a", "b"] {
            let sock = tmp.path().join(format!("{name}.sock"));
            for command in [&with_env, &with_state, &with_root, &with_pids, &joining] {
                let VmCommand { argv, cwd, env, exec_id, process, root, pid_namespace, join_pid_namespace } =
                    command.clone();
                let ran = send_daemon_request(
                    &sock,
                    &DaemonControlReq::VmExec {
                        vm_id_hex: vm_id_hex.clone(),
                        argv,
                        cwd,
                        env,
                        stdin: b"in".to_vec(),
                        exec_id,
                        process,
                        root,
                        pid_namespace: pid_namespace.then_some(true),
                        join_pid_namespace,
                    },
                )
                .await
                .unwrap();
                assert!(
                    matches!(
                        &ran,
                        DaemonControlResp::GuestExec { exit_code: 7, stdout, stderr }
                            if stdout == b"out" && stderr == b"err"
                    ),
                    "through {name}: {ran:?}"
                );
            }
            // An agent that knows no process state still runs a command that asks for none.
            assert_eq!(
                guest.recv().await.unwrap(),
                GuestAgentReq::Exec {
                    argv: vec!["id".into()],
                    cwd: None,
                    env: env.clone(),
                    stdin: b"in".to_vec(),
                },
                "through {name}"
            );
            let with_process = GuestAgentReq::ExecProcess {
                argv: vec!["id".into()],
                cwd: Some("/tmp".into()),
                env: env.clone(),
                stdin: b"in".to_vec(),
                exec_id: Some(id),
                process: Some(process.clone()),
            };
            assert_eq!(guest.recv().await.unwrap(), with_process, "through {name}");
            let rooted = in_root(with_process);
            assert_eq!(guest.recv().await.unwrap(), rooted, "through {name}");
            assert_eq!(
                guest.recv().await.unwrap(),
                GuestAgentReq::InPidNamespace { request: Box::new(rooted.clone()) },
                "through {name}"
            );
            assert_eq!(
                guest.recv().await.unwrap(),
                GuestAgentReq::JoinPidNamespace { exec_id: target, request: Box::new(rooted) },
                "through {name}"
            );

            // A guest agent that does not know the root is not asked again without it.
            let refused = send_daemon_request(
                &sock,
                &DaemonControlReq::VmExec {
                    vm_id_hex: vm_id_hex.clone(),
                    argv: vec!["hang up".into()],
                    cwd: None,
                    env: Vec::new(),
                    stdin: Vec::new(),
                    exec_id: None,
                    process: None,
                    root: Some("/srv/image".into()),
                    pid_namespace: None,
                    join_pid_namespace: None,
                },
            )
            .await
            .unwrap();
            assert!(matches!(refused, DaemonControlResp::Error { .. }), "through {name}: {refused:?}");
            let asked = guest.recv().await.unwrap();
            assert!(matches!(asked, GuestAgentReq::InRoot { .. }), "through {name}: {asked:?}");
            assert!(guest.try_recv().is_err(), "through {name}: asked again");

            for command in [&plain, &with_env, &with_state, &with_root, &with_pids, &joining] {
                open_daemon_vm_shell(&sock, &vm_id_hex, command.clone(), terminal)
                    .await
                    .unwrap();
            }
            assert_eq!(
                guest.recv().await.unwrap(),
                GuestAgentReq::ShellStart {
                    argv: vec!["id".into()],
                    cwd: None,
                    tty: Some(true),
                    rows: Some(3),
                    cols: Some(4),
                },
                "through {name}"
            );
            for command in [&with_env, &with_state, &with_root, &with_pids, &joining] {
                let request = GuestAgentReq::ShellStartProcess {
                    argv: vec!["id".into()],
                    cwd: command.cwd.clone(),
                    tty: Some(true),
                    rows: Some(3),
                    cols: Some(4),
                    env: env.clone(),
                    exec_id: command.exec_id,
                    process: command.process.clone(),
                };
                let request = if command.root.is_some() { in_root(request) } else { request };
                let request = if command.pid_namespace {
                    GuestAgentReq::InPidNamespace { request: Box::new(request) }
                } else if let Some(exec_id) = command.join_pid_namespace {
                    GuestAgentReq::JoinPidNamespace { exec_id, request: Box::new(request) }
                } else {
                    request
                };
                assert_eq!(guest.recv().await.unwrap(), request, "through {name}");
            }

            let signal = |exec_id| DaemonControlReq::VmSignal {
                vm_id_hex: vm_id_hex.clone(),
                exec_id,
                signal: 15,
                all: true,
            };
            // The signal overtakes the command, whose answer is still to come.
            let running = tokio::spawn({
                let sock = sock.clone();
                let request = DaemonControlReq::VmExec {
                    vm_id_hex: vm_id_hex.clone(),
                    argv: vec!["wait".into()],
                    cwd: None,
                    env: Vec::new(),
                    stdin: Vec::new(),
                    exec_id: Some(id),
                    process: None,
                    root: None,
                    pid_namespace: None,
                    join_pid_namespace: None,
                };
                async move { send_daemon_request(&sock, &request).await.unwrap() }
            });
            let started = guest.recv().await.unwrap();
            assert!(
                matches!(started, GuestAgentReq::ExecProcess { exec_id, .. } if exec_id == Some(id)),
                "through {name}: {started:?}"
            );
            let sent = tokio::time::timeout(
                Duration::from_secs(30),
                send_daemon_request(&sock, &signal(id)),
            )
            .await
            .expect("the signal waits for the command")
            .unwrap();
            assert!(matches!(sent, DaemonControlResp::Ack), "through {name}: {sent:?}");
            assert_eq!(
                guest.recv().await.unwrap(),
                GuestAgentReq::Signal { exec_id: id, signal: 15, all: true },
                "through {name}"
            );
            let ended = running.await.unwrap();
            assert!(
                matches!(ended, DaemonControlResp::GuestExec { exit_code: 7, .. }),
                "through {name}: {ended:?}"
            );
            let unknown = send_daemon_request(&sock, &signal(GuestExecId([8; 16]))).await.unwrap();
            assert!(
                matches!(
                    &unknown,
                    DaemonControlResp::Error { message } if message.contains("refused")
                ),
                "through {name}: {unknown:?}"
            );
            guest.recv().await.unwrap();
        }
        for daemon in [owner, peer] {
            daemon.shutdown();
        }
    }
    /// The peer operations that start a command in a guest, from the oldest. Each carries what those before it do and one kind more, so a peer from before one of them skips what the later ones add.
    #[cfg(unix)]
    const PEER_EXEC_OPS: [PeerFrameOp; 5] = [
        PeerFrameOp::VmExecRemote,
        PeerFrameOp::VmExecProcessRemote,
        PeerFrameOp::VmExecRootRemote,
        PeerFrameOp::VmExecPidNamespaceRemote,
        PeerFrameOp::VmExecJoinPidNamespaceRemote,
    ];
    #[cfg(unix)]
    const PEER_SHELL_OPS: [PeerFrameOp; 5] = [
        PeerFrameOp::VmShellRemote,
        PeerFrameOp::VmShellProcessRemote,
        PeerFrameOp::VmShellRootRemote,
        PeerFrameOp::VmShellPidNamespaceRemote,
        PeerFrameOp::VmShellJoinPidNamespaceRemote,
    ];

    /// The place in [`PEER_EXEC_OPS`] or [`PEER_SHELL_OPS`] of the oldest operation that has the field `name` of a command. The environment of an exec is as old as the first operation, while a shell got it with the process state.
    #[cfg(unix)]
    fn first_op_with(name: &str, shell: bool) -> usize {
        match name {
            "env" => usize::from(shell),
            "exec_id" | "process" => 1,
            "root" => 2,
            "pid_namespace" => 3,
            "join_pid_namespace" => 4,
            other => panic!("{other} is not a field of a command"),
        }
    }

    /// What a peer saw of one request to start a command.
    #[cfg(unix)]
    #[derive(Debug, PartialEq, Eq)]
    struct PeerSaw {
        op: PeerFrameOp,
        /// The peer knew the operation and ran the command.
        ran: bool,
        /// Fields that the request had and the peer did not know, so that it ran the command without them.
        dropped: Vec<&'static str>,
    }

    /// A peer as old as the operation at place `age` of [`PEER_EXEC_OPS`] and [`PEER_SHELL_OPS`], which runs every command it is asked for and returns what it saw with its address. A peer fails to decode an operation from after its time and answers with an error. For one that it knows, it applies the fields that existed in its time and skips the others without a word.
    #[cfg(unix)]
    async fn serve_older_peer(
        identity: HostIdentityAnchor,
        age: usize,
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<PeerSaw>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (seen, requests) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let links = PeerLinks::new(&identity).unwrap();
            while let Ok((stream, _)) = listener.accept().await {
                let mut stream = links.accept(stream).await.unwrap();
                let raw = read_framed_bytes(&mut stream).await.unwrap();
                let request: PeerFrameEnvelope = minicbor::decode(&raw).unwrap();
                let op = request.op;
                // The fields that the request sets.
                let (op_age, set, shell) = if let Some(op_age) = PEER_EXEC_OPS.iter().position(|o| *o == op) {
                    let req: RemoteVmExecReq = minicbor::decode(&request.payload).unwrap();
                    let set = [
                        (req.exec_id.is_some(), "exec_id"),
                        (req.process.is_some(), "process"),
                        (req.root.is_some(), "root"),
                        (req.pid_namespace == Some(true), "pid_namespace"),
                        (req.join_pid_namespace.is_some(), "join_pid_namespace"),
                    ];
                    (op_age, set.to_vec(), false)
                } else if let Some(op_age) = PEER_SHELL_OPS.iter().position(|o| *o == op) {
                    let req: RemoteVmShellReq = minicbor::decode(&request.payload).unwrap();
                    let set = [
                        (req.env.is_some(), "env"),
                        (req.exec_id.is_some(), "exec_id"),
                        (req.process.is_some(), "process"),
                        (req.root.is_some(), "root"),
                        (req.pid_namespace == Some(true), "pid_namespace"),
                        (req.join_pid_namespace.is_some(), "join_pid_namespace"),
                    ];
                    (op_age, set.to_vec(), true)
                } else {
                    panic!("{op:?} does not start a command");
                };
                let ran = op_age <= age;
                let dropped = set
                    .into_iter()
                    .filter_map(|(is_set, name)| {
                        (ran && is_set && first_op_with(name, shell) > age).then_some(name)
                    })
                    .collect();
                seen.send(PeerSaw { op, ran, dropped }).unwrap();
                let (reply, payload) = match (ran, PEER_EXEC_OPS.contains(&op)) {
                    (false, _) => (PeerFrameOp::Error, b"decode peer envelope: unknown variant".to_vec()),
                    (true, true) => (op, minicbor::to_vec((0_i32, b"older".to_vec(), Vec::<u8>::new())).unwrap()),
                    (true, false) => (PeerFrameOp::Ack, Vec::new()),
                };
                let reply = sign_peer_frame(&identity, request.request_id, reply, payload);
                write_framed_bytes(&mut stream, &minicbor::to_vec(&reply).unwrap()).await.unwrap();
                let _ = stream.shutdown().await;
            }
        });
        (addr, requests)
    }

    /// For a microVM that belongs to another node, a command goes to its daemon in the oldest operation that carries all of it. A plain command still reaches the oldest daemon, and one that has a field the daemon does not know is refused, never run without it. Every set of fields of a command is sent to a peer of each age, as an exec and as a shell.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_command_for_a_vm_of_another_node_asks_for_nothing_that_its_daemon_would_skip() {
        let tmp = tempfile::tempdir().unwrap();
        let [local, owner] = &enrolled_pair(tmp.path()).await;
        let sock = tmp.path().join("a.sock");
        let terminal = VmTerminal { tty: Some(false), ..Default::default() };

        let fields = ["env", "exec_id", "process", "root", "pid_namespace", "join_pid_namespace"];
        let commands: Vec<(Vec<&str>, VmCommand)> = (0..1_u32 << fields.len())
            .map(|set| {
                let is_set = |bit: &usize| (set >> bit) & 1 == 1;
                let names: Vec<&str> = fields
                    .into_iter()
                    .enumerate()
                    .filter(|(bit, _)| is_set(bit))
                    .map(|(_, name)| name)
                    .collect();
                let has = |name: &str| names.contains(&name);
                let command = VmCommand {
                    argv: vec!["id".into()],
                    cwd: Some("/tmp".into()),
                    env: if has("env") { vec![("A".into(), "1".into())] } else { Vec::new() },
                    exec_id: has("exec_id").then_some(GuestExecId([7; 16])),
                    process: has("process").then(|| ProcessAttributes { uid: 1000, ..Default::default() }),
                    root: has("root").then(|| "/srv/image".to_string()),
                    pid_namespace: has("pid_namespace"),
                    join_pid_namespace: has("join_pid_namespace").then_some(GuestExecId([9; 16])),
                };
                (names, command)
            })
            .collect();

        let mut wrong = Vec::new();
        for age in 0..PEER_EXEC_OPS.len() {
            let (connect_addr, mut seen) = serve_older_peer(owner.identity.clone(), age).await;
            let vm_id_hex = hex_encode(&[0xa0 + u8::try_from(age).unwrap(); 16]);
            let info = fake_vm_info(&vm_id_hex, &owner.identity.node_name, None);
            local.remote_vms.lock().await.insert(
                vm_id_hex.clone(),
                RemoteVmRoute { owner_node: owner.identity.node_name.clone(), connect_addr, info },
            );
            for (names, command) in &commands {
                for (ops, kind) in [(PEER_EXEC_OPS, "exec"), (PEER_SHELL_OPS, "shell")] {
                    let shell = kind == "shell";
                    let needs = names.iter().map(|name| first_op_with(name, shell)).max().unwrap_or(0);
                    let label = format!("{kind} with {names:?} for a peer of age {age}");
                    let started = if shell {
                        open_daemon_vm_shell(&sock, &vm_id_hex, command.clone(), terminal)
                            .await
                            .map(drop)
                            .map_err(|e| e.to_string())
                    } else {
                        let VmCommand { argv, cwd, env, exec_id, process, root, pid_namespace, join_pid_namespace } =
                            command.clone();
                        let request = DaemonControlReq::VmExec {
                            vm_id_hex: vm_id_hex.clone(),
                            argv,
                            cwd,
                            env,
                            stdin: Vec::new(),
                            exec_id,
                            process,
                            root,
                            pid_namespace: pid_namespace.then_some(true),
                            join_pid_namespace,
                        };
                        match send_daemon_request(&sock, &request).await.unwrap() {
                            DaemonControlResp::GuestExec { exit_code: 0, stdout, .. } if stdout == b"older" => Ok(()),
                            DaemonControlResp::Error { message } => Err(message),
                            other => panic!("{label}: {other:?}"),
                        }
                    };
                    // The peer saw one request, whatever it made of it.
                    let Ok(saw) = seen.try_recv() else {
                        wrong.push(format!("{label}: the peer was not asked"));
                        continue;
                    };
                    if saw.op != ops[needs] {
                        wrong.push(format!("{label}: sent as {:?}, not {:?}", saw.op, ops[needs]));
                    }
                    if !saw.dropped.is_empty() {
                        wrong.push(format!("{label}: the peer ran it without {:?}", saw.dropped));
                    }
                    if (needs <= age) != started.is_ok() {
                        wrong.push(format!("{label}: {started:?}"));
                    }
                    if (needs <= age) != saw.ran {
                        wrong.push(format!("{label}: {saw:?}"));
                    }
                    if let Ok(extra) = seen.try_recv() {
                        wrong.push(format!("{label}: the peer was asked again, as {:?}", extra.op));
                    }
                }
            }
        }
        for daemon in [local, owner] {
            daemon.shutdown();
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
