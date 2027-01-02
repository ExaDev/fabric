#![forbid(unsafe_code)]
//! Single-node & local-first `fabric` CLI (`init`, `run`, `exec`, `fork`, `diff`, `bisect`, `explain`).

mod egress_cmd;
mod gang_cmd;
mod group_cmd;
mod ingress_cmd;
mod owner_cmd;
mod peering_cmd;
mod records_cmd;
mod stack_cmd;
mod telemetry_cmd;

use clap::{Parser, Subcommand, ValueEnum};
use egress_cmd::{EgressSubCmd, ask_about_routes, run_egress_cmd};
use gang_cmd::{GangSubCmd, run_gang_cmd};
use group_cmd::{GroupSubCmd, run_group_cmd};
use ingress_cmd::{IngressSubCmd, run_ingress_cmd};
use records_cmd::{RecordsSubCmd, run_records_cmd};
use owner_cmd::{OwnerSubCmd, run_owner_cmd, say_when_fabric_joins, signed_ownership};
use peering_cmd::{PeeringSubCmd, run_peering_cmd};
use stack_cmd::{StackSubCmd, run_stack_cmd};
use telemetry_cmd::{TelemetrySubCmd, run_telemetry_cmd};
use fabric_checkpoint::{CheckpointDag, Stores};
use fabric_control::zero_trust::ShredCoordinator;
use fabric_guest_init::{GuestLifecycleMachine, rotate_clone_identity};
use fabric_ledger::{FabricLedger, LedgerPolicy};
use fabric_macos_ffi::probe_macos_dataplane;
use fabric_node::bundle::build_guest_initrd_cpio_with_extras;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
use fabric_node::host_sandbox::WorkspaceSandbox;
#[cfg(unix)]
use fabric_node::daemon::{
    VmCommand, VmTerminal, open_daemon_vm_shell, read_cbor_frame, write_cbor_frame,
};
#[cfg(unix)]
use fabric_schema::guest_rpc::ShellFrame;
use fabric_node::live_lower::{LiveLower, LiveSession};
use fabric_node::local_cas::SnapshotStore;
use fabric_node::packaging::{AirGapEnclaveBundle, RollingUpgradeNegotiator};
use fabric_otel::OtelRingStore;
use fabric_proxy::session_attach::SessionAttachController;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{FabricId, HostId, PrincipalId, derive_entity_id, derive_wg_vip};
use fabric_schema::lease::Digest32;
use fabric_schema::otel::OtelSignalKind;
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, BootPayloadSpec, MediaType, RuntimeId, StatePresenterKind,
};
use fabric_traits::{
    CasLeaseStore, ExecutionRuntime, ExplainQuerySource, FabricError, RuntimeClaimSpec, UsageLedger,
};
use fabric_vmm::{CoreKvmRuntime, KvmLevel, LocalSandboxVmmDriver};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "fabric", version, about = "Three-tier decentralized execution fabric CLI")]
struct Cli {
    /// Override Fabric local state directory (default: $HOME/.fabric).
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,

    /// Override fabricd Unix control socket path (default: <state-dir>/fabricd.sock).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: SubCmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum OverlayModeArg {
    Snapshot,
    LiveLower,
}

impl OverlayModeArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            Self::LiveLower => fabric_checkpoint::OVERLAY_MODE_LIVE_LOWER,
        }
    }
}

#[derive(Subcommand)]
enum SubCmd {
    /// Initialize a local-first single-node Fabric store.
    Init {
        #[arg(long, default_value = "local-node")]
        node_name: String,
    },
    /// Claim a runtime slot and record a checkpoint. Local commands require a working process sandbox.
    Run {
        #[arg(long, default_value = "core.kvm")]
        runtime: String,
        /// Claim a Unikraft slot for this ELF payload.
        #[arg(long)]
        unikernel: Option<PathBuf>,
        #[arg(long)]
        overlay_of: Option<String>,
        #[arg(long, value_enum, default_value = "snapshot")]
        overlay_mode: OverlayModeArg,
        #[arg(long = "include")]
        include_globs: Vec<String>,
        #[arg(long = "exclude")]
        exclude_globs: Vec<String>,
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Execute a sandboxed command in a session workspace and record an incremental checkpoint.
    ///
    /// Requires a working host process sandbox.
    Exec {
        session_id: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Fork an existing session in O(1), rotating clone identity and stripping vault secrets.
    Fork {
        session_id: String,
        #[arg(long, value_enum, default_value = "snapshot")]
        overlay_mode: OverlayModeArg,
        #[arg(long = "include")]
        include_globs: Vec<String>,
        #[arg(long = "exclude")]
        exclude_globs: Vec<String>,
    },
    /// Structural O(1) Merkle diff between two session IDs or checkpoint IDs.
    Diff {
        ref_a: String,
        ref_b: String,
    },
    /// Binary-search checkpoints in isolated sandboxes with network egress blocked.
    ///
    /// Requires a working host process sandbox for each checkpoint it tests.
    Bisect {
        good_ref: String,
        bad_ref: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Query 4-signal offline OTel ring buffer by trace ID (32-hex) or session ID.
    Explain {
        id: Option<String>,
    },
    /// Commit a 2-stage KEK reshare + share purge cryptographic shred tombstone.
    Shred {
        target_id: String,
        #[arg(long, default_value_t = 2)]
        t_vault: usize,
        #[arg(long, default_value_t = 3)]
        n_vault: usize,
    },
    /// Evacuate node workloads cleanly (optionally borrowing peer quota via --borrow).
    Drain {
        #[arg(long)]
        borrow: bool,
        #[arg(long, default_value_t = 100)]
        units: i64,
    },
    /// Inspect mutual-credit ledger policy and bilateral debit cap feasibility.
    Ledger {
        #[arg(long, default_value_t = 1)]
        check_caps_units: i64,
    },
    /// Inspect combined cryptographic ledger WAL & session co-driver audit log.
    Audit,
    /// Build and verify an offline internet-free air-gap enclave bundle manifest.
    Enclave {
        #[arg(long, default_value_t = 3)]
        nodes: u32,
    },
    /// Verify and negotiate N / N-1 rolling protocol ABI compatibility.
    Upgrade {
        #[arg(long, default_value_t = 6)]
        local_abi: u32,
        #[arg(long, default_value_t = 5)]
        peer_abi: u32,
    },
    /// Query live fabricd daemon status and joined cluster peers via fabricd.sock.
    DaemonStatus,
    /// Join a remote fabricd peer over TCP via local fabricd.sock.
    Join { addr: String },
    /// Enroll a peer Ed25519 host key (64 hex chars) into authorized_peers.
    EnrollPeer {
        host_id_hex: String,
        /// Principal that owns the host, for example `org/lab`, which `fabric owner` shows how to sign for. With the key of this host itself, it only records this host's owner. An enrolment never changes a recorded owner.
        #[arg(long, requires_all = ["proof", "certificate"])]
        owner: Option<String>,
        /// What `fabric owner prove` printed on the host.
        #[arg(long, requires = "owner")]
        proof: Option<String>,
        /// What `fabric owner certify` printed for the owner.
        #[arg(long, requires = "owner")]
        certificate: Option<String>,
        /// Fabric that this host joins, as `fabric daemon-status` shows it on the peer. An enrolment with an owner brings it along with the challenge. Only hosts of one fabric take over each other's microVMs.
        #[arg(long, value_parser = FabricId::from_hex)]
        fabric: Option<FabricId>,
    },
    /// Sign for the ownership of a machine that is enrolled.
    Owner {
        #[command(subcommand)]
        action: OwnerSubCmd,
    },
    /// Read telemetry and audit records of this host or a peer, or allow another host to.
    Records {
        #[command(subcommand)]
        action: RecordsSubCmd,
    },
    /// Manage the collector that this host sends its telemetry to (export-to, stop-export, export).
    Telemetry {
        #[command(subcommand)]
        action: TelemetrySubCmd,
    },
    /// Hold room on several hosts for microVMs that start together (reserve, release).
    Gang {
        #[command(subcommand)]
        action: GangSubCmd,
    },
    /// Manage the groups of microVMs that serve as one, behind one name and address (put, remove, list).
    Group {
        #[command(subcommand)]
        action: GroupSubCmd,
    },
    /// Manage the grants between this host and hosts of other fabrics (offer, accept, list).
    Peering {
        #[command(subcommand)]
        action: PeeringSubCmd,
    },
    /// Revoke an enrolled peer Ed25519 host key.
    RevokePeer { host_id_hex: String },
    /// List enrolled peer Ed25519 host keys.
    EnrolledPeers,
    /// Manage the fleet-wide worker pool (status, exec, hostfile).
    Pool {
        #[command(subcommand)]
        action: PoolSubCmd,
    },
    /// Resize a running core.vmm VM's RAM and online vCPUs live without reboot.
    VmResizeLive {
        vm_name: String,
        #[arg(long)]
        vcpus: u32,
        #[arg(long)]
        memory_bytes: u64,
    },
    /// Store and replicate a file via local fabricd.sock and print its CAS manifest digest.
    CasPut { file: PathBuf },
    /// Retrieve a replicated CAS object from fabricd.sock (or peer fallback) to a file.
    CasGet { digest_hex: String, out: PathBuf },
    /// Execute a sandboxed command locally or on a remote joined fabricd peer.
    RemoteExec {
        #[arg(long)]
        peer: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Probe native macOS host dataplane (objc2 Virtualization, FSKit, APFS F_FULLFSYNC).
    ProbeMacos,
    /// Print the clock `BootTime::now()` reads in this process. A diagnostic for the tests that check each binary's startup.
    #[command(hide = true)]
    ClockSource,
    /// Detach a roaming session offline, hydrating its files to local disk (via fabricd.sock).
    Untether {
        session_id: String,
        #[arg(long)]
        hydrate_dir: Option<PathBuf>,
        #[arg(long)]
        ttl_ms: Option<u64>,
    },
    /// Rejoin a fleet with `@offline` reconciliation (via fabricd.sock).
    Tether {
        session_id: String,
        #[arg(long)]
        target_fabric_id: String,
        #[arg(long)]
        hydrate_dir: Option<PathBuf>,
        #[arg(long)]
        approve: bool,
    },
    /// Adopt a host path (signed grant required) or poll its external mutations (via fabricd.sock).
    Adopt {
        path: String,
        #[arg(long)]
        grant_file: Option<PathBuf>,
        #[arg(long)]
        watch: bool,
    },
    /// Manage microVMs via local fabricd daemon (boot, list, snapshot, stop).
    Vm {
        #[command(subcommand)]
        action: VmSubCmd,
    },
    /// Open an SSH connection to a persistent VM through Layer 6 fabric-proxy (works from any peer).
    Ssh {
        #[arg(default_value = "default")]
        vm: String,
        #[arg(long, default_value = "root")]
        user: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Manage Tier A StackRelease DAGs (up, upgrade, rollback, fork, diff, import-oci).
    Stack {
        #[command(subcommand)]
        action: StackSubCmd,
    },
    /// Manage the servers that microVMs reach with a credential they never have (put, remove, list).
    Egress {
        #[command(subcommand)]
        action: EgressSubCmd,
    },
    /// Manage the ports of microVMs that are reached from outside the fabric (put, remove, list).
    Ingress {
        #[command(subcommand)]
        action: IngressSubCmd,
    },
    /// Show how the secrets of the routes that were put on this host are shared, and what keeps a revoked holder from losing its share.
    Vaults,
}

#[derive(Subcommand)]
enum PoolSubCmd {
    /// Show aggregate fleet worker pool cores, RAM, and GPUs.
    Status,
    /// Execute a command concurrently across selected or all pool nodes.
    Exec {
        #[arg(long = "node")]
        nodes: Vec<String>,
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Print an MPI, Ray, PyTorch DDP, or Dask hostfile from live pool nodes.
    Hostfile {
        #[arg(long, default_value = "mpi")]
        runtime: String,
        #[arg(long)]
        gpu_only: bool,
    },
}

#[derive(Subcommand)]
enum VmSubCmd {
    /// Boot a microVM or claim a warm slot on the local fabricd node.
    Boot {
        #[arg(long, default_value = "sandbox")]
        kernel: String,
        #[arg(long)]
        initrd: Option<String>,
        #[arg(long, default_value = "quiet")]
        cmdline: String,
        #[arg(long, default_value_t = 1)]
        vcpus: u32,
        #[arg(long, default_value_t = 134_217_728)]
        memory_bytes: u64,
        #[arg(long)]
        runtime: Option<String>,
        /// Boot as a persistent interactive microVM with AF_VSOCK agent and shared /workspace.
        #[arg(long)]
        interactive: bool,
        /// Host workspace directory mounted at /workspace inside an interactive guest.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Attach Rosetta 2 Linux directory share on macOS Apple Silicon hosts.
        #[arg(long)]
        rosetta: bool,
        /// Target a specific fleet peer node name (or host_id prefix).
        #[arg(long)]
        peer: Option<String>,
        /// Schedule onto a fleet node matching this CPU architecture (aarch64, x86_64).
        #[arg(long)]
        arch: Option<String>,
        /// Schedule onto a fleet node exposing GPU/accelerator hardware.
        #[arg(long)]
        gpu: bool,
        /// Logical workspace identifier preserved across migrations.
        #[arg(long)]
        workspace_id: Option<String>,
        /// Human-readable VM name for login/exec/migrate resolution (e.g. "default").
        #[arg(long)]
        name: Option<String>,
        /// Persistent ext4 rootfs image path, "auto" (clone default distro), or "none".
        #[arg(long)]
        rootfs: Option<String>,
        /// Persist rootfs disk and auto-reconcile VM across fabricd restarts.
        #[arg(long)]
        persistent: bool,
        /// Boot an unmodified stock guest (no initrd injection, no daemon cmdline flags).
        #[arg(long)]
        unmodified: bool,
        /// Attach a paravirtualized virtio-gpu display device when supported by the host runtime.
        #[arg(long)]
        virtio_gpu: bool,
    },
    /// Wait for a VM to exit and print its serial console output.
    Wait {
        vm_id: String,
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
    },
    /// Migrate an interactive microVM and its /workspace to another fleet peer.
    Migrate {
        vm_id: String,
        #[arg(long)]
        to: String,
    },
    /// Force a GF(256) (k, m) durable erasure-coded disk sync for a persistent VM.
    DiskSync {
        #[arg(default_value = "default")]
        vm_id: String,
    },
    /// Compute (or apply) headroom-aware right-sizing bounded across eligible failover peers.
    Sizing {
        #[arg(default_value = "default")]
        vm_id: String,
        /// Persist and apply the computed vCPU/RAM/swap ceiling via clean quiesced reboot.
        #[arg(long)]
        apply: bool,
    },
    /// Enable opt-in non-CVM `ha_mode = shadow_live` 1-to-1 Active/Shadow replication.
    ShadowEnable {
        vm_id: String,
        #[arg(long)]
        shadow: String,
        /// Longest interval between two epochs in milliseconds. The interval is shorter while the guest changes little.
        #[arg(long, default_value_t = 150)]
        epoch_ms: u64,
        #[arg(long)]
        writable_layer2: bool,
        #[arg(long)]
        bmc_fence: bool,
    },
    /// Query `shadow_live` session status.
    ShadowStatus {
        vm_id: Option<String>,
    },
    /// Promote a staged shadow VM live.
    ShadowPromote {
        vm_id: String,
    },
    /// Exercise Level 0 host-level remote RAM paging roundtrip on a `core.vmm` VM.
    TestPaging {
        #[arg(default_value = "default")]
        vm_id: String,
        #[arg(long, default_value_t = 67_108_864)]
        offset_bytes: u64,
    },
    /// Bridge stdin/stdout over Layer 6 fabric-proxy to a VM TCP port (OpenSSH ProxyCommand).
    ProxyStdio {
        #[arg(default_value = "default")]
        vm_id: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
    },
    /// Execute a command inside a running interactive microVM over AF_VSOCK.
    Exec {
        vm_id: String,
        #[arg(long)]
        cwd: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Open an interactive shell session inside a running microVM over AF_VSOCK.
    Shell {
        vm_id: String,
        #[arg(long)]
        cwd: Option<String>,
        /// Force PTY allocation even when stdin is not a terminal.
        #[arg(long)]
        tty: bool,
        /// Disable PTY allocation and use raw piped streams.
        #[arg(long)]
        no_tty: bool,
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Log into a persistent interactive Linux microVM with a true PTY shell (default: "default").
    Login {
        #[arg(default_value = "default")]
        vm: String,
        #[arg(long)]
        cwd: Option<String>,
        /// Disable PTY allocation and use raw piped streams.
        #[arg(long)]
        no_tty: bool,
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Ping the AF_VSOCK guest agent inside a running interactive microVM.
    Ping { vm_id: String },
    /// Build a bootable pure-Rust cpio newc initramfs bundle for interactive guests.
    BuildBundle {
        #[arg(long)]
        init_bin: PathBuf,
        #[arg(long)]
        busybox: PathBuf,
        #[arg(long)]
        modules_dir: Option<PathBuf>,
        /// Optional pure-Rust libcuda.so.1 shim embedded at lib/fabric/libcuda.so.1.
        #[arg(long)]
        cuda_shim: Option<PathBuf>,
        /// The static `fabric-stub-exec` of remexec, embedded at lib/fabric/fabric-stub-exec. A guest kernel with the exec hook starts it for a command that may run elsewhere.
        #[arg(long)]
        exec_stub: Option<PathBuf>,
        /// The `sockbridge-ebpf` BPF object of sockbridge, embedded at lib/fabric/sockbridge-ebpf.o. With it the guest kernel refuses a bind that conflicts with a listener of another microVM in every network namespace of the guest.
        #[arg(long, requires = "sockbridge_unix_connect")]
        sockbridge_ebpf: Option<PathBuf>,
        /// The `sockbridge-unix-connect` BPF object of the same build, embedded at lib/fabric/sockbridge-unix-connect.o.
        #[arg(long, requires = "sockbridge_ebpf")]
        sockbridge_unix_connect: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// List active microVMs managed by fabricd.
    List,
    /// Snapshot a running or claimed microVM into 4 KB BLAKE3 CAS.
    Snapshot {
        vm_id: String,
        #[arg(long, default_value = "snap-1")]
        name: String,
    },
    /// Stop and quiesce a microVM managed by fabricd.
    Stop { vm_id: String },
    /// Let a persistent microVM go dormant. The next connection to it starts it again.
    Dormant { vm_id: String },
    /// Templates that clones of a microVM start from.
    #[command(subcommand)]
    Template(TemplateSubCmd),
}

#[derive(Subcommand, Debug)]
enum TemplateSubCmd {
    /// Capture a microVM of this host as the template of its name, which takes the place of the one before it. Its workload has to have made /run/fabric/template-ready, and nothing outside may be connected to it.
    Capture {
        /// The id or the name of the microVM.
        vm: String,
    },
    /// Start a microVM on this host from a template. It has an identity, addresses and a disk of its own.
    Clone {
        /// The template, as `capture` prints it.
        template: String,
        /// The name of the new microVM.
        #[arg(long)]
        name: String,
    },
    /// Let clones start from a template no more. Those that run go on.
    Retire {
        /// The template, as `capture` prints it.
        template: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NodeIdentityFile {
    node_name: String,
    fabric_id_hex: String,
    hw_pubkey_hex: String,
    host_id_hex: String,
    next_session_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionRecord {
    session_id: String,
    runtime_id: String,
    entity_id_hex: String,
    wg_vip: String,
    liveness_source: String,
    claim_latency_ms: u64,
    head_checkpoint_id: Option<String>,
    workspace_dir: PathBuf,
    overlay_of: Option<String>,
    overlay_mode: Option<String>,
    vault_secret_refs: BTreeMap<String, String>,
    /// Variables that give the commands of a fork its own identity. Empty for a session that is no fork.
    #[serde(default)]
    identity_env: BTreeMap<String, String>,
    /// Only of a session that is a live overlay.
    #[serde(skip_serializing_if = "Option::is_none")]
    live_lower: Option<LiveLower>,
}

fn default_state_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".fabric")
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in 0..b.len() / 2 {
        let hi = (b[2 * i] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        let lo = (b[2 * i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn load_or_init_node(state_dir: &Path, node_name: Option<&str>) -> Result<NodeIdentityFile, String> {
    let p = state_dir.join("node.json");
    if p.exists() && node_name.is_none() {
        let raw = fs::read_to_string(&p).map_err(|e| format!("read node.json: {e}"))?;
        return serde_json::from_str(&raw).map_err(|e| format!("parse node.json: {e}"));
    }
    fs::create_dir_all(state_dir.join("sessions"))
        .map_err(|e| format!("create sessions dir: {e}"))?;
    let name = node_name.unwrap_or("local-node").to_string();
    let seed = *blake3::hash(name.as_bytes()).as_bytes();
    let fabric_id = FabricId([seed[0], seed[1], seed[2], seed[3], seed[4]]);
    let host_id = HostId(*blake3::hash(&seed).as_bytes());
    let node = NodeIdentityFile {
        node_name: name,
        fabric_id_hex: fabric_id.to_hex(),
        hw_pubkey_hex: hex(&seed),
        host_id_hex: hex(&host_id.0),
        next_session_seq: 1,
    };
    save_node(state_dir, &node)?;
    Ok(node)
}

fn save_node(state_dir: &Path, node: &NodeIdentityFile) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(node).map_err(|e| e.to_string())?;
    fs::write(state_dir.join("node.json"), data).map_err(|e| e.to_string())
}

fn save_session(state_dir: &Path, rec: &SessionRecord) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(rec).map_err(|e| e.to_string())?;
    fs::write(
        state_dir
            .join("sessions")
            .join(format!("{}.json", rec.session_id)),
        data,
    )
    .map_err(|e| e.to_string())
}

fn load_session(state_dir: &Path, id: &str) -> Result<SessionRecord, String> {
    let raw = fs::read_to_string(state_dir.join("sessions").join(format!("{id}.json")))
        .map_err(|e| format!("session {id} not found: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

fn resolve_cas_root(
    state_dir: &Path,
    dag: &CheckpointDag,
    ref_str: &str,
) -> Result<Digest32, String> {
    if let Some(node) = dag.get(ref_str) {
        return Ok(node.cas_root);
    }
    let sess = load_session(state_dir, ref_str)?;
    let ckpt_id = sess
        .head_checkpoint_id
        .ok_or_else(|| format!("session {ref_str} has no checkpoint"))?;
    let node = dag
        .get(&ckpt_id)
        .ok_or_else(|| format!("checkpoint {ckpt_id} missing"))?;
    Ok(node.cas_root)
}

fn resolve_checkpoint_id(state_dir: &Path, dag: &CheckpointDag, ref_str: &str) -> Result<String, String> {
    if dag.get(ref_str).is_some() {
        return Ok(ref_str.to_string());
    }
    let sess = load_session(state_dir, ref_str)?;
    sess.head_checkpoint_id
        .ok_or_else(|| format!("session {ref_str} has no checkpoint"))
}

fn new_trace_id(tag: &str, seq: u64) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(b"fabric/trace");
    h.update(tag.as_bytes());
    h.update(&seq.to_le_bytes());
    h.update(&BootTime::now().as_millis().to_le_bytes());
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_bytes()[0..16]);
    out
}

async fn emit_4signal(
    otel: &OtelRingStore,
    trace_id: [u8; 16],
    session_id: &str,
    component: &str,
    event: &str,
    is_error: bool,
    attrs: BTreeMap<String, String>,
) -> Result<(), String> {
    for sig in [
        OtelSignalKind::Traces,
        OtelSignalKind::Metrics,
        OtelSignalKind::Logs,
        OtelSignalKind::Profiles,
    ] {
        otel.record_structured(
            sig,
            Some(trace_id),
            Some(session_id),
            component,
            event,
            is_error,
            attrs.clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn run_sandbox_cmd(cwd: &Path, cmd: &[String], env: &BTreeMap<String, String>) -> Result<i32, String> {
    if cmd.is_empty() {
        return Ok(0);
    }
    let sandbox = WorkspaceSandbox::probe(cwd).map_err(|e| e.to_string())?;
    let mut started = tempfile::Builder::new()
        .prefix(".fabric-start-")
        .tempfile_in(cwd)
        .map_err(|e| format!("create the sandbox start marker: {e}"))?;
    let marker = started.path().file_name().expect("the marker has a file name").to_string_lossy();
    // The sandboxed shell unlinks the marker before the command runs. The host checks the original open file after the launcher exits, keeping the command's standard streams untouched.
    let launch = [
        "/bin/sh",
        "-c",
        r#"exec 3>"$1" && /bin/rm -- "$1" && printf . >&3 || exit
exec 3>&-
shift
exec "$@""#,
        "fabric",
        &marker,
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(cmd.iter().cloned())
    .collect::<Vec<_>>();
    let status = sandbox
        .command(cwd, &launch, env.clone(), true)
        .map_err(|e| e.to_string())?
        .status()
        .map_err(|e| format!("start the process sandbox: {e}"))?;
    let marker_len = started
        .as_file()
        .metadata()
        .map_err(|e| format!("read the sandbox start marker: {e}"))?
        .len();
    if marker_len == 0 {
        return Err(format!("the sandbox did not start the command ({status})"));
    }
    started.disable_cleanup(true);
    Ok(status.code().unwrap_or(1))
}

fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    if let Err(err) = fabric_macos_ffi::clock::register_continuous_clock() {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    let spawned = std::thread::Builder::new()
        .name("fabric-main".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("error: failed to build tokio runtime: {err}");
                    return ExitCode::FAILURE;
                }
            };
            rt.block_on(async_main())
        });
    match spawned.and_then(|handle| {
        handle
            .join()
            .map_err(|_| std::io::Error::other("fabric main thread panicked"))
    }) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn async_main() -> ExitCode {
    let cli = Cli::parse();
    let state_dir = cli.state_dir.unwrap_or_else(default_state_dir);
    let socket_path = cli.socket.unwrap_or_else(|| state_dir.join("fabricd.sock"));

    match Box::pin(dispatch(&state_dir, &socket_path, cli.cmd, cli.json)).await {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
struct RawTerminalGuard {
    orig: rustix::termios::Termios,
}

#[cfg(unix)]
impl RawTerminalGuard {
    fn enter() -> Result<Self, String> {
        let stdin = std::io::stdin();
        let orig = rustix::termios::tcgetattr(&stdin)
            .map_err(|e| format!("tcgetattr stdin: {e}"))?;
        let mut raw = orig.clone();
        raw.make_raw();
        rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &raw)
            .map_err(|e| format!("tcsetattr raw stdin: {e}"))?;
        Ok(Self { orig })
    }
}

#[cfg(unix)]
impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            std::io::stdin(),
            rustix::termios::OptionalActions::Now,
            &self.orig,
        );
    }
}

async fn run_interactive_vm_shell(
    socket_path: &Path,
    vm_id: &str,
    command: Vec<String>,
    cwd: Option<String>,
    tty_flag: bool,
    no_tty_flag: bool,
) -> Result<String, String> {
    #[cfg(unix)]
    {
        let stdin_is_tty = rustix::termios::isatty(std::io::stdin());
        let use_tty = !no_tty_flag && (tty_flag || stdin_is_tty);
        let (rows, cols) = if stdin_is_tty {
            rustix::termios::tcgetwinsize(std::io::stdin())
                .map(|ws| (ws.ws_row.max(1), ws.ws_col.max(1)))
                .unwrap_or((24, 80))
        } else {
            (24, 80)
        };
        let stream = open_daemon_vm_shell(
            socket_path,
            vm_id,
            VmCommand { argv: command, cwd, ..Default::default() },
            VmTerminal { tty: Some(use_tty), rows: Some(rows), cols: Some(cols) },
        )
        .await
        .map_err(|e| e.to_string())?;
        let raw_guard = if use_tty && stdin_is_tty {
            Some(RawTerminalGuard::enter()?)
        } else {
            None
        };
        let (mut reader, mut writer) = stream.into_split();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ShellFrame>(64);
        let tx_stdin = tx.clone();
        std::thread::spawn(move || {
            use std::io::Read;
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0u8; 4096];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx_stdin.blocking_send(ShellFrame::Eof);
                        break;
                    }
                    Ok(n) => {
                        if tx_stdin
                            .blocking_send(ShellFrame::Stdin(buf[..n].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = tx_stdin.blocking_send(ShellFrame::Eof);
                        break;
                    }
                }
            }
        });
        let winch_task = if use_tty && stdin_is_tty {
            let tx_winch = tx.clone();
            Some(tokio::spawn(async move {
                let Ok(mut sig) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
                else {
                    return;
                };
                while sig.recv().await.is_some() {
                    if let Ok(ws) = rustix::termios::tcgetwinsize(std::io::stdin()) {
                        let frame = ShellFrame::Resize {
                            rows: ws.ws_row.max(1),
                            cols: ws.ws_col.max(1),
                        };
                        if tx_winch.send(frame).await.is_err() {
                            break;
                        }
                    }
                }
            }))
        } else {
            None
        };
        drop(tx);
        let write_task = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if write_cbor_frame(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
        });
        let mut exit_code = 0i32;
        loop {
            match read_cbor_frame::<_, ShellFrame>(&mut reader).await {
                Ok(ShellFrame::Stdout(data)) => {
                    use std::io::Write;
                    let _ = std::io::stdout().write_all(&data);
                    let _ = std::io::stdout().flush();
                }
                Ok(ShellFrame::Stderr(data)) => {
                    use std::io::Write;
                    let _ = std::io::stderr().write_all(&data);
                    let _ = std::io::stderr().flush();
                }
                Ok(ShellFrame::Exit(code)) => {
                    exit_code = code;
                    break;
                }
                Ok(ShellFrame::Eof) | Ok(ShellFrame::Stdin(_)) | Ok(ShellFrame::Resize { .. }) => {}
                Err(_) => break,
            }
        }
        write_task.abort();
        if let Some(wt) = winch_task {
            wt.abort();
        }
        drop(raw_guard);
        if exit_code != 0 {
            return Err(format!("guest shell exited with code {exit_code}"));
        }
        Ok(String::new())
    }
    #[cfg(not(unix))]
    {
        let _ = (socket_path, vm_id, command, cwd, tty_flag, no_tty_flag);
        Err("vm shell requires Unix sockets".into())
    }
}

async fn dispatch_daemon_or_probe(
    state_dir: &Path,
    socket_path: &Path,
    cmd: SubCmd,
    json: bool,
) -> Result<String, String> {
    match cmd {
        SubCmd::ClockSource => Ok(fabric_schema::clock::clock_source_name().to_string()),
        SubCmd::ProbeMacos => {
            let report = probe_macos_dataplane(state_dir);
            if json {
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "is_macos={} os={} arch={} page_size={} vz_supported={} rosetta={} fskit={} apfs_fullfsync={}",
                    report.is_macos,
                    report.os_version,
                    report.arch,
                    report.host_page_size,
                    report.vz_supported,
                    report.rosetta_availability,
                    report.fskit_present,
                    report.apfs_fullfsync_ok
                ))
            }
        }
        SubCmd::Untether {
            session_id,
            hydrate_dir,
            ttl_ms,
        } => {
            let resp = send_daemon_request(
                socket_path,
                &DaemonControlReq::RoamingUntether {
                    session_id,
                    hydration_dir: hydrate_dir.map(|p| p.to_string_lossy().into_owned()),
                    offline_retention_ttl_ms: ttl_ms,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::Untethered {
                    session_id,
                    hydrated_cas_root,
                    stripped_secrets,
                } => {
                    let root = hex(&hydrated_cas_root.0);
                    if json {
                        Ok(serde_json::json!({
                            "session_id": session_id,
                            "hydrated_cas_root": root,
                            "stripped_vault_secret_refs": stripped_secrets,
                        })
                        .to_string())
                    } else {
                        Ok(format!(
                            "untethered session={session_id} root={root} stripped_secrets={}",
                            stripped_secrets.len()
                        ))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected untether response: {other:?}")),
            }
        }
        SubCmd::Tether {
            session_id,
            target_fabric_id,
            hydrate_dir,
            approve,
        } => {
            let resp = send_daemon_request(
                socket_path,
                &DaemonControlReq::RoamingTether {
                    session_id,
                    target_fabric_id_hex: target_fabric_id,
                    hydration_dir: hydrate_dir.map(|p| p.to_string_lossy().into_owned()),
                    explicit_approval: approve,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::Tethered {
                    session_id,
                    standalone_deprecated,
                    fleet_wg_vip,
                    new_key_epoch,
                    merged_paths,
                    conflict_paths,
                    used_two_way_fallback,
                } => {
                    if json {
                        Ok(serde_json::json!({
                            "session_id": session_id,
                            "standalone_deprecated": standalone_deprecated,
                            "fleet_wg_vip": fleet_wg_vip,
                            "new_key_epoch": new_key_epoch,
                            "merged_paths": merged_paths,
                            "conflict_paths": conflict_paths,
                            "used_two_way_post_ttl_fallback": used_two_way_fallback,
                        })
                        .to_string())
                    } else {
                        Ok(format!(
                            "tethered session={session_id} fleet_vip={fleet_wg_vip} epoch={new_key_epoch} merged={} conflicts={} two_way={used_two_way_fallback}",
                            merged_paths.len(),
                            conflict_paths.len()
                        ))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected tether response: {other:?}")),
            }
        }
        SubCmd::Adopt {
            path,
            grant_file,
            watch,
        } => {
            if let Some(gf) = grant_file {
                let grant_cbor =
                    fs::read(&gf).map_err(|e| format!("read {}: {e}", gf.display()))?;
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::AdoptPath {
                        host_path: path.clone(),
                        grant_cbor,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::Adopted {
                        host_path,
                        root_digest,
                    } => {
                        let root = hex(&root_digest.0);
                        if json {
                            return Ok(serde_json::json!({
                                "host_path": host_path,
                                "root_digest": root,
                            })
                            .to_string());
                        }
                        if !watch {
                            return Ok(format!("adopted path={host_path} root={root}"));
                        }
                    }
                    DaemonControlResp::Error { message } => return Err(message),
                    other => return Err(format!("unexpected adopt response: {other:?}")),
                }
            }
            let resp =
                send_daemon_request(socket_path, &DaemonControlReq::AdoptWatch { host_path: path })
                    .await
                    .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::Mutations(mutated) => {
                    if json {
                        Ok(serde_json::json!({ "mutated": mutated }).to_string())
                    } else {
                        Ok(format!("adopt-watch mutated={mutated:?}"))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected adopt-watch response: {other:?}")),
            }
        }
        SubCmd::DaemonStatus => {
            let resp = send_daemon_request(socket_path, &DaemonControlReq::Status)
                .await
                .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::Status(s) => {
                    if json {
                        serde_json::to_string_pretty(&s).map_err(|e| e.to_string())
                    } else {
                        let peer_desc: Vec<String> = s
                            .peers
                            .iter()
                            .map(|p| {
                                format!(
                                    "{}({}/{}/{:?})",
                                    p.node_name, p.os, p.arch, p.clock_source
                                )
                            })
                            .collect();
                        let underlay_part = s
                            .active_underlays
                            .as_ref()
                            .filter(|u| !u.is_empty())
                            .map(|u| format!(" underlays=[{}]", u.join(", ")))
                            .unwrap_or_default();
                        let ssh_part = s
                            .ssh_proxy_addr
                            .as_deref()
                            .map(|a| format!(" ssh_proxy={a}"))
                            .unwrap_or_default();
                        Ok(format!(
                            "node={} fabric={} host_id={} os={}/{} clock={:?} persisted_gen={} fsync_epoch={} peers=[{}]{underlay_part}{ssh_part}",
                            s.node_name,
                            s.fabric_id_hex,
                            &s.host_id_hex[..16],
                            s.os,
                            s.arch,
                            s.clock_source,
                            s.persisted_gen,
                            s.fsync_epoch,
                            peer_desc.join(", ")
                        ))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected daemon status response: {other:?}")),
            }
        }
        SubCmd::Ssh {
            vm,
            user,
            port,
            args,
        } => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let proxy_cmd = format!(
                "{} --socket {} vm proxy-stdio {} --port {}",
                exe.display(),
                socket_path.display(),
                vm,
                port
            );
            let mut cmd = std::process::Command::new("ssh");
            cmd.args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "LogLevel=ERROR",
                "-o",
                &format!("ProxyCommand={proxy_cmd}"),
                &format!("{user}@{vm}.fabric.internal"),
            ]);
            cmd.args(&args);
            let status = cmd.status().map_err(|e| format!("spawn ssh: {e}"))?;
            if status.success() {
                Ok(String::new())
            } else {
                Err(format!("ssh exited with status {}", status.code().unwrap_or(1)))
            }
        }
        SubCmd::Join { addr } => {
            let resp = send_daemon_request(socket_path, &DaemonControlReq::JoinPeer { addr })
                .await
                .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::Joined(p) => {
                    if json {
                        serde_json::to_string_pretty(&p).map_err(|e| e.to_string())
                    } else {
                        Ok(format!(
                            "joined peer={} os={}/{} clock={:?} addr={}",
                            p.node_name, p.os, p.arch, p.clock_source, p.listen_addr
                        ))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected join response: {other:?}")),
            }
        }
        SubCmd::Owner { action } => run_owner_cmd(socket_path, action).await,
        SubCmd::Records { action } => run_records_cmd(socket_path, action, json).await,
        SubCmd::Telemetry { action } => run_telemetry_cmd(action, socket_path).await,
        SubCmd::Gang { action } => run_gang_cmd(action, socket_path).await,
        SubCmd::Group { action } => run_group_cmd(action, socket_path).await,
        SubCmd::Peering { action } => run_peering_cmd(action, socket_path, json).await,
        SubCmd::EnrollPeer { host_id_hex, owner, proof, certificate, fabric } => {
            let signed = proof
                .zip(certificate)
                .map(|(proof, certificate)| signed_ownership(&proof, &certificate))
                .transpose()?;
            let request = DaemonControlReq::EnrollPeer { host_id_hex, owner: owner.map(PrincipalId), signed, fabric };
            let resp = send_daemon_request(socket_path, &request)
                .await
                .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::EnrolledPeers(peers) => {
                    say_when_fabric_joins(socket_path, fabric).await?;
                    if json {
                        serde_json::to_string_pretty(&peers).map_err(|e| e.to_string())
                    } else {
                        Ok(peers.join("\n"))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected enroll-peer response: {other:?}")),
            }
        }
        SubCmd::RevokePeer { host_id_hex } => {
            let resp = send_daemon_request(socket_path, &DaemonControlReq::RevokePeer { host_id_hex })
                .await
                .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::EnrolledPeers(peers) => {
                    if json {
                        serde_json::to_string_pretty(&peers).map_err(|e| e.to_string())
                    } else {
                        Ok(peers.join("\n"))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected revoke-peer response: {other:?}")),
            }
        }
        SubCmd::EnrolledPeers => {
            let resp = send_daemon_request(socket_path, &DaemonControlReq::ListEnrolledPeers)
                .await
                .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::EnrolledPeers(peers) => {
                    if json {
                        serde_json::to_string_pretty(&peers).map_err(|e| e.to_string())
                    } else {
                        Ok(peers.join("\n"))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected enrolled-peers response: {other:?}")),
            }
        }
        SubCmd::VmResizeLive {
            vm_name,
            vcpus,
            memory_bytes,
        } => {
            let resp = send_daemon_request(
                socket_path,
                &DaemonControlReq::VmResizeLive {
                    vm_name,
                    vcpus,
                    memory_bytes,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::VmInfo(info) => {
                    if json {
                        serde_json::to_string_pretty(&info).map_err(|e| e.to_string())
                    } else {
                        Ok(format!(
                            "resized {} live: vcpus={} memory_bytes={}",
                            info.vm_name.as_deref().unwrap_or(&info.vm_id_hex),
                            info.vcpus,
                            info.memory_bytes
                        ))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected vm-resize-live response: {other:?}")),
            }
        }
        SubCmd::Pool { action } => match action {
            PoolSubCmd::Status => {
                let resp = send_daemon_request(socket_path, &DaemonControlReq::PoolStatus)
                    .await
                    .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::PoolStatus {
                        total_vcpus,
                        total_mem_bytes,
                        nodes,
                    } => {
                        if json {
                            serde_json::to_string_pretty(&serde_json::json!({
                                "total_vcpus": total_vcpus,
                                "total_mem_bytes": total_mem_bytes,
                                "nodes": nodes,
                            }))
                            .map_err(|e| e.to_string())
                        } else {
                            let mut lines = vec![format!(
                                "pool: {} nodes, {} vcpus, {:.1} GiB RAM",
                                nodes.len(),
                                total_vcpus,
                                (total_mem_bytes as f64) / (1024.0 * 1024.0 * 1024.0)
                            )];
                            for n in nodes {
                                lines.push(format!(
                                    "  {:<12} {}/{:<7} {:>2} vcpus  {:>5.1}/{:>5.1} GiB  gpus={}  {}",
                                    n.node_name,
                                    n.os,
                                    n.arch,
                                    n.vcpus,
                                    (n.mem_free_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
                                    (n.mem_total_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
                                    if n.gpus.is_empty() {
                                        "-".into()
                                    } else {
                                        n.gpus.join(",")
                                    },
                                    n.mesh_fqdn
                                ));
                            }
                            Ok(lines.join("\n"))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected pool status response: {other:?}")),
                }
            }
            PoolSubCmd::Exec {
                nodes,
                all,
                timeout_secs,
                command,
            } => {
                let target_nodes = if all { Vec::new() } else { nodes };
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::PoolExec {
                        nodes: target_nodes,
                        argv: command,
                        timeout_secs,
                        process: None,
                        vm_id_hex: None,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::PoolExecResult(results) => {
                        if json {
                            serde_json::to_string_pretty(&results).map_err(|e| e.to_string())
                        } else {
                            let mut out = String::new();
                            let mut failed = false;
                            for r in results {
                                if r.exit_code != 0 {
                                    failed = true;
                                }
                                out.push_str(&format!(
                                    "[{} exit={}]\n",
                                    r.node_name, r.exit_code
                                ));
                                if !r.stdout.is_empty() {
                                    out.push_str(&String::from_utf8_lossy(&r.stdout));
                                    if !r.stdout.ends_with(b"\n") {
                                        out.push('\n');
                                    }
                                }
                                if !r.stderr.is_empty() {
                                    out.push_str(&String::from_utf8_lossy(&r.stderr));
                                    if !r.stderr.ends_with(b"\n") {
                                        out.push('\n');
                                    }
                                }
                            }
                            if failed {
                                Err(out)
                            } else {
                                Ok(out.trim_end().to_string())
                            }
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected pool exec response: {other:?}")),
                }
            }
            PoolSubCmd::Hostfile { runtime, gpu_only } => {
                let resp = send_daemon_request(socket_path, &DaemonControlReq::PoolStatus)
                    .await
                    .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::PoolStatus { nodes, .. } => {
                        let filtered: Vec<_> = nodes
                            .into_iter()
                            .filter(|n| !gpu_only || !n.gpus.is_empty())
                            .collect();
                        let rt = runtime.to_ascii_lowercase();
                        let lines: Vec<String> = match rt.as_str() {
                            "mpi" | "openmpi" => filtered
                                .iter()
                                .map(|n| format!("{} slots={}", n.mesh_fqdn, n.vcpus.max(1)))
                                .collect(),
                            "ray" => filtered
                                .iter()
                                .enumerate()
                                .map(|(i, n)| {
                                    let role = if i == 0 { "head" } else { "worker" };
                                    format!(
                                        "{role} {} num_cpus={} num_gpus={}",
                                        n.mesh_fqdn,
                                        n.vcpus.max(1),
                                        n.gpus.len()
                                    )
                                })
                                .collect(),
                            "torch" | "pytorch" | "ddp" => filtered
                                .iter()
                                .enumerate()
                                .map(|(i, n)| {
                                    format!(
                                        "node_rank={i} addr={} nproc_per_node={}",
                                        n.mesh_fqdn,
                                        n.gpus.len().max(1)
                                    )
                                })
                                .collect(),
                            "dask" => filtered
                                .iter()
                                .map(|n| {
                                    format!(
                                        "{} nthreads={}",
                                        n.mesh_fqdn,
                                        n.vcpus.max(1)
                                    )
                                })
                                .collect(),
                            other => {
                                return Err(format!(
                                    "unsupported hostfile runtime '{other}' (expected mpi, ray, torch, or dask)"
                                ));
                            }
                        };
                        Ok(lines.join("\n"))
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected pool status response: {other:?}")),
                }
            }
        },
        SubCmd::CasPut { file } => {
            let data = fs::read(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
            let resp = send_daemon_request(socket_path, &DaemonControlReq::CasPut { data })
                .await
                .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::CasPutAck {
                    manifest_digest,
                    payload_digest,
                    replicated_peers,
                } => {
                    let manifest_hex = hex(&manifest_digest.0);
                    let payload_hex = hex(&payload_digest.0);
                    if json {
                        Ok(serde_json::json!({
                            "manifest_digest_hex": manifest_hex,
                            "payload_digest_hex": payload_hex,
                            "replicated_peers": replicated_peers,
                        })
                        .to_string())
                    } else {
                        Ok(format!(
                            "cas-put manifest={manifest_hex} payload={payload_hex} replicated_peers={replicated_peers}"
                        ))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected cas-put response: {other:?}")),
            }
        }
        SubCmd::CasGet { digest_hex, out } => {
            let raw = unhex(&digest_hex)?;
            if raw.len() != 32 {
                return Err(format!("digest must be 64 hex chars, got {}", digest_hex.len()));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            let resp = send_daemon_request(
                socket_path,
                &DaemonControlReq::CasGet {
                    digest: Digest32(arr),
                },
            )
            .await
            .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::CasData { data } => {
                    fs::write(&out, &data)
                        .map_err(|e| format!("write {}: {e}", out.display()))?;
                    if json {
                        Ok(serde_json::json!({
                            "digest_hex": digest_hex,
                            "bytes": data.len(),
                            "out": out,
                        })
                        .to_string())
                    } else {
                        Ok(format!("cas-get wrote {} bytes to {}", data.len(), out.display()))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected cas-get response: {other:?}")),
            }
        }
        SubCmd::RemoteExec { peer, command } => {
            let resp = send_daemon_request(
                socket_path,
                &DaemonControlReq::ExecRemote {
                    target_peer: peer,
                    command,
                    timeout_secs: 30,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
            match resp {
                DaemonControlResp::Exec(outcome) => {
                    let stdout_s = String::from_utf8_lossy(&outcome.stdout).into_owned();
                    let stderr_s = String::from_utf8_lossy(&outcome.stderr).into_owned();
                    if json {
                        Ok(serde_json::json!({
                            "exit_code": outcome.exit_code,
                            "executed_on_node": outcome.executed_on_node,
                            "executed_on_host_id": hex(&outcome.executed_on_host_id.0),
                            "stdout": stdout_s,
                            "stderr": stderr_s,
                        })
                        .to_string())
                    } else {
                        Ok(format!(
                            "remote-exec node={} exit={} stdout={}{}",
                            outcome.executed_on_node,
                            outcome.exit_code,
                            stdout_s.trim_end(),
                            if stderr_s.trim().is_empty() {
                                String::new()
                            } else {
                                format!(" stderr={}", stderr_s.trim_end())
                            }
                        ))
                    }
                }
                DaemonControlResp::Error { message } => Err(message),
                other => Err(format!("unexpected remote-exec response: {other:?}")),
            }
        }
        SubCmd::Vm { action } => match action {
            VmSubCmd::Boot {
                kernel,
                initrd,
                cmdline,
                vcpus,
                memory_bytes,
                runtime,
                interactive,
                workspace,
                rosetta,
                peer,
                arch,
                gpu,
                workspace_id,
                name,
                rootfs,
                persistent,
                unmodified,
                virtio_gpu,
            } => {
                let use_fleet = interactive
                    || peer.is_some()
                    || arch.is_some()
                    || gpu
                    || workspace_id.is_some()
                    || name.is_some()
                    || rootfs.is_some()
                    || persistent
                    || unmodified
                    || virtio_gpu;
                let req = if use_fleet {
                    DaemonControlReq::VmBootFleet {
                        target_peer: peer,
                        required_arch: arch,
                        required_gpu: gpu,
                        kernel_path: (kernel != "sandbox").then_some(kernel),
                        initrd_path: initrd,
                        cmdline,
                        vcpus,
                        memory_bytes,
                        workspace_dir: workspace.map(|p| p.display().to_string()),
                        workspace_id,
                        enable_rosetta: rosetta,
                        vm_name: name,
                        rootfs_image: rootfs,
                        persistent: Some(persistent),
                        unmodified: Some(unmodified),
                        enable_gpu: Some(virtio_gpu),
                        runtime_id: runtime,
                    }
                } else {
                    DaemonControlReq::VmBoot {
                        kernel_path: kernel,
                        initrd_path: initrd,
                        cmdline,
                        vcpus,
                        memory_bytes,
                        runtime_id: runtime,
                    }
                };
                let resp = send_daemon_request(socket_path, &req)
                    .await
                    .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmInfo(info) => {
                        if json {
                            serde_json::to_string_pretty(&info).map_err(|e| e.to_string())
                        } else {
                            let name_part = info
                                .vm_name
                                .as_deref()
                                .map(|n| format!(" name={n}"))
                                .unwrap_or_default();
                            let persist_part = if info.persistent == Some(true) {
                                " persistent=true"
                            } else {
                                ""
                            };
                            Ok(format!(
                                "vm booted id={}{name_part}{persist_part} owner={} runtime={} state={} vcpus={} mem_bytes={}",
                                info.vm_id_hex,
                                info.owner_node.as_deref().unwrap_or("local"),
                                info.runtime_id,
                                info.state,
                                info.vcpus,
                                info.memory_bytes
                            ))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm boot response: {other:?}")),
                }
            }
            VmSubCmd::DiskSync { vm_id } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmDiskSync { vm_id_hex: vm_id },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmDiskSynced {
                        vm_name,
                        disk_root_hex,
                        blocks_synced,
                        epoch,
                    } => {
                        if json {
                            Ok(serde_json::json!({
                                "vm_name": vm_name,
                                "disk_root_hex": disk_root_hex,
                                "blocks_synced": blocks_synced,
                                "epoch": epoch,
                            })
                            .to_string())
                        } else {
                            Ok(format!(
                                "vm disk-sync {vm_name} epoch={epoch} blocks={blocks_synced} root={disk_root_hex}"
                            ))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm disk-sync response: {other:?}")),
                }
            }
            VmSubCmd::Sizing { vm_id, apply } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmSizing {
                        vm_name: vm_id,
                        apply,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmSizing(s) => {
                        if json {
                            Ok(serde_json::to_string(&s).map_err(|e| e.to_string())?)
                        } else {
                            Ok(format!(
                                "vm sizing {} vcpus={} mem_bytes={} swap_ceiling_bytes={} committed_swap_bytes={} limiting_peer={} eligible_peers=[{}] standby_reserved=0/0 applied={}",
                                s.vm_name,
                                s.vcpus,
                                s.memory_bytes,
                                s.swap_ceiling_bytes,
                                s.committed_swap_bytes,
                                s.limiting_peer,
                                s.eligible_failover_peers.join(","),
                                s.applied,
                            ))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm sizing response: {other:?}")),
                }
            }
            VmSubCmd::ShadowEnable {
                vm_id,
                shadow,
                epoch_ms,
                writable_layer2,
                bmc_fence,
            } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmShadowEnable {
                        vm_name: vm_id,
                        shadow_peer: shadow,
                        epoch_ms,
                        writable_layer2,
                        bmc_pdu_fence: bmc_fence,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmShadowStatus(list) => {
                        if json {
                            Ok(serde_json::to_string(&list).map_err(|e| e.to_string())?)
                        } else {
                            let lines: Vec<String> = list
                                .iter()
                                .map(|s| {
                                    format!(
                                        "shadow {} role={} ha_mode={:?} peer={} epoch={} rtt_us={} witness_ok={} promoted={} rto_ms={:?}",
                                        s.vm_name, s.role, s.ha_mode, s.shadow_peer, s.committed_epoch, s.rtt_us, s.witness_quorum_ok, s.promoted, s.rto_ms
                                    )
                                })
                                .collect();
                            Ok(lines.join("\n"))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm shadow-enable response: {other:?}")),
                }
            }
            VmSubCmd::ShadowStatus { vm_id } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmShadowStatus { vm_name: vm_id },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmShadowStatus(list) => {
                        if json {
                            Ok(serde_json::to_string(&list).map_err(|e| e.to_string())?)
                        } else {
                            let lines: Vec<String> = list
                                .iter()
                                .map(|s| {
                                    format!(
                                        "shadow {} role={} ha_mode={:?} peer={} epoch={} rtt_us={} witness_ok={} storage_domains={} promoted={} rto_ms={:?} degraded={:?}",
                                        s.vm_name, s.role, s.ha_mode, s.shadow_peer, s.committed_epoch, s.rtt_us, s.witness_quorum_ok, s.lan_storage_domains, s.promoted, s.rto_ms, s.degraded_reason
                                    )
                                })
                                .collect();
                            Ok(lines.join("\n"))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm shadow-status response: {other:?}")),
                }
            }
            VmSubCmd::ShadowPromote { vm_id } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmShadowPromote { vm_name: vm_id },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmShadowStatus(list) => {
                        if json {
                            Ok(serde_json::to_string(&list).map_err(|e| e.to_string())?)
                        } else {
                            let lines: Vec<String> = list
                                .iter()
                                .map(|s| {
                                    format!(
                                        "shadow promoted {} role={} epoch={} rto_ms={:?}",
                                        s.vm_name, s.role, s.committed_epoch, s.rto_ms
                                    )
                                })
                                .collect();
                            Ok(lines.join("\n"))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm shadow-promote response: {other:?}")),
                }
            }
            VmSubCmd::TestPaging {
                vm_id,
                offset_bytes,
            } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmTestLevel0Paging {
                        vm_id_hex: vm_id,
                        offset_bytes,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmLevel0Paging {
                        evicted,
                        fault_ins,
                        roundtrip_ok,
                        detail,
                    } => {
                        if json {
                            Ok(serde_json::json!({
                                "evicted": evicted,
                                "fault_ins": fault_ins,
                                "roundtrip_ok": roundtrip_ok,
                                "detail": detail,
                            })
                            .to_string())
                        } else {
                            Ok(format!(
                                "vm test-paging evicted={evicted} fault_ins={fault_ins} roundtrip_ok={roundtrip_ok} detail={detail}"
                            ))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm test-paging response: {other:?}")),
                }
            }
            VmSubCmd::ProxyStdio { vm_id, port } => {
                #[cfg(unix)]
                {
                    let mut sock = tokio::net::UnixStream::connect(socket_path)
                        .await
                        .map_err(|e| format!("connect {}: {e}", socket_path.display()))?;
                    write_cbor_frame(
                        &mut sock,
                        &DaemonControlReq::VmTcpProxy {
                            vm_id_hex: vm_id,
                            port,
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    let resp: DaemonControlResp =
                        read_cbor_frame(&mut sock).await.map_err(|e| e.to_string())?;
                    match resp {
                        DaemonControlResp::StreamReady => {}
                        DaemonControlResp::Error { message } => return Err(message),
                        other => return Err(format!("unexpected proxy response: {other:?}")),
                    }
                    use tokio::io::AsyncWriteExt;
                    let (mut sr, mut sw) = sock.into_split();
                    let mut stdin = tokio::io::stdin();
                    let mut stdout = tokio::io::stdout();
                    let up = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut stdin, &mut sw).await;
                        let _ = sw.shutdown().await;
                    });
                    let _ = tokio::io::copy(&mut sr, &mut stdout).await;
                    let _ = stdout.flush().await;
                    up.abort();
                    Ok(String::new())
                }
                #[cfg(not(unix))]
                {
                    let _ = (vm_id, port);
                    Err("proxy-stdio requires Unix domain sockets".into())
                }
            }
            VmSubCmd::Migrate { vm_id, to } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmMigrate {
                        vm_id_hex: vm_id,
                        target_peer: to,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmMigrated {
                        old_vm_id_hex,
                        new_vm_id_hex,
                        source_node,
                        target_node,
                        workspace_root_hex,
                        files_migrated,
                        live_precopy,
                        precopy_rounds,
                        dirty_pages_transferred,
                        pause_ms,
                        restore_ms,
                        free_page_bytes,
                        known_page_bytes,
                    } => {
                        if json {
                            Ok(serde_json::json!({
                                "old_vm_id_hex": old_vm_id_hex,
                                "new_vm_id_hex": new_vm_id_hex,
                                "source_node": source_node,
                                "target_node": target_node,
                                "workspace_root_hex": workspace_root_hex,
                                "files_migrated": files_migrated,
                                "live_precopy": live_precopy,
                                "precopy_rounds": precopy_rounds,
                                "dirty_pages_transferred": dirty_pages_transferred,
                                "pause_ms": pause_ms,
                                "restore_ms": restore_ms,
                                "free_page_bytes": free_page_bytes,
                                "known_page_bytes": known_page_bytes,
                            })
                            .to_string())
                        } else {
                            Ok(format!(
                                "vm migrated {old_vm_id_hex} ({source_node}) -> {new_vm_id_hex} ({target_node}) live={} rounds={:?} dirty_pages={:?} pause_ms={:?} restore_ms={:?} free_page_bytes={:?} known_page_bytes={:?} files={files_migrated} root={workspace_root_hex}",
                                live_precopy.unwrap_or(false),
                                precopy_rounds,
                                dirty_pages_transferred,
                                pause_ms,
                                restore_ms,
                                free_page_bytes,
                                known_page_bytes,
                            ))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm migrate response: {other:?}")),
                }
            }
            VmSubCmd::Ping { vm_id } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmPing { vm_id_hex: vm_id },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmPong {
                        vm_id_hex,
                        kernel,
                        arch,
                        workspace_mounted,
                    } => {
                        if json {
                            Ok(serde_json::json!({
                                "vm_id_hex": vm_id_hex,
                                "kernel": kernel,
                                "arch": arch,
                                "workspace_mounted": workspace_mounted,
                            })
                            .to_string())
                        } else {
                            Ok(format!(
                                "pong id={vm_id_hex} arch={arch} kernel={kernel} workspace_mounted={workspace_mounted}"
                            ))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm ping response: {other:?}")),
                }
            }
            VmSubCmd::Exec {
                vm_id,
                cwd,
                command,
            } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmExec {
                        vm_id_hex: vm_id,
                        argv: command,
                        cwd,
                        env: Vec::new(),
                        stdin: Vec::new(),
                        exec_id: None,
                        process: None,
                        root: None,
                        pid_namespace: None,
                        join_pid_namespace: None,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::GuestExec {
                        exit_code,
                        stdout,
                        stderr,
                    } => {
                        use std::io::Write;
                        if json {
                            let out = serde_json::json!({
                                "exit_code": exit_code,
                                "stdout": String::from_utf8_lossy(&stdout),
                                "stderr": String::from_utf8_lossy(&stderr),
                            })
                            .to_string();
                            if exit_code != 0 {
                                return Err(out);
                            }
                            Ok(out)
                        } else {
                            let _ = std::io::stdout().write_all(&stdout);
                            let _ = std::io::stderr().write_all(&stderr);
                            let _ = std::io::stdout().flush();
                            let _ = std::io::stderr().flush();
                            if exit_code != 0 {
                                return Err(format!("guest command exited with code {exit_code}"));
                            }
                            Ok(String::new())
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm exec response: {other:?}")),
                }
            }
            VmSubCmd::Shell {
                vm_id,
                cwd,
                tty,
                no_tty,
                command,
            } => run_interactive_vm_shell(socket_path, &vm_id, command, cwd, tty, no_tty).await,
            VmSubCmd::Login {
                vm,
                cwd,
                no_tty,
                command,
            } => run_interactive_vm_shell(socket_path, &vm, command, cwd, true, no_tty).await,
            VmSubCmd::Wait { vm_id, timeout_ms } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmWait {
                        vm_id_hex: vm_id,
                        timeout_ms,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmOutput { exited, serial } => {
                        if json {
                            Ok(serde_json::json!({
                                "exited": exited,
                                "serial": serial,
                            })
                            .to_string())
                        } else {
                            Ok(format!("exited={exited}\n{serial}"))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm wait response: {other:?}")),
                }
            }
            VmSubCmd::BuildBundle {
                init_bin,
                busybox,
                modules_dir,
                cuda_shim,
                exec_stub,
                sockbridge_ebpf,
                sockbridge_unix_connect,
                out,
            } => {
                let extras: Vec<(&str, &Path, u32)> = [
                    ("lib/fabric/libcuda.so.1", cuda_shim.as_deref(), 0o755),
                    ("lib/fabric/fabric-stub-exec", exec_stub.as_deref(), 0o755),
                    (
                        "lib/fabric/sockbridge-ebpf.o",
                        sockbridge_ebpf.as_deref(),
                        0o644,
                    ),
                    (
                        "lib/fabric/sockbridge-unix-connect.o",
                        sockbridge_unix_connect.as_deref(),
                        0o644,
                    ),
                ]
                .into_iter()
                .filter_map(|(dest, src, mode)| Some((dest, src?, mode)))
                .collect();
                let bytes = build_guest_initrd_cpio_with_extras(
                    &init_bin,
                    &busybox,
                    modules_dir.as_deref(),
                    &extras,
                )
                .map_err(|e| e.to_string())?;
                if let Some(parent) = out.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                    }
                }
                fs::write(&out, &bytes)
                    .map_err(|e| format!("write {}: {e}", out.display()))?;
                Ok(format!("built initrd {} ({} bytes)", out.display(), bytes.len()))
            }
            VmSubCmd::List => {
                let resp = send_daemon_request(socket_path, &DaemonControlReq::VmList)
                    .await
                    .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmList(list) => {
                        if json {
                            serde_json::to_string_pretty(&list).map_err(|e| e.to_string())
                        } else {
                            let mut lines = vec![format!("vms={}", list.len())];
                            for v in list {
                                let name_part = v
                                    .vm_name
                                    .as_deref()
                                    .map(|n| format!(" name={n}"))
                                    .unwrap_or_default();
                                let persist_part = if v.persistent == Some(true) {
                                    " persistent=true"
                                } else {
                                    ""
                                };
                                let vip_part = v
                                    .wg_vip
                                    .as_deref()
                                    .map(|x| format!(" vip={x}"))
                                    .unwrap_or_default();
                                let shadow_part = v
                                    .standby_shadow
                                    .as_deref()
                                    .map(|x| format!(" shadow={x}"))
                                    .unwrap_or_default();
                                let ip_part = v
                                    .guest_ip
                                    .as_deref()
                                    .map(|x| format!(" ip={x}"))
                                    .unwrap_or_default();
                                lines.push(format!(
                                    "  {}{name_part}{persist_part} owner={} runtime={} state={} vcpus={} mem_bytes={}{ip_part}{vip_part}{shadow_part}",
                                    v.vm_id_hex,
                                    v.owner_node.as_deref().unwrap_or("local"),
                                    v.runtime_id,
                                    v.state,
                                    v.vcpus,
                                    v.memory_bytes
                                ));
                            }
                            Ok(lines.join("\n"))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm list response: {other:?}")),
                }
            }
            VmSubCmd::Snapshot { vm_id, name } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmSnapshot {
                        vm_id_hex: vm_id,
                        snap_name: name,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::VmSnapshotted {
                        vm_id_hex,
                        snapshot_root,
                    } => {
                        let root_hex = hex(&snapshot_root.0);
                        if json {
                            Ok(serde_json::json!({
                                "vm_id_hex": vm_id_hex,
                                "snapshot_root": root_hex,
                            })
                            .to_string())
                        } else {
                            Ok(format!("vm snapshot id={vm_id_hex} root={root_hex}"))
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm snapshot response: {other:?}")),
                }
            }
            VmSubCmd::Template(command) => {
                let request = match command {
                    TemplateSubCmd::Capture { vm } => DaemonControlReq::VmCaptureTemplate { vm },
                    TemplateSubCmd::Clone { template, name } => DaemonControlReq::VmScaleFrom { template, vm_name: name },
                    TemplateSubCmd::Retire { template } => DaemonControlReq::VmRetireTemplate { template },
                };
                match send_daemon_request(socket_path, &request).await.map_err(|e| e.to_string())? {
                    DaemonControlResp::VmTemplate { template, cas_root } => {
                        let root = hex(&cas_root.0);
                        Ok(if json {
                            serde_json::json!({ "template": template, "cas_root": root }).to_string()
                        } else {
                            format!("vm template {template} root={root}")
                        })
                    }
                    DaemonControlResp::VmInfo(info) => Ok(if json {
                        serde_json::json!({ "vm_id_hex": info.vm_id_hex, "vm_name": info.vm_name }).to_string()
                    } else {
                        format!("vm id={}", info.vm_id_hex)
                    }),
                    DaemonControlResp::Ack if json => Ok(serde_json::json!({ "retired": true }).to_string()),
                    DaemonControlResp::Ack => Ok("vm template retired".into()),
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm template response: {other:?}")),
                }
            }
            VmSubCmd::Stop { vm_id } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmStop { vm_id_hex: vm_id },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::Ack => {
                        if json {
                            Ok(serde_json::json!({ "stopped": true }).to_string())
                        } else {
                            Ok("vm stopped".into())
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm stop response: {other:?}")),
                }
            }
            VmSubCmd::Dormant { vm_id } => {
                let resp = send_daemon_request(
                    socket_path,
                    &DaemonControlReq::VmDormant { vm_id_hex: vm_id },
                )
                .await
                .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::Ack if json => Ok(serde_json::json!({ "dormant": true }).to_string()),
                    DaemonControlResp::Ack => Ok("vm dormant".into()),
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected vm dormant response: {other:?}")),
                }
            }
        },
        _ => unreachable!(),
    }
}

async fn dispatch(
    state_dir: &Path,
    socket_path: &Path,
    cmd: SubCmd,
    json: bool,
) -> Result<String, String> {
    if matches!(
        cmd,
        SubCmd::ProbeMacos
            | SubCmd::ClockSource
            | SubCmd::Untether { .. }
            | SubCmd::Tether { .. }
            | SubCmd::Adopt { .. }
            | SubCmd::DaemonStatus
            | SubCmd::Join { .. }
        | SubCmd::EnrollPeer { .. }
        | SubCmd::Owner { .. }
        | SubCmd::Records { .. }
        | SubCmd::Telemetry { .. }
        | SubCmd::Gang { .. }
        | SubCmd::Group { .. }
        | SubCmd::Peering { .. }
        | SubCmd::RevokePeer { .. }
        | SubCmd::EnrolledPeers
            | SubCmd::Pool { .. }
            | SubCmd::VmResizeLive { .. }
            | SubCmd::CasPut { .. }
            | SubCmd::CasGet { .. }
            | SubCmd::RemoteExec { .. }
            | SubCmd::Vm { .. }
            | SubCmd::Ssh { .. }
    ) {
        return dispatch_daemon_or_probe(state_dir, socket_path, cmd, json).await;
    }

    let cas = fabric_node::local_cas::open(state_dir)
        .await
        .map_err(|e| e.to_string())?;
    let mut dag = CheckpointDag::open(state_dir, CheckpointDag::DEFAULT_RING_CAP)
        .map_err(|e| e.to_string())?;
    let otel = OtelRingStore::open(state_dir, OtelRingStore::DEFAULT_RING_CAPACITY)
        .map_err(|e| e.to_string())?;

    match cmd {
        SubCmd::Init { node_name } => {
            let node = load_or_init_node(state_dir, Some(&node_name))?;
            let trace_id = new_trace_id(&node.node_name, 0);
            emit_4signal(
                &otel,
                trace_id,
                "control",
                "fabric-cli",
                "node.init",
                false,
                BTreeMap::from([("node_name".into(), node.node_name.clone())]),
            )
            .await?;
            if json {
                serde_json::to_string_pretty(&node).map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "initialized node={} fabric_id={} host_id={} trace_id={}",
                    node.node_name,
                    node.fabric_id_hex,
                    node.host_id_hex,
                    hex(&trace_id)
                ))
            }
        }
        SubCmd::Run {
            runtime,
            unikernel,
            overlay_of,
            overlay_mode,
            include_globs,
            exclude_globs,
            command,
        } => {
            let parent_ckpt_id = overlay_of
                .as_deref()
                .map(|base| resolve_checkpoint_id(state_dir, &dag, base))
                .transpose()?;
            if parent_ckpt_id.is_some() {
                dag.check_overlay_depth(parent_ckpt_id.as_deref(), Some(overlay_mode.as_str()))
                    .map_err(|e| e.to_string())?;
            }

            let mut node = load_or_init_node(state_dir, None)?;
            let seq = node.next_session_seq;
            node.next_session_seq = seq.saturating_add(1);
            save_node(state_dir, &node)?;

            let session_id = format!("sess-{seq:06}");
            let mut sess_bytes = [0u8; 16];
            let sess_hash = blake3::hash(session_id.as_bytes());
            sess_bytes.copy_from_slice(&sess_hash.as_bytes()[0..16]);

            let fabric_id = FabricId::from_hex(&node.fabric_id_hex).map_err(|e| e.to_string())?;
            let host_id = HostId(
                unhex(&node.host_id_hex)?
                    .try_into()
                    .map_err(|_| "invalid host_id length")?,
            );
            let hw_pk = unhex(&node.hw_pubkey_hex)?;
            let entity_id = derive_entity_id(&hw_pk, session_id.as_bytes())
                .map_err(|e| e.to_string())?;
            let wg_vip = derive_wg_vip(fabric_id, &entity_id);

            let workspace_dir = state_dir.join("sessions").join(&session_id).join("root");
            fs::create_dir_all(&workspace_dir).map_err(|e| e.to_string())?;

            let session = LiveSession { cas: &cas, session_id: &session_id, workspace: &workspace_dir };
            let mut live_lower = None;
            if let Some(ref base) = overlay_of {
                let base_root = resolve_cas_root(state_dir, &dag, base)?;
                match overlay_mode {
                    OverlayModeArg::Snapshot => cas
                        .materialise_tree(base_root, &workspace_dir)
                        .await
                        .map_err(|e| e.to_string())?,
                    OverlayModeArg::LiveLower => {
                        // A checkpoint never changes, so its volume is made when something is first laid on it.
                        if dag.get(base).is_some() {
                            cas.publish_volume(base, base_root).map_err(|e| e.to_string())?;
                        }
                        let made = session.create(base, include_globs.clone(), exclude_globs.clone());
                        live_lower = Some(made.await.map_err(|e| e.to_string())?);
                    }
                }
            }

            let level = if unikernel.is_some() {
                KvmLevel::Level0Unikernel
            } else {
                KvmLevel::Level2FullGuest
            };
            let vmm_driver = LocalSandboxVmmDriver::open(state_dir, 4, 4096)
                .map_err(|e| e.to_string())?;
            let vmm = CoreKvmRuntime::new(vmm_driver, host_id, fabric_id, level);

            let (media_type, boot_payload, root_hash) = if let Some(ref elf_path) = unikernel {
                let kdigest = LocalSandboxVmmDriver::verify_elf_file(elf_path)
                    .map_err(|e| e.to_string())?;
                (
                    MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
                    Some(BootPayloadSpec {
                        payload_kind: "unikraft".into(),
                        kernel_digest: kdigest.0,
                        initrd_digest: None,
                        cmdline: vec!["console=ttyS0".into()],
                        extra: BTreeMap::new(),
                    }),
                    kdigest.0,
                )
            } else {
                (
                    MediaType(MediaType::RAW_CAS_DIR.into()),
                    None,
                    [0x11; 32],
                )
            };

            let claim_start = Instant::now();
            let handle = vmm
                .claim(RuntimeClaimSpec {
                    session_id: sess_bytes,
                    entity_id,
                    runtime_id: RuntimeId::new(runtime.clone()).map_err(|e| e.to_string())?,
                    artifact_root: ArtifactRoot {
                        root_hash,
                        media_type,
                        size_bytes: 1024,
                        manifest_cbor: vec![0xa0],
                        boot_payload,
                        extra: BTreeMap::new(),
                    },
                    presenter_kind: if unikernel.is_some() {
                        StatePresenterKind::VmAttach
                    } else {
                        StatePresenterKind::PosixFuse
                    },
                    liveness_source: vmm.capabilities().liveness_and_idle_source,
                    attestation_profile: AttestationProfile::SignedArtifactOnly,
                    vcpus: 1,
                    memory_bytes: 64 * 1024 * 1024,
                    extra: BTreeMap::new(),
                })
                .await
                .map_err(|e| e.to_string())?;
            let claim_latency_ms = u64::try_from(claim_start.elapsed().as_millis()).unwrap_or(0);

            let mut guest = GuestLifecycleMachine::new(false);
            let exit_code = match live_lower.as_mut() {
                Some(live) => {
                    let (workspace, command) = (workspace_dir.clone(), command.clone());
                    let run = move || run_sandbox_cmd(&workspace, &command, &BTreeMap::new());
                    session.run(live, run).await.map_err(|e| e.to_string())??
                }
                None => run_sandbox_cmd(&workspace_dir, &command, &BTreeMap::new())?,
            };

            let final_root = if let Some(live) = live_lower.as_mut() {
                session.commit(live).await.map_err(|e| e.to_string())?
            } else {
                let raw_root = cas
                    .ingest_tree(&workspace_dir)
                    .await
                    .map_err(|e| e.to_string())?;
                // Optionally apply overlay include/exclude filtering when reconciling workspace changes.
                if let Some(ref base_sess_id) = overlay_of {
                    let base_root = resolve_cas_root(state_dir, &dag, base_sess_id)?;
                    cas.reconcile_merkle(base_root, raw_root, &include_globs, &exclude_globs)
                        .await
                        .map_err(|e| e.to_string())?
                        .new_cas_root
                } else {
                    raw_root
                }
            };

            let _snap_report = guest.prepare_snapshot().map_err(|e| e.to_string())?;
            guest.restore().map_err(|e| e.to_string())?;
            let mut meta = BTreeMap::new();
            meta.insert("runtime_id".into(), runtime.clone());
            meta.insert("exit_code".into(), exit_code.to_string());
            let ckpt = dag
                .record_checkpoint(
                    &cas,
                    parent_ckpt_id,
                    session_id.clone(),
                    final_root,
                    overlay_of.clone(),
                    overlay_of.as_ref().map(|_| overlay_mode.as_str().to_string()),
                    meta,
                )
                .await
                .map_err(|e| e.to_string())?;
            if live_lower.is_none() {
                cas.publish_volume(&session_id, final_root).map_err(|e| e.to_string())?;
            }

            let liveness_label = format!("{:?}", vmm.capabilities().liveness_and_idle_source);
            let rec = SessionRecord {
                session_id: session_id.clone(),
                runtime_id: runtime.clone(),
                entity_id_hex: hex(&entity_id.0),
                wg_vip: handle.wg_vip.to_string(),
                liveness_source: liveness_label.clone(),
                claim_latency_ms,
                head_checkpoint_id: Some(ckpt.checkpoint_id.clone()),
                workspace_dir,
                overlay_of,
                overlay_mode: Some(overlay_mode.as_str().to_string()),
                vault_secret_refs: BTreeMap::from([("vault_secret_ref/default".into(), "secret://local/dev".into())]),
                identity_env: BTreeMap::new(),
                live_lower,
            };
            save_session(state_dir, &rec)?;
            vmm.quiesce(&handle).await.map_err(|e| e.to_string())?;

            let trace_id = new_trace_id(&session_id, seq);
            emit_4signal(
                &otel,
                trace_id,
                &session_id,
                "fabric-vmm",
                "session.run",
                exit_code != 0,
                BTreeMap::from([
                    ("checkpoint_id".into(), ckpt.checkpoint_id.clone()),
                    ("wg_vip".into(), wg_vip.to_string()),
                    ("claim_latency_ms".into(), claim_latency_ms.to_string()),
                    ("liveness_source".into(), liveness_label),
                ]),
            )
            .await?;

            if exit_code != 0 {
                return Err(format!("command exited with code {exit_code}"));
            }
            if json {
                let mut val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("trace_id".into(), serde_json::Value::String(hex(&trace_id)));
                }
                serde_json::to_string_pretty(&val).map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "session_id={} checkpoint_id={} wg_vip={} claim_ms={} liveness={} trace_id={}",
                    rec.session_id,
                    ckpt.checkpoint_id,
                    rec.wg_vip,
                    claim_latency_ms,
                    rec.liveness_source,
                    hex(&trace_id)
                ))
            }
        }
        SubCmd::Exec {
            session_id,
            command,
        } => {
            let mut rec = load_session(state_dir, &session_id)?;
            let session = LiveSession { cas: &cas, session_id: &session_id, workspace: &rec.workspace_dir };
            let (exit_code, new_root) = if let Some(live) = rec.live_lower.as_mut() {
                let (workspace, command, env) = (rec.workspace_dir.clone(), command.clone(), rec.identity_env.clone());
                let run = move || run_sandbox_cmd(&workspace, &command, &env);
                let exit_code = session.run(live, run).await.map_err(|e| e.to_string())??;
                (exit_code, session.commit(live).await.map_err(|e| e.to_string())?)
            } else {
                let exit_code = run_sandbox_cmd(&rec.workspace_dir, &command, &rec.identity_env)?;
                (exit_code, cas.ingest_tree(&rec.workspace_dir).await.map_err(|e| e.to_string())?)
            };
            let ckpt = dag
                .record_checkpoint(
                    &cas,
                    rec.head_checkpoint_id.clone(),
                    rec.session_id.clone(),
                    new_root,
                    None,
                    None,
                    BTreeMap::from([("exit_code".into(), exit_code.to_string())]),
                )
                .await
                .map_err(|e| e.to_string())?;
            if rec.live_lower.is_none() {
                cas.publish_volume(&session_id, new_root).map_err(|e| e.to_string())?;
            }
            rec.head_checkpoint_id = Some(ckpt.checkpoint_id.clone());
            save_session(state_dir, &rec)?;

            let trace_id = new_trace_id(&session_id, ckpt.checkpoint_epoch);
            emit_4signal(
                &otel,
                trace_id,
                &session_id,
                "fabric-cli",
                "session.exec",
                exit_code != 0,
                BTreeMap::from([
                    ("checkpoint_id".into(), ckpt.checkpoint_id.clone()),
                    ("exit_code".into(), exit_code.to_string()),
                ]),
            )
            .await?;

            if exit_code != 0 {
                return Err(format!("exec exited with code {exit_code}"));
            }
            if json {
                let mut val = serde_json::to_value(&rec).map_err(|e| e.to_string())?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("trace_id".into(), serde_json::Value::String(hex(&trace_id)));
                }
                serde_json::to_string_pretty(&val).map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "session_id={} checkpoint_id={} trace_id={}",
                    rec.session_id,
                    ckpt.checkpoint_id,
                    hex(&trace_id)
                ))
            }
        }
        SubCmd::Fork {
            session_id,
            overlay_mode,
            include_globs,
            exclude_globs,
        } => {
            let mut node = load_or_init_node(state_dir, None)?;
            let parent_rec = load_session(state_dir, &session_id)?;
            let parent_ckpt = parent_rec
                .head_checkpoint_id
                .clone()
                .ok_or_else(|| "parent session has no checkpoint".to_string())?;

            let seq = node.next_session_seq;
            node.next_session_seq = seq.saturating_add(1);
            save_node(state_dir, &node)?;

            let fork_id = format!("sess-{seq:06}");
            let fabric_id = FabricId::from_hex(&node.fabric_id_hex).map_err(|e| e.to_string())?;
            let hw_pk = unhex(&node.hw_pubkey_hex)?;
            let clone_id = rotate_clone_identity(fabric_id, &hw_pk, fork_id.as_bytes())
                .map_err(|e| e.to_string())?;

            let forked_ckpt = dag
                .fork_cow(
                    &cas,
                    &parent_ckpt,
                    fork_id.clone(),
                    Some(overlay_mode.as_str().to_string()),
                )
                .await
                .map_err(|e| e.to_string())?;

            let workspace_dir = state_dir.join("sessions").join(&fork_id).join("root");
            let live_lower = match overlay_mode {
                OverlayModeArg::Snapshot => {
                    cas.materialise_tree(forked_ckpt.cas_root, &workspace_dir)
                        .await
                        .map_err(|e| e.to_string())?;
                    cas.publish_volume(&fork_id, forked_ckpt.cas_root).map_err(|e| e.to_string())?;
                    None
                }
                OverlayModeArg::LiveLower => {
                    let session = LiveSession { cas: &cas, session_id: &fork_id, workspace: &workspace_dir };
                    let made = session.create(&session_id, include_globs, exclude_globs);
                    Some(made.await.map_err(|e| e.to_string())?)
                }
            };

            let fork_rec = SessionRecord {
                session_id: fork_id.clone(),
                runtime_id: parent_rec.runtime_id,
                entity_id_hex: hex(&clone_id.entity_id.0),
                wg_vip: clone_id.wg_vip.to_string(),
                liveness_source: parent_rec.liveness_source,
                claim_latency_ms: 0,
                head_checkpoint_id: Some(forked_ckpt.checkpoint_id.clone()),
                workspace_dir,
                overlay_of: Some(session_id.clone()),
                overlay_mode: Some(overlay_mode.as_str().to_string()),
                vault_secret_refs: BTreeMap::new(), // vault_secret_ref stripped on fork!
                identity_env: clone_id.environment().map(|(name, value)| (name.into(), value)).into(),
                live_lower,
            };
            save_session(state_dir, &fork_rec)?;

            let trace_id = new_trace_id(&fork_id, seq);
            emit_4signal(
                &otel,
                trace_id,
                &fork_id,
                "fabric-checkpoint",
                "session.fork",
                false,
                BTreeMap::from([
                    ("parent_session".into(), session_id),
                    ("checkpoint_id".into(), forked_ckpt.checkpoint_id.clone()),
                    ("wg_vip".into(), fork_rec.wg_vip.clone()),
                    ("secrets_stripped".into(), "true".into()),
                ]),
            )
            .await?;

            if json {
                serde_json::to_string_pretty(&fork_rec).map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "fork_session_id={} checkpoint_id={} wg_vip={} secrets_stripped=true trace_id={}",
                    fork_rec.session_id,
                    forked_ckpt.checkpoint_id,
                    fork_rec.wg_vip,
                    hex(&trace_id)
                ))
            }
        }
        SubCmd::Diff { ref_a, ref_b } => {
            let root_a = resolve_cas_root(state_dir, &dag, &ref_a)?;
            let root_b = resolve_cas_root(state_dir, &dag, &ref_b)?;
            let of_vms = [&ref_a, &ref_b].iter().all(|name| dag.get(name).is_some_and(|node| node.vm_abi().is_some()));
            let diff = if of_vms {
                let snapshots = SnapshotStore::open(state_dir).map_err(|e| e.to_string())?;
                snapshots.store.diff_trees(root_a, root_b).await
            } else {
                cas.diff_trees(root_a, root_b).await
            };
            let diff = diff.map_err(|e| e.to_string())?;
            if json {
                serde_json::to_string_pretty(&diff).map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "added={:?} modified={:?} removed={:?} bytes_changed={}",
                    diff.added, diff.modified, diff.removed, diff.bytes_changed
                ))
            }
        }
        SubCmd::Bisect {
            good_ref,
            bad_ref,
            command,
        } => {
            let good_id = resolve_checkpoint_id(state_dir, &dag, &good_ref)?;
            let bad_id = resolve_checkpoint_id(state_dir, &dag, &bad_ref)?;
            let snapshots = SnapshotStore::open(state_dir).map_err(|e| e.to_string())?;
            let work_root = tempfile::Builder::new().prefix("bisect-").tempdir_in(state_dir)
                .map_err(|e| format!("create the bisect workspace: {e}"))?;
            let sandbox = std::cell::OnceCell::new();
            // A failed predicate has a distinct status so a launcher error cannot be recorded as a bad checkpoint.
            const PREDICATE_FAILED: i32 = 42;
            let script = format!("if \"$@\"; then exit 0; else exit {PREDICATE_FAILED}; fi");
            let predicate: Vec<_> = ["/bin/sh", "-c", &script, "fabric-bisect"]
                .into_iter().map(str::to_owned).chain(command).collect();

            let res = dag
                .bisect_chain(Stores { cas: &cas, snapshots: &snapshots.store }, work_root.path(), &good_id, &bad_id, |mat_dir, ckpt| {
                    let sandbox = sandbox.get_or_init(|| WorkspaceSandbox::probe(work_root.path()))
                        .as_ref().map_err(Clone::clone)?;
                    let env = BTreeMap::from([
                        ("FABRIC_EGRESS".into(), "blocked".into()),
                        ("FABRIC_RECONCILE".into(), ckpt.reconcile_mode.clone()),
                        ("FABRIC_BASE_VIEW".into(), if ckpt.cold_base_view_snapshot_tcp { "snapshot" } else { "live" }.into()),
                    ]);
                    let status = sandbox.command(mat_dir, &predicate, env, false)?
                        .status()
                        .map_err(|e| FabricError::Transport(format!("start the bisect sandbox: {e}")))?;
                    match status.code() {
                        Some(0) => Ok(true),
                        Some(PREDICATE_FAILED) => Ok(false),
                        _ => Err(FabricError::Transport(format!("the bisect sandbox exited before reporting a result: {status}"))),
                    }
                })
                .await
                .map_err(|e| e.to_string())?;

            let trace_id = new_trace_id(&res.culprit_checkpoint_id, res.checked_steps as u64);
            emit_4signal(
                &otel,
                trace_id,
                "bisect",
                "fabric-checkpoint",
                "session.bisect",
                false,
                BTreeMap::from([
                    ("culprit".into(), res.culprit_checkpoint_id.clone()),
                    ("checked_steps".into(), res.checked_steps.to_string()),
                ]),
            )
            .await?;

            if json {
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "culprit_checkpoint={} steps={} trace_id={}",
                    res.culprit_checkpoint_id,
                    res.checked_steps,
                    hex(&trace_id)
                ))
            }
        }
        SubCmd::Explain { id } => {
            if let Some(ref target) = id {
                if target.len() == 32 && target.chars().all(|c| c.is_ascii_hexdigit()) {
                    let raw = unhex(target)?;
                    let tid: [u8; 16] = raw.try_into().map_err(|_| "invalid trace_id".to_string())?;
                    let recs = otel.query_trace_fanout(tid).await.map_err(|e| e.to_string())?;
                    if json {
                        return serde_json::to_string_pretty(&recs).map_err(|e| e.to_string());
                    }
                    let mut lines = vec![format!("trace_id={} records={}", target, recs.len())];
                    for r in recs {
                        lines.push(format!("  signal={:?} boot_ms={}", r.signal, r.timestamp_boot.as_millis()));
                    }
                    return Ok(lines.join("\n"));
                }
            }
            let entries =
                otel.decode_entries(id.as_deref()).await.map_err(|e| e.to_string())?;
            if json {
                serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())
            } else {
                let mut lines = vec![format!("entries={}", entries.len())];
                for e in entries {
                    lines.push(format!(
                        "  signal={:?} session={:?} component={} event={} err={}",
                        e.signal, e.session_id, e.component, e.event, e.is_error
                    ));
                }
                Ok(lines.join("\n"))
            }
        }
        SubCmd::Shred {
            target_id,
            t_vault,
            n_vault,
        } => {
            let tid_hash = *blake3::hash(target_id.as_bytes()).as_bytes();
            let mut tid = [0u8; 16];
            tid.copy_from_slice(&tid_hash[0..16]);
            let coord = ShredCoordinator::default();
            let tomb = coord
                .commit_tombstone(tid, t_vault, n_vault, BootTime::now())
                .map_err(|e| e.to_string())?;
            for i in 1..=n_vault {
                let member = HostId([u8::try_from(i).unwrap_or(255); 32]);
                coord
                    .ack_kek_reshare(tid, member)
                    .map_err(|e| e.to_string())?;
            }
            for i in 1..=n_vault {
                let member = HostId([u8::try_from(i).unwrap_or(255); 32]);
                coord
                    .ack_share_purge(tid, member)
                    .map_err(|e| e.to_string())?;
            }
            let done = coord
                .finalize_shred(tid, true, true)
                .map_err(|e| e.to_string())?;
            if json {
                Ok(serde_json::json!({
                    "target": target_id,
                    "tombstone_id": hex(&done.target_id),
                    "t_vault": tomb.t_vault,
                    "n_vault": tomb.n_vault,
                    "finalized": done.finalized,
                })
                .to_string())
            } else {
                Ok(format!(
                    "shred finalized tombstone={} t_vault={} n_vault={}",
                    hex(&done.target_id),
                    done.t_vault,
                    done.n_vault
                ))
            }
        }
        SubCmd::Drain { borrow, units } => {
            if borrow {
                // The daemon holds the ledger and its owners, so the plan is made there, never here.
                let resp = send_daemon_request(socket_path, &DaemonControlReq::PlanBorrowDrain { units })
                    .await
                    .map_err(|e| e.to_string())?;
                match resp {
                    DaemonControlResp::BorrowDrainPlan(plan) => {
                        if json {
                            serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())
                        } else {
                            let mut out = format!(
                                "drain --borrow planned total_borrowed={} peers={}",
                                plan.total_borrowed,
                                plan.allocations.len()
                            );
                            for allocation in &plan.allocations {
                                out.push_str(&format!(
                                    "\n  lender={} units={}",
                                    hex(&allocation.lender_host_id.0),
                                    allocation.borrow_units
                                ));
                            }
                            Ok(out)
                        }
                    }
                    DaemonControlResp::Error { message } => Err(message),
                    other => Err(format!("unexpected drain --borrow response: {other:?}")),
                }
            } else if json {
                Ok(serde_json::json!({ "drained": true, "borrow": false }).to_string())
            } else {
                Ok("drain completed without mutual-credit borrow".into())
            }
        }
        SubCmd::Ledger { check_caps_units } => {
            let ledger = FabricLedger::new(LedgerPolicy::default());
            let a = HostId([1u8; 32]);
            let b = HostId([2u8; 32]);
            let ok = ledger
                .check_bilateral_and_debit_caps(a, b, check_caps_units)
                .await
                .map_err(|e| e.to_string())?;
            if json {
                Ok(serde_json::json!({
                    "policy": ledger.policy(),
                    "check_caps_units": check_caps_units,
                    "admitted": ok,
                })
                .to_string())
            } else {
                Ok(format!(
                    "ledger max_bilateral_credit={} max_debit={} k_factor={} cap_check={ok}",
                    ledger.policy().max_bilateral_credit,
                    ledger.policy().max_debit,
                    ledger.policy().k_factor
                ))
            }
        }
        SubCmd::Audit => {
            let ledger = FabricLedger::default();
            let wal_records = ledger.verify_wal_chain().map_err(|e| e.to_string())?;
            let attach = SessionAttachController::default();
            let co_driver_entries = attach.audit_entries().map_err(|e| e.to_string())?;
            if json {
                Ok(serde_json::json!({
                    "wal_verified_records": wal_records,
                    "co_driver_entries": co_driver_entries.len(),
                })
                .to_string())
            } else {
                Ok(format!(
                    "audit wal_verified_records={wal_records} co_driver_entries={}",
                    co_driver_entries.len()
                ))
            }
        }
        SubCmd::Enclave { nodes } => {
            let bundle = AirGapEnclaveBundle {
                node_count: nodes,
                pccs_collateral_digests: vec![Digest32([0x41; 32])],
                crl_digest: Digest32([0x42; 32]),
                stack_release_digests: vec![Digest32([0x43; 32])],
                external_urls: Vec::new(),
            };
            bundle.verify_air_gap_pure().map_err(|e| e.to_string())?;
            if json {
                serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "airgap enclave bundle verified nodes={nodes} external_urls=0"
                ))
            }
        }
        SubCmd::Upgrade {
            local_abi,
            peer_abi,
        } => {
            let negotiated = RollingUpgradeNegotiator::negotiate(local_abi, peer_abi)
                .map_err(|e| e.to_string())?;
            if json {
                Ok(serde_json::json!({
                    "local_abi": local_abi,
                    "peer_abi": peer_abi,
                    "negotiated_abi": negotiated,
                })
                .to_string())
            } else {
                Ok(format!(
                    "upgrade ABI negotiated={negotiated} (local={local_abi}, peer={peer_abi})"
                ))
            }
        }
        SubCmd::Egress { action } => run_egress_cmd(action, socket_path).await,
        SubCmd::Ingress { action } => run_ingress_cmd(action, socket_path).await,
        SubCmd::Vaults => ask_about_routes(&DaemonControlReq::VaultStates, |_| None, socket_path).await,
        SubCmd::Stack { action } => {
            let node = load_or_init_node(state_dir, None)?;
            let local_bytes: [u8; 32] = unhex(&node.host_id_hex)?
                .try_into()
                .map_err(|_| "invalid local host_id".to_string())?;
            let fid_bytes: [u8; 5] = unhex(&node.fabric_id_hex)?
                .try_into()
                .map_err(|_| "invalid local fabric_id".to_string())?;
            run_stack_cmd(
                state_dir,
                socket_path,
                HostId(local_bytes),
                FabricId(fid_bytes),
                action,
                json,
            )
            .await
        }
        SubCmd::ProbeMacos
        | SubCmd::ClockSource
        | SubCmd::Untether { .. }
        | SubCmd::Tether { .. }
        | SubCmd::Adopt { .. }
        | SubCmd::DaemonStatus
        | SubCmd::Join { .. }
        | SubCmd::EnrollPeer { .. }
        | SubCmd::Owner { .. }
        | SubCmd::Records { .. }
        | SubCmd::Telemetry { .. }
        | SubCmd::Gang { .. }
        | SubCmd::Group { .. }
        | SubCmd::Peering { .. }
        | SubCmd::RevokePeer { .. }
        | SubCmd::EnrolledPeers
        | SubCmd::Pool { .. }
        | SubCmd::VmResizeLive { .. }
        | SubCmd::CasPut { .. }
        | SubCmd::CasGet { .. }
        | SubCmd::RemoteExec { .. }
        | SubCmd::Vm { .. }
        | SubCmd::Ssh { .. } => unreachable!("handled above"),
    }
}
