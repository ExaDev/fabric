#![forbid(unsafe_code)]
//! Shared Tier A `minicbor` wire protocol for interactive guest `AF_VSOCK` RPCs:
//! - Host -> Guest (`GUEST_AGENT_VSOCK_PORT = 5000`): `Ping`, `Exec`, `ShellStart`, `TcpDial`, `Shutdown`.
//! - Guest -> Host (`HOST_FLEET_VSOCK_PORT = 5001`): `FleetStatus`, `FleetExec`, `FleetTcpConnect`,
//!   `WorkspaceSync`, `GpuDispatch` (used by `fabric-offload` inside the guest).

use crate::exec::ProcessAttributes;
use crate::identity::{EntityId, FabricId};
use crate::lease::Digest32;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};

/// Virtio-vsock port where the persistent `fabric-guest-init` agent listens inside each microVM.
pub const GUEST_AGENT_VSOCK_PORT: u32 = 5000;

/// Virtio-vsock port where host `fabricd` listens for guest-initiated fleet offload RPCs.
pub const HOST_FLEET_VSOCK_PORT: u32 = 5001;

/// Serial number of the virtio-blk disk on which a guest is to swap, if its VMM gave it one. A guest without such a disk swaps through `GuestFleetReq::SwapStream`.
pub const SWAP_DISK_SERIAL: &str = "fabric-swap";

/// Longest read of a disk after `GuestFleetReq::RootfsImage`.
pub const ROOTFS_IMAGE_READ_BYTES: u32 = 128 * 1024;

/// Name of one guest command, chosen by whoever starts it so that a signal can be sent before the command has answered. It has to differ from that of every other command running in the same guest.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct GuestExecId(#[cbor(with = "minicbor::bytes")] pub [u8; 16]);

/// A network interface that gets another hardware address, both as six hexadecimal bytes with colons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct NewHardwareAddress {
    #[n(1)]
    pub from: String,
    #[n(2)]
    pub to: String,
}

/// Request sent from host `fabricd` to the guest `AF_VSOCK` agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum GuestAgentReq {
    #[n(0)]
    Ping,
    #[n(1)]
    Exec {
        #[n(0)]
        argv: Vec<String>,
        #[n(1)]
        cwd: Option<String>,
        #[n(2)]
        env: Vec<(String, String)>,
        #[cbor(n(3), with = "minicbor::bytes")]
        stdin: Vec<u8>,
    },
    #[n(2)]
    ShellStart {
        #[n(0)]
        argv: Vec<String>,
        #[n(1)]
        cwd: Option<String>,
        #[n(2)]
        tty: Option<bool>,
        #[n(3)]
        rows: Option<u16>,
        #[n(4)]
        cols: Option<u16>,
    },
    #[n(3)]
    TcpDial {
        #[n(0)]
        addr: String,
    },
    #[n(4)]
    Shutdown,
    #[n(5)]
    ExecIsolated {
        #[n(0)]
        argv: Vec<String>,
        #[n(1)]
        cwd: Option<String>,
        #[n(2)]
        env: Vec<(String, String)>,
        #[cbor(n(3), with = "minicbor::bytes")]
        stdin: Vec<u8>,
        #[n(4)]
        rootfs_epoch: u64,
    },
    #[n(6)]
    TcpDialResumable {
        #[n(0)]
        addr: String,
        #[cbor(n(1), with = "minicbor::bytes")]
        stream_id: [u8; 16],
        #[cbor(n(2), with = "minicbor::bytes")]
        resume_key: [u8; 32],
        #[n(3)]
        resume: bool,
        #[n(4)]
        ack_seq: u64,
        #[cbor(n(5), with = "minicbor::bytes")]
        resume_mac: [u8; 32],
    },
    #[n(7)]
    FsQuiesce,
    #[n(8)]
    SetOnlineVcpus {
        #[n(0)]
        count: u32,
    },
    #[n(9)]
    Telemetry,
    /// `Exec` with an identity and process state. A separate request, because an agent that does not know these fields would skip them and run the command as root.
    #[n(10)]
    ExecProcess {
        #[n(0)]
        argv: Vec<String>,
        #[n(1)]
        cwd: Option<String>,
        #[n(2)]
        env: Vec<(String, String)>,
        #[cbor(n(3), with = "minicbor::bytes")]
        stdin: Vec<u8>,
        #[n(4)]
        exec_id: Option<GuestExecId>,
        #[n(5)]
        process: Option<ProcessAttributes>,
    },
    /// `ShellStart` with an environment, an identity and process state; separate for the same reason as `ExecProcess`.
    #[n(11)]
    ShellStartProcess {
        #[n(0)]
        argv: Vec<String>,
        #[n(1)]
        cwd: Option<String>,
        #[n(2)]
        tty: Option<bool>,
        #[n(3)]
        rows: Option<u16>,
        #[n(4)]
        cols: Option<u16>,
        #[n(5)]
        env: Vec<(String, String)>,
        #[n(6)]
        exec_id: Option<GuestExecId>,
        #[n(7)]
        process: Option<ProcessAttributes>,
    },
    /// Send a signal to a running command. Answered with `Ack` once it is sent, or `Error` when no such command is running.
    #[n(12)]
    Signal {
        #[n(0)]
        exec_id: GuestExecId,
        /// Linux signal number, 1 to 64.
        #[n(1)]
        signal: u32,
        /// Signal the whole process group of the command instead of only its first process.
        #[n(2)]
        all: bool,
    },
    /// `ExecIsolated` with an identity and process state; separate for the same reason as `ExecProcess`.
    #[n(13)]
    ExecIsolatedProcess {
        #[n(0)]
        argv: Vec<String>,
        #[n(1)]
        cwd: Option<String>,
        #[n(2)]
        env: Vec<(String, String)>,
        #[cbor(n(3), with = "minicbor::bytes")]
        stdin: Vec<u8>,
        #[n(4)]
        rootfs_epoch: u64,
        #[n(5)]
        exec_id: Option<GuestExecId>,
        #[n(6)]
        process: Option<ProcessAttributes>,
    },
    /// Start the command of `request` with the directory `root` as its root: the working directory, `/` by default, and the program are looked up inside it, and `/proc`, `/dev` and `/sys` are there. `request` is any of the requests that start a command, and the answer is the one to it. A guest agent that does not know this refuses it, where it would skip a field and run the command in the wrong root.
    #[n(14)]
    InRoot {
        /// Absolute path of a directory in the guest.
        #[n(0)]
        root: String,
        #[n(1)]
        request: Box<GuestAgentReq>,
    },
    /// Start the command of `request` as the first process of a PID namespace, with a `/proc` that shows only that, so that the end of the command kills everything it started. `request` is as for `InRoot`, or that itself. An agent that does not know this refuses it.
    #[n(15)]
    InPidNamespace {
        #[n(0)]
        request: Box<GuestAgentReq>,
    },
    /// Start the command of `request` in the PID namespace of the running command `exec_id`, with a `/proc` that shows only that. It is killed with everything else there when the first process of that namespace ends. `request` is as for `InPidNamespace`, which excludes this. Answered with `Error` when no such command is running; the command of `request` has not started then. An agent that does not know this refuses it.
    #[n(16)]
    JoinPidNamespace {
        #[n(0)]
        exec_id: GuestExecId,
        #[n(1)]
        request: Box<GuestAgentReq>,
    },
    /// Replace the secrets of the guest, which are files in `/run/fabric/secrets`, with these. Answered with `Ack` once every file is there. An agent that does not know this refuses it.
    #[n(17)]
    ReplaceSecrets {
        #[n(0)]
        secrets: Vec<SecretFile>,
    },
    /// Mount a file or directory of the host in the guest. Answered with `Ack` once it is there. An agent that does not know this refuses it.
    #[n(18)]
    AttachBind {
        #[n(0)]
        bind: GuestBind,
    },
    /// Let what runs in the guest use only the first `count` of its vCPUs, which all stay online. Answered with `Ack` once every process is held to them. An agent that does not know this refuses it.
    #[n(19)]
    SetActiveVcpus {
        #[n(0)]
        count: u32,
    },
    /// Make the snapshot `digest` with `epoch` the root file system of the isolated commands that start after the answer, which is `RootfsAdvanced`. The guest reads it with `GuestFleetReq::RootfsImage`. Commands that run already keep theirs. After an `Error` no command may start that needs this epoch.
    #[n(21)]
    AdvanceRootfs {
        #[n(0)]
        epoch: u64,
        #[n(1)]
        digest: Digest32,
    },
    /// Give this microVM, a clone of another one, an identity of its own. Both sides derive it from these fields. Sent before the workload of the clone runs again; commands started after the answer `Ack` have it in their environment.
    #[n(22)]
    RotateIdentity {
        #[n(0)]
        fabric_id: FabricId,
        /// Public key of the host that the clone runs on.
        #[cbor(n(1), with = "minicbor::bytes")]
        hw_pubkey: Vec<u8>,
        /// Id of the session of the clone, which no other clone has.
        #[cbor(n(2), with = "minicbor::bytes")]
        session_id: Vec<u8>,
        /// The Workload Group that the clone is another replica of, whose address it keeps. `None` for a standalone fork, which gets an address of its own.
        #[n(3)]
        workload_group: Option<EntityId>,
    },
    /// Take away what `AttachBind` mounted last at `target` with this `root`, both as they were there. Answered with `Ack` once no program finds it there; one that has a file of it open keeps that. An agent that does not know this refuses it.
    #[n(23)]
    DetachBind {
        #[n(0)]
        target: String,
        #[n(1)]
        root: Option<String>,
    },
    /// Take over the interfaces, addresses and routes of a network namespace of the host. A guest is asked once, and only if [`NETWORK_GIVEN`] kept it from configuring its interfaces itself. Answered with `Ack` once they are there. An agent that does not know this refuses it.
    #[n(24)]
    ConfigureNetwork {
        #[n(0)]
        network: GuestNetwork,
    },
    /// Give the network interface whose hardware address starts with [`FABRIC_NIC_PREFIX`] this address, and no other that is routed, and send what goes to the fabric and to `granted` through it. Those that an earlier request granted and this one does not are no longer sent there. The gateway is [`FABRIC_GATEWAY`]. Answered with `Ack` once that is so. An agent that does not know this refuses it.
    #[n(25)]
    JoinFabric {
        /// The `wg_vip` of the microVM, an IPv6 address. Its first 48 bits are those of the fabric.
        #[cbor(n(0), with = "minicbor::bytes")]
        address: [u8; 16],
        #[n(1)]
        mtu: u16,
        /// The addresses of microVMs of other fabrics that this one may send to. A host that does not know this leaves it out, and an agent that does not know it routes the fabric alone.
        #[cbor(n(2), default)]
        granted: Vec<Ipv6Addr>,
    },
    /// Stop the workloads of the guest, which are all processes in a control group below the root one, before its host sleeps. Answered with `Ack` once none of them runs. After an `Error` some may be stopped. An agent that does not know this refuses it.
    #[n(26)]
    FreezeWorkloads,
    /// Undo `FreezeWorkloads` after the guest runs again: set its clock, drop every page that it has of a file system, and then start the workloads. Answered with `Ack` once they run, and with `Error` if they do not. An agent that does not know this refuses it.
    #[n(27)]
    ThawWorkloads {
        /// The time of the host in milliseconds since the Unix epoch.
        #[n(0)]
        unix_ms: u64,
    },
    /// Make the guest a template that clones can start from. Its workload has to be warm, which it says with the file [`TEMPLATE_READY_PATH`]. The agent stops the workloads as `FreezeWorkloads` does, takes back what is swapped to the host, closes the telemetry connections, and sees to it that nothing connects the guest with anything outside it, which a clone would share. Answered with `Ack` while the workloads are stopped, and they stay so until `ThawWorkloads`. After an `Error`, which names the connections that are open, the workloads go on if they did before. An agent that does not know this refuses it.
    #[n(28)]
    PrepareTemplate,
    /// Make this guest differ from the one whose memory it was started from, while its workloads are stopped: the random numbers of its kernel depend on `seed` from now on, and its network interfaces have other hardware addresses and no IP addresses. Answered with `Ack` once that is so. An agent that does not know this refuses it.
    #[n(29)]
    Diverge {
        /// 32 random bytes that no other guest gets.
        #[cbor(n(0), with = "minicbor::bytes")]
        seed: Vec<u8>,
        #[n(1)]
        addresses: Vec<NewHardwareAddress>,
    },
    /// Ask by DHCP for the addresses of the interface for the bridge of the host, if this guest has one. Answered with `Ack` when that is over, also when nobody offered an address, as at the boot.
    #[n(30)]
    RequestAddresses,
}

/// The file that a workload makes once it is warm, so that clones of its guest start warm.
pub const TEMPLATE_READY_PATH: &str = "/run/fabric/template-ready";

/// On the command line of a kernel, before a number: what runs in the guest uses that many of its vCPUs, which are all online, until [`GuestAgentReq::SetActiveVcpus`] says another.
pub const ACTIVE_VCPUS_FLAG: &str = "fabric.vcpus=";

/// Word on the kernel command line of a guest that leaves its interfaces alone, apart from the loopback one, until `ConfigureNetwork` says what they are.
pub const NETWORK_GIVEN: &str = "fabric.network=given";

/// What a guest has on its network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestNetwork {
    #[n(0)]
    pub interfaces: Vec<GuestInterface>,
    /// Every route of the main table but those to link-local addresses, also those that a kernel makes for the address of an interface.
    #[n(1)]
    pub routes: Vec<GuestRoute>,
    #[n(2)]
    pub neighbours: Vec<GuestNeighbour>,
}

/// An Ethernet interface of a guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestInterface {
    #[n(0)]
    pub name: String,
    /// Its hardware address, as `02:00:00:00:00:01`, by which the guest finds it.
    #[n(1)]
    pub mac: String,
    #[n(2)]
    pub mtu: u32,
    #[n(3)]
    pub addresses: Vec<GuestAddress>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestAddress {
    #[n(0)]
    pub local: IpAddr,
    /// The other end of a point-to-point address.
    #[n(1)]
    pub peer: Option<IpAddr>,
    #[n(2)]
    pub prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestRoute {
    /// Of the family of the route, also with a `prefix` of 0.
    #[n(0)]
    pub destination: IpAddr,
    #[n(1)]
    pub prefix: u8,
    /// It can be of the other family.
    #[n(2)]
    pub gateway: Option<IpAddr>,
    /// Name of the interface it leads to.
    #[n(3)]
    pub interface: String,
    /// The address that the guest sends from by default.
    #[n(4)]
    pub source: Option<IpAddr>,
    #[n(5)]
    pub metric: Option<u32>,
    /// The number of the scope in `linux/rtnetlink.h`. It is 0 for IPv6.
    #[n(6)]
    pub scope: u8,
    /// The gateway is on the link, whatever the other routes say.
    #[n(7)]
    pub on_link: bool,
    #[n(8)]
    pub mtu: Option<u32>,
}

/// A host on the link whose hardware address is known for good.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestNeighbour {
    #[n(0)]
    pub address: IpAddr,
    /// Name of the interface it is reached through.
    #[n(1)]
    pub interface: String,
    #[n(2)]
    pub mac: String,
}

/// Start of the hardware address of the interface by which a microVM reaches the others of its fabric.
pub const FABRIC_NIC_PREFIX: [u8; 3] = [0x02, 0xfa, 0xb1];
/// Address of the host on the link of that interface.
pub const FABRIC_GATEWAY: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// Tag of the virtio-fs device of a VM whose root has an entry for each file or directory that the host bound to it since it booted.
pub const BINDS_TAG: &str = "binds";

/// Where a guest finds what its host binds to it, and where it mounts that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestBind {
    /// Tag of the virtio-fs device that has the source.
    #[n(0)]
    pub tag: String,
    /// Path of the source in that file system, or empty for its root.
    #[n(1)]
    pub entry: String,
    /// Where to mount it: an absolute path, as a process with `root` as its root directory sees it.
    #[n(2)]
    pub target: String,
    /// Absolute path of a root file system in the guest, or `None` for the one of the guest itself. For as long as it has a bind, the `/dev` and `/sys` of the guest are mounted in it too, so nothing in the guest may remove it as a directory.
    #[n(3)]
    pub root: Option<String>,
    #[n(4)]
    pub read_only: bool,
}

/// A secret for the programs of a guest. Its `Debug` form does not have the value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct SecretFile {
    /// Name of the file, without a directory.
    #[n(0)]
    pub name: String,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub value: Vec<u8>,
}

impl std::fmt::Debug for SecretFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretFile")
            .field("name", &self.name)
            .field("bytes", &self.value.len())
            .finish()
    }
}

/// Response sent from the guest `AF_VSOCK` agent back to host `fabricd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum GuestAgentResp {
    #[n(0)]
    Pong {
        #[n(0)]
        pid: u32,
        #[n(1)]
        os: String,
        #[n(2)]
        arch: String,
        #[n(3)]
        kernel: String,
        #[n(4)]
        workspace_mounted: bool,
    },
    #[n(1)]
    ExecResult {
        #[n(0)]
        exit_code: i32,
        #[cbor(n(1), with = "minicbor::bytes")]
        stdout: Vec<u8>,
        #[cbor(n(2), with = "minicbor::bytes")]
        stderr: Vec<u8>,
    },
    #[n(2)]
    StreamReady,
    #[n(3)]
    Ack,
    #[n(4)]
    Error {
        #[n(0)]
        message: String,
    },
    #[n(5)]
    Telemetry {
        #[n(0)]
        online_vcpus: u32,
        #[n(1)]
        total_vcpus: u32,
        #[n(2)]
        mem_total_bytes: u64,
        #[n(3)]
        mem_available_bytes: u64,
        #[n(4)]
        swap_total_bytes: u64,
        #[n(5)]
        swap_used_bytes: u64,
        #[n(6)]
        psi_cpu_bp: u32,
        #[n(7)]
        psi_mem_bp: u32,
        /// How many record locks (`fcntl`) the programs of the guest hold on its files. `None` if the agent cannot tell, or does not know this.
        #[n(8)]
        posix_locks: Option<u32>,
    },
    /// The epoch that isolated commands see from now on, which is not before the one asked for.
    #[n(8)]
    RootfsAdvanced {
        #[n(0)]
        epoch: u64,
    },
}

/// Bidirectional framed stream messages exchanged after `ShellStart` -> `StreamReady`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum ShellFrame {
    #[n(0)]
    Stdin(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    #[n(1)]
    Stdout(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    #[n(2)]
    Stderr(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    #[n(3)]
    Eof,
    #[n(4)]
    Exit(#[n(0)] i32),
    #[n(5)]
    Resize {
        #[n(0)]
        rows: u16,
        #[n(1)]
        cols: u16,
    },
}

/// Compact cluster peer descriptor returned to guests querying `FleetStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestPeerSummary {
    #[n(0)]
    pub node_name: String,
    #[n(1)]
    pub os: String,
    #[n(2)]
    pub arch: String,
    #[n(3)]
    pub listen_addr: String,
    #[n(4)]
    pub gpus: Vec<String>,
}

/// Transparent loopback listener advertised across cluster peers (`sockbridge`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestLoopbackRoute {
    #[n(0)]
    pub port: u16,
    #[n(1)]
    pub owner_node: String,
    #[n(2)]
    pub vm_id_hex: String,
}

/// Typed CUDA kernel launch parameter transmitted to a remote GPU host (`cuLaunchKernel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum CudaKernelArg {
    #[n(0)]
    DevicePtr(#[n(0)] u64),
    #[n(1)]
    U32(#[n(0)] u32),
    #[n(2)]
    U64(#[n(0)] u64),
    #[n(3)]
    F32Bits(#[n(0)] u32),
}

/// CUDA Driver API RPC operation forwarded from guest `libcuda.so.1` shim to a GPU host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum CudaRpcOp {
    #[n(0)]
    CtxCreate,
    #[n(1)]
    CtxDestroy,
    #[n(2)]
    CtxSync,
    #[n(3)]
    MemAlloc {
        #[n(0)]
        size: u64,
    },
    #[n(4)]
    MemFree {
        #[n(0)]
        dev_ptr: u64,
    },
    #[n(5)]
    MemcpyHtoD {
        #[n(0)]
        dev_ptr: u64,
        #[cbor(n(1), with = "minicbor::bytes")]
        data: Vec<u8>,
    },
    #[n(6)]
    MemcpyDtoH {
        #[n(0)]
        dev_ptr: u64,
        #[n(1)]
        size: u64,
    },
    #[n(7)]
    ModuleLoadData {
        #[cbor(n(0), with = "minicbor::bytes")]
        ptx: Vec<u8>,
    },
    #[n(8)]
    ModuleUnload {
        #[n(0)]
        module_id: u64,
    },
    #[n(9)]
    ModuleGetFunction {
        #[n(0)]
        module_id: u64,
        #[n(1)]
        name: String,
    },
    #[n(10)]
    LaunchKernel {
        #[n(0)]
        func_id: u64,
        #[n(1)]
        grid_dim: [u32; 3],
        #[n(2)]
        block_dim: [u32; 3],
        #[n(3)]
        shared_mem_bytes: u32,
        #[n(4)]
        args: Vec<CudaKernelArg>,
    },
    #[n(11)]
    MemGetInfo,
    #[n(12)]
    MemcpyDtoD {
        #[n(0)]
        dst_ptr: u64,
        #[n(1)]
        src_ptr: u64,
        #[n(2)]
        size: u64,
    },
    #[n(13)]
    MemsetD8 {
        #[n(0)]
        dev_ptr: u64,
        #[n(1)]
        value: u8,
        #[n(2)]
        count: u64,
    },
    #[n(14)]
    MemsetD32 {
        #[n(0)]
        dev_ptr: u64,
        #[n(1)]
        value: u32,
        #[n(2)]
        count: u64,
    },
}

/// CUDA Driver API RPC reply returned from the executing GPU host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum CudaRpcReply {
    #[n(0)]
    CtxCreated,
    #[n(1)]
    Ok,
    #[n(2)]
    MemAllocated(#[n(0)] u64),
    #[n(3)]
    Data(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    #[n(4)]
    Handle(#[n(0)] u64),
    #[n(5)]
    CudaErr(#[n(0)] i32),
    #[n(6)]
    MemInfo {
        #[n(0)]
        free: u64,
        #[n(1)]
        total: u64,
    },
}

/// Compact raw byte buffer wrapper for multi-buffer GPU compute RPCs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct RawBuffer {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub data: Vec<u8>,
}

/// Distributed worker-pool node descriptor returned by `PoolStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PoolNodeInfo {
    #[n(0)]
    pub node_name: String,
    #[n(1)]
    pub os: String,
    #[n(2)]
    pub arch: String,
    #[n(3)]
    pub vcpus: u32,
    #[n(4)]
    pub mem_total_bytes: u64,
    #[n(5)]
    pub mem_free_bytes: u64,
    #[n(6)]
    pub gpus: Vec<String>,
    #[n(7)]
    pub mesh_fqdn: String,
}

/// Per-node execution output returned by `PoolExec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PoolExecNodeResult {
    #[n(0)]
    pub node_name: String,
    #[n(1)]
    pub exit_code: i32,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub stdout: Vec<u8>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub stderr: Vec<u8>,
}

/// A node that did not start a command of `PoolExecProcess`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PoolNodeRefusal {
    #[n(0)]
    pub node_name: String,
    #[n(1)]
    pub message: String,
}

/// Request sent from inside a guest VM (`fabric-offload` / in-RAM seams) to host `fabricd` port `5001`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum GuestFleetReq {
    #[n(0)]
    FleetStatus,
    #[n(1)]
    FleetExec {
        #[n(0)]
        peer: Option<String>,
        #[n(1)]
        arch: Option<String>,
        #[n(2)]
        argv: Vec<String>,
        #[n(3)]
        sync_workspace: bool,
        #[n(4)]
        require_gpu: Option<String>,
    },
    #[n(2)]
    FleetTcpConnect {
        #[n(0)]
        peer: String,
        #[n(1)]
        vm_id: Option<String>,
        #[n(2)]
        addr: String,
    },
    #[n(3)]
    WorkspaceSync {
        #[n(0)]
        target_peer: Option<String>,
    },
    #[n(4)]
    GpuDispatch {
        #[n(0)]
        peer: Option<String>,
        #[n(1)]
        backend: Option<String>,
        #[n(2)]
        op: String,
    },
    #[n(5)]
    DnsResolve {
        #[n(0)]
        name: String,
    },
    #[n(6)]
    LoopbackSync {
        #[n(0)]
        local_ports: Vec<u16>,
    },
    #[n(7)]
    FleetExecBinary {
        #[n(0)]
        target_arch: String,
        #[cbor(n(1), with = "minicbor::bytes")]
        binary_bytes: Vec<u8>,
        #[n(2)]
        argv: Vec<String>,
        #[n(3)]
        env: Vec<(String, String)>,
        #[n(4)]
        cwd: Option<String>,
        #[cbor(n(5), with = "minicbor::bytes")]
        stdin: Vec<u8>,
        #[n(6)]
        sync_workspace: bool,
    },
    #[n(8)]
    SwapWrite {
        #[n(0)]
        offset: u64,
        #[cbor(n(1), with = "minicbor::bytes")]
        data: Vec<u8>,
    },
    #[n(9)]
    SwapRead {
        #[n(0)]
        offset: u64,
        #[n(1)]
        len: u32,
    },
    #[n(10)]
    SwapDiscard {
        #[n(0)]
        offset: u64,
        #[n(1)]
        len: u32,
    },
    #[n(11)]
    PipeExec {
        #[n(0)]
        stages: Vec<Vec<String>>,
        #[n(1)]
        peer_a: Option<String>,
        #[n(2)]
        peer_b: Option<String>,
        #[n(3)]
        sync_workspace: bool,
    },
    #[n(12)]
    FleetUdpExchange {
        #[n(0)]
        peer: String,
        #[n(1)]
        vm_id: Option<String>,
        #[n(2)]
        port: u16,
        #[cbor(n(3), with = "minicbor::bytes")]
        payload: Vec<u8>,
    },
    #[n(13)]
    FleetUnixConnect {
        #[n(0)]
        peer: String,
        #[n(1)]
        vm_id: Option<String>,
        #[n(2)]
        sun_path: String,
    },
    #[n(14)]
    CudaRpc {
        #[n(0)]
        op: CudaRpcOp,
    },
    #[n(15)]
    MetalCompute {
        #[n(0)]
        msl_source: String,
        #[n(1)]
        fn_name: String,
        #[n(2)]
        input_a_bits: Vec<u32>,
        #[n(3)]
        input_b_bits: Vec<u32>,
    },
    #[n(16)]
    SwapStream,
    #[n(17)]
    MetalComputeMulti {
        #[n(0)]
        peer: Option<String>,
        #[n(1)]
        msl_source: String,
        #[n(2)]
        fn_name: String,
        #[n(3)]
        input_buffers: Vec<RawBuffer>,
        #[n(4)]
        output_buffer_lens: Vec<u32>,
        #[n(5)]
        grid_dim: [u32; 3],
        #[n(6)]
        threadgroup_dim: [u32; 3],
    },
    #[n(18)]
    ClusterHeadroom,
    #[n(19)]
    PoolStatus,
    #[n(20)]
    PoolExec {
        #[n(0)]
        nodes: Vec<String>,
        #[n(1)]
        argv: Vec<String>,
        #[n(2)]
        sync_workspace: bool,
    },
    /// `FleetExec` with an identity and process state, answered with `NotStarted` where they cannot be applied. A separate request, because a host that does not know these fields would skip them and run the command as root.
    #[n(21)]
    FleetExecProcess {
        #[n(0)]
        peer: Option<String>,
        #[n(1)]
        arch: Option<String>,
        #[n(2)]
        argv: Vec<String>,
        #[n(3)]
        sync_workspace: bool,
        #[n(4)]
        exec_id: Option<GuestExecId>,
        #[n(5)]
        process: Option<ProcessAttributes>,
    },
    /// `FleetExecBinary` with an identity and process state; separate for the same reason as `FleetExecProcess`.
    #[n(22)]
    FleetExecBinaryProcess {
        #[n(0)]
        target_arch: String,
        #[cbor(n(1), with = "minicbor::bytes")]
        binary_bytes: Vec<u8>,
        #[n(2)]
        argv: Vec<String>,
        #[n(3)]
        env: Vec<(String, String)>,
        #[n(4)]
        cwd: Option<String>,
        #[cbor(n(5), with = "minicbor::bytes")]
        stdin: Vec<u8>,
        #[n(6)]
        sync_workspace: bool,
        #[n(7)]
        exec_id: Option<GuestExecId>,
        #[n(8)]
        process: Option<ProcessAttributes>,
    },
    /// Send a signal to a command this guest started with `FleetExecProcess` or `FleetExecBinaryProcess` under `exec_id`. Answered with `Ack` once it is sent, or `Error` when no such command is running.
    #[n(23)]
    FleetSignal {
        #[n(0)]
        exec_id: GuestExecId,
        /// Linux signal number, 1 to 64.
        #[n(1)]
        signal: u32,
        /// Signal the whole process group of the command instead of only its first process.
        #[n(2)]
        all: bool,
    },
    /// `PoolExec` with process state, answered with `PoolExecProcessResult`; separate for the same reason as `FleetExecProcess`. A node runs the command in a microVM with the root filesystem of the guest that asks.
    #[n(24)]
    PoolExecProcess {
        #[n(0)]
        nodes: Vec<String>,
        #[n(1)]
        argv: Vec<String>,
        #[n(2)]
        sync_workspace: bool,
        #[n(3)]
        process: ProcessAttributes,
    },
    /// `PipeExec` with process state for every stage; separate for the same reason as `FleetExecProcess`. Answered with `NotStarted` if the first stage cannot get it, and with `Error` if a later one cannot.
    #[n(25)]
    PipeExecProcess {
        #[n(0)]
        stages: Vec<Vec<String>>,
        #[n(1)]
        peer_a: Option<String>,
        #[n(2)]
        peer_b: Option<String>,
        #[n(3)]
        process: ProcessAttributes,
    },
    /// Open a stream for OTLP. Answered with `StreamReady`, after which the host speaks OTLP/gRPC or OTLP/HTTP on the connection as the client does, or with `Error`.
    #[n(26)]
    OtlpStream,
    /// Read the disk of the snapshot with `epoch` that the host last offered this microVM with `GuestAgentReq::AdvanceRootfs`. After `StreamReady` the connection carries reads, each an offset (`u64`) and a length (`u32`, at most `ROOTFS_IMAGE_READ_BYTES`), answered by the length of what follows (`u32`) and the bytes, which are fewer than asked for only at the end of the disk. Every number is little-endian. The host closes the connection when a read fails.
    #[n(27)]
    RootfsImage {
        #[n(0)]
        epoch: u64,
    },
    /// Open a stream for HTTP requests that need a credential. Answered with `StreamReady`, after which the host is an egress gateway on the connection, or with `Error`.
    #[n(28)]
    EgressStream,
    /// Run a command of this guest on a peer, with the root filesystem and the workspace of the guest, as if it had started here. Answered with `ExecResult`, with `NotStarted` if it certainly did not start, and otherwise with `Error`.
    #[n(29)]
    FleetExecInWorkspace {
        #[n(0)]
        argv: Vec<String>,
        #[n(1)]
        env: Vec<(String, String)>,
        /// A directory in the workspace.
        #[n(2)]
        cwd: String,
        #[cbor(n(3), with = "minicbor::bytes")]
        stdin: Vec<u8>,
        /// Id for `FleetSignal`.
        #[n(4)]
        exec_id: GuestExecId,
        #[n(5)]
        process: ProcessAttributes,
    },
    /// Run a command that needs a GPU on a host that has one, or let this guest start it with a GPU of its own. Answered with `ExecResult`, `DeviceAttached` or `Error`.
    #[n(30)]
    FleetExecGpu {
        /// The host that has to run it, if any. The guest then gets no GPU of its own.
        #[n(0)]
        peer: Option<String>,
        /// `cuda` or `metal`.
        #[n(1)]
        backend: String,
        #[n(2)]
        argv: Vec<String>,
        /// Whether a host that runs it gets the workspace of the guest and returns the changes.
        #[n(3)]
        sync_workspace: bool,
    },
}

/// Response sent from host `fabricd` port `5001` back to guest `fabric-offload` / in-RAM seams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum GuestFleetResp {
    #[n(0)]
    Peers(#[n(0)] Vec<GuestPeerSummary>),
    #[n(1)]
    ExecResult {
        #[n(0)]
        executed_on_node: String,
        #[n(1)]
        exit_code: i32,
        #[cbor(n(2), with = "minicbor::bytes")]
        stdout: Vec<u8>,
        #[cbor(n(3), with = "minicbor::bytes")]
        stderr: Vec<u8>,
    },
    #[n(2)]
    StreamReady,
    #[n(3)]
    WorkspaceSynced {
        #[n(0)]
        files_synced: u64,
        #[n(1)]
        root_digest_hex: String,
    },
    #[n(4)]
    GpuResult {
        #[n(0)]
        executed_on_node: String,
        #[n(1)]
        backend: String,
        #[n(2)]
        device_name: String,
        #[n(3)]
        payload: String,
    },
    #[n(5)]
    Error {
        #[n(0)]
        message: String,
    },
    #[n(6)]
    DnsResolved {
        #[n(0)]
        ips: Vec<[u8; 4]>,
    },
    #[n(7)]
    LoopbackRoutes(#[n(0)] Vec<GuestLoopbackRoute>),
    #[n(8)]
    SwapData(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    #[n(9)]
    SwapAck,
    #[n(10)]
    UdpReply(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    #[n(11)]
    CudaRpcResult {
        #[n(0)]
        executed_on_node: String,
        #[n(1)]
        reply: CudaRpcReply,
    },
    #[n(12)]
    MetalComputeResult {
        #[n(0)]
        executed_on_node: String,
        #[n(1)]
        device_name: String,
        #[n(2)]
        output_bits: Vec<u32>,
    },
    #[n(13)]
    MetalComputeMultiResult {
        #[n(0)]
        executed_on_node: String,
        #[n(1)]
        device_name: String,
        #[n(2)]
        outputs: Vec<RawBuffer>,
    },
    #[n(14)]
    ClusterHeadroom {
        #[n(0)]
        local_vcpus: u32,
        #[n(1)]
        local_mem_bytes: u64,
        #[n(2)]
        best_peer_name: Option<String>,
        #[n(3)]
        best_peer_vcpus: u32,
        #[n(4)]
        best_peer_mem_free_bytes: u64,
        #[n(5)]
        total_cluster_vcpus: u32,
        #[n(6)]
        total_cluster_mem_bytes: u64,
    },
    #[n(15)]
    PoolStatus {
        #[n(0)]
        total_vcpus: u32,
        #[n(1)]
        total_mem_bytes: u64,
        #[n(2)]
        nodes: Vec<PoolNodeInfo>,
    },
    #[n(16)]
    PoolExecResult {
        #[n(0)]
        results: Vec<PoolExecNodeResult>,
    },
    /// The command was refused before it started, so running it elsewhere does not run it twice.
    #[n(17)]
    NotStarted {
        #[n(0)]
        message: String,
    },
    #[n(18)]
    Ack,
    /// Outcome of `PoolExecProcess` on each node that was asked.
    #[n(19)]
    PoolExecProcessResult {
        #[n(0)]
        results: Vec<PoolExecNodeResult>,
        /// Nodes that cannot apply the process state, where the command has not started.
        #[n(1)]
        not_started: Vec<PoolNodeRefusal>,
    },
    /// The guest has a GPU passed through to it and has to start the command of its `FleetExecGpu` itself. The host takes the GPU back when the guest closes the connection.
    #[n(20)]
    DeviceAttached,
}

/// Length-prefix maximum for guest/host `minicbor` control frames (16 MiB).
pub const MAX_GUEST_RPC_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Framed bidirectional stream relay record used by `GuestAgentReq::TcpDialResumable` and the
/// Layer 6 SSH proxy so open TCP/SSH sessions survive planned migration and crash failover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum StreamRelayFrame {
    #[n(0)]
    Data {
        #[n(0)]
        seq: u64,
        #[n(1)]
        ack_seq: u64,
        #[cbor(n(2), with = "minicbor::bytes")]
        payload: Vec<u8>,
    },
    #[n(1)]
    Ack {
        #[n(0)]
        ack_seq: u64,
    },
    /// The sender has nothing more to send. The host acknowledges that of the guest as one more after the last [`StreamRelayFrame::Data`], and the guest keeps the stream for a resume until then.
    #[n(2)]
    Fin,
}

/// Proof of possession of `session_key` for resuming `stream_id` at `ack_seq`: keyed BLAKE3 over the domain `wire-mesh/stream-resume/v1`, the stream ID and the little-endian acknowledged sequence, as computed by `wire-mesh-kernel`.
pub fn compute_stream_resume_mac(
    session_key: &[u8; 32],
    stream_id: &[u8; 16],
    ack_seq: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(session_key);
    h.update(b"wire-mesh/stream-resume/v1");
    h.update(stream_id);
    h.update(&ack_seq.to_le_bytes());
    *h.finalize().as_bytes()
}
