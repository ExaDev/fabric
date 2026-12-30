#![forbid(unsafe_code)]
//! Frozen 17 cross-repository trait contracts (`fabric-traits`).
//!
//! Tier A crates (`fabric-schema`, `fabric-sched`, `fabric-control`, `fabric-checkpoint`)
//! may consume Tier A traits cleanly without depending on Tier B/C implementation crates.
//! KVM-specific driver methods are isolated inside `kvm_internal::VmmDriver` and must
//! NEVER be imported by Tier A crates or OCI layers.

use async_trait::async_trait;
use fabric_schema::clock::{BootTime, ClockSourceKind};
use fabric_schema::cose::{
    CoseSign1Envelope, CoseSignEnvelope, StorageSettlementReceipt, UsageReceipt,
};
use fabric_schema::exec::{
    HermeticMemoizeKey, MemoizeEntry, MemoizeOutput, MemoizeStdin, MemoizeTarget, ProcessAttributes,
    SelfSyscallState,
};
use fabric_schema::identity::{EndpointRecord, EntityId, FabricId, HostId, MemberId};
use fabric_schema::lease::{Digest32, FencingToken, LeaseRecord, RootRefRecord, StackReleaseSpec};
use fabric_schema::otel::{OtelSignalKind, W3cTraceContext};
use fabric_schema::resources::{DeviceMetrics, EdgeLinkMetrics, PairwiseLinkTier};
use fabric_schema::route::ListenerUpdate;
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, LivenessAndIdleSource, RuntimeCapabilities, RuntimeId,
    StatePresenterKind,
};
use fabric_schema::tree::TreeDiff;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use thiserror::Error;

/// Unified cross-repository error returned across all 17 Fabric trait boundaries.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FabricError {
    #[error("schema error: {0}")]
    Schema(#[from] fabric_schema::SchemaError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists / collision: {0}")]
    AlreadyExists(String),
    #[error("permission or capability denied: {0}")]
    Denied(String),
    #[error("fencing stale (have {have:?}, incoming {incoming:?})")]
    StaleFence {
        have: FencingToken,
        incoming: FencingToken,
    },
    #[error("invalid state transition: {0}")]
    InvalidState(String),
    #[error("address in use / sentinel bind rejected (-EADDRINUSE): {0}")]
    AddrInUse(String),
    #[error("pointer ioctl unsupported remotely; migrate node-bound: {0}")]
    PointerIoctlFallback(String),
    #[error("cross-device rename unsupported (-EXDEV): {0}")]
    CrossDevice(String),
    #[error("anti-affinity / node-bound hold prevents transition: {0}")]
    HeldNodeBound(String),
    #[error("transport / IO error: {0}")]
    Transport(String),
    #[error("unsupported operation for runtime: {0}")]
    Unsupported(String),
}

pub type FabricResult<T> = Result<T, FabricError>;

// ---------------------------------------------------------------------------
// Supporting Contract Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum QosClass {
    P0UrgentControl,
    P1InteractiveRpc,
    P2ForegroundStream,
    P3Replication,
    P4TelemetryBatch,
    P5BackgroundScrub,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamHandle {
    pub stream_id: [u8; 16],
    pub peer_id: HostId,
    pub domain_id: String,
    pub qos_class: QosClass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportEvent {
    StreamOpened {
        stream: StreamHandle,
        trace: W3cTraceContext,
    },
    StreamData {
        stream_id: [u8; 16],
        seq: u64,
        payload: Vec<u8>,
    },
    RelayPromoted {
        peer_id: HostId,
        relay_id: HostId,
    },
    PeerDisconnected {
        peer_id: HostId,
        reason: String,
    },
}

/// Physical medium of an underlay, read from the operating system's link metadata and never guessed from an interface name or an address range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnderlayMedium {
    Thunderbolt,
    /// A USB-C network function (NCM) between two machines.
    UsbNcm,
    /// A cable straight between two Ethernet adapters.
    DirectEthernet,
    /// A LAN shared with the peer, which this end is on by a cable.
    Lan,
    /// A LAN shared with the peer, which this end is on by Wi-Fi.
    Wifi,
    /// A path that leaves the site through a router or an overlay.
    Wan,
}

impl UnderlayMedium {
    /// Link tier this medium ranks as. The tier depends on nothing but the medium.
    pub const fn link_tier(self) -> PairwiseLinkTier {
        match self {
            Self::Thunderbolt | Self::UsbNcm => PairwiseLinkTier::ThunderboltUsb4,
            Self::DirectEthernet | Self::Lan | Self::Wifi => PairwiseLinkTier::LanDirect,
            Self::Wan => PairwiseLinkTier::WanDirect,
        }
    }

    /// Whether the medium is a cable between exactly two machines.
    pub const fn is_direct_cable(self) -> bool {
        match self {
            Self::Thunderbolt | Self::UsbNcm | Self::DirectEthernet => true,
            Self::Lan | Self::Wifi | Self::Wan => false,
        }
    }

    /// Whether this end of a link inside the site is on a cable. The other end may still be on Wi-Fi.
    pub const fn is_wired(self) -> bool {
        match self {
            Self::Thunderbolt | Self::UsbNcm | Self::DirectEthernet | Self::Lan => true,
            Self::Wifi | Self::Wan => false,
        }
    }
}

/// Host-managed `/32` route to a machine that is reached through the neighbour at the far end of a direct cable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitRoute {
    pub destination: Ipv4Addr,
    /// Address of the neighbour that forwards to `destination`.
    pub via: Ipv4Addr,
}

/// One local underlay, described by its physical medium.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnderlayPath {
    pub underlay_id: String,
    pub interface_name: String,
    /// `None` when the discovery backend cannot tell which medium the interface uses. A consumer must not treat such a path as a direct cable.
    pub medium: Option<UnderlayMedium>,
    pub local_addr: IpAddr,
    pub mtu: u16,
    /// `/32` routes that leave through this interface.
    pub transit_routes: Vec<TransitRoute>,
}

impl UnderlayPath {
    /// Whether the path is a direct cable that addresses itself from `169.254.0.0/16` or `fe80::/10`. A link-local address on any other medium is not reachable from a peer the fabric can name, so it does not count.
    pub fn is_link_local_cable(&self) -> bool {
        self.medium.is_some_and(UnderlayMedium::is_direct_cable)
            && match self.local_addr {
                IpAddr::V4(ip) => ip.is_link_local(),
                IpAddr::V6(ip) => ip.is_unicast_link_local(),
            }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyInference {
    pub inferred_site: String,
    pub inferred_asn: Option<u32>,
    pub shared_domain_id: Option<String>,
    pub observed_prefix_56: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkEventKind {
    Up,
    Down,
    DegradedEcn,
    PmtuChanged(u16),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkEvent {
    pub underlay_id: String,
    pub kind: LinkEventKind,
    pub observed_at_boot: BootTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PskProposal {
    pub peer_id: HostId,
    pub boot_nonce: [u8; 16],
    pub psk_epoch: u64,
    pub initiator_host_id: HostId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtentCommitResult {
    pub applied_fence: FencingToken,
    pub new_cas_root: Digest32,
    pub active_rolled_c1_signed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub merged_files: u64,
    pub conflicts_resolved: u64,
    pub new_cas_root: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentedState {
    pub presenter_kind: StatePresenterKind,
    pub mount_or_fd_hint: String,
    pub passed_fds_count: u32,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecSpec {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: String,
    pub uid: u32,
    pub gid: u32,
    pub pty: bool,
    pub memoize_hermetic: bool,
    pub trace: Option<W3cTraceContext>,
    pub state: SelfSyscallState,
}

/// Variables that carry the trace context, which is different for every invocation of the same command.
const TRACE_VARIABLES: [&str; 3] = ["TRACEPARENT", "TRACESTATE", "BAGGAGE"];

impl ExecSpec {
    /// The part of this execution a guest applies to the process before it starts. The standard streams and the foreground process group in `state` are left out: they describe the caller's terminal, and the request that starts the command decides what the guest gives it instead.
    pub fn process_attributes(&self) -> ProcessAttributes {
        ProcessAttributes {
            uid: self.uid,
            gid: self.gid,
            groups: self.state.groups.clone(),
            umask: self.state.umask,
            signals: self.state.signals,
            rlimits: self.state.rlimits.clone(),
            dropped_caps: self.state.dropped_caps,
        }
    }

    /// Level-1 memoize key of this execution on `target`, or `None` when a standard stream rules out memoization.
    pub fn memoize_key(&self, target: MemoizeTarget) -> Option<HermeticMemoizeKey> {
        Some(HermeticMemoizeKey {
            stdin: MemoizeStdin::from_stdio(self.state.stdin)?,
            stdout: MemoizeOutput::from_stdio(self.state.stdout)?,
            stderr: MemoizeOutput::from_stdio(self.state.stderr)?,
            target,
            argv: self.argv.clone(),
            filtered_env: self
                .env
                .iter()
                .filter(|(name, _)| !TRACE_VARIABLES.contains(&name.as_str()))
                .cloned()
                .collect(),
            cwd: self.cwd.clone(),
            umask: self.state.umask,
            uid: self.uid,
            gid: self.gid,
            groups: self.state.groups.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecProcessHandle {
    pub exec_id: [u8; 16],
    pub remote_host_id: HostId,
    pub cutthrough_upgraded: bool,
}

pub use fabric_schema::route::{EndpointTuple, LoopbackScope};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerState {
    pub entity_id: EntityId,
    pub endpoint: EndpointTuple,
    pub listen_refcount: u32,
    pub is_registered_listener: bool,
    pub loopback_scope: LoopbackScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAttachment {
    pub device_id: String,
    pub synthetic_sys_path: String,
    pub dev_node_path: String,
    pub arbiter_epoch: u64,
    pub topology_seq: u64,
    pub node_bound: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdoptionPosture {
    ReadOnlySnapshot,
    StrictLockstep,
    ReconcileEager,
    ReconcileLazy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreemptReason {
    OwnerInputActivity,
    BatteryOrThermalBudget,
    ExplicitYield,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeClaimSpec {
    pub session_id: [u8; 16],
    pub entity_id: EntityId,
    pub runtime_id: RuntimeId,
    pub artifact_root: ArtifactRoot,
    pub presenter_kind: StatePresenterKind,
    pub liveness_source: LivenessAndIdleSource,
    pub attestation_profile: AttestationProfile,
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub extra: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeHandle {
    pub session_id: [u8; 16],
    pub runtime_id: RuntimeId,
    pub host_id: HostId,
    pub wg_vip: Ipv6Addr,
}

/// Size of one claimed VM as it runs now, after its claim and every later resize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInstanceStatus {
    pub session_id: [u8; 16],
    pub active_vcpus: u32,
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointHandle {
    pub checkpoint_id: [u8; 16],
    pub cas_root: Digest32,
    pub taken_at_boot: BootTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumClockStamp {
    pub clock_source: ClockSourceKind,
    pub timestamp_boot: BootTime,
    pub entropy_seed: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStatus {
    pub recovered_shares: u32,
    pub required_shares: u32,
    pub new_ownership_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelRingRecord {
    pub signal: OtelSignalKind,
    pub timestamp_boot: BootTime,
    pub trace_id: Option<[u8; 16]>,
    pub payload_cbor: Vec<u8>,
}

// ---------------------------------------------------------------------------
// The 17 Frozen Cross-Repository Traits
// ---------------------------------------------------------------------------

/// Trait #1 (`wire-mesh-tokio` / `wire-mesh-kernel` -> `overwire`, `fabric-control`, `fabric-proxy`, `cascade`).
#[async_trait]
pub trait MeshTransport: Send + Sync {
    async fn open_stream(
        &self,
        peer: HostId,
        domain_id: &str,
        qos_class: QosClass,
        cap_token: &CoseSign1Envelope,
        trace: W3cTraceContext,
    ) -> FabricResult<StreamHandle>;

    async fn resume_stream(
        &self,
        stream_id: [u8; 16],
        resume_mac: &[u8; 32],
        ack_seq: u64,
    ) -> FabricResult<StreamHandle>;

    async fn send_control(&self, peer: HostId, opcode: u8, payload: Vec<u8>) -> FabricResult<()>;

    async fn poll_events(&self) -> FabricResult<Vec<TransportEvent>>;

    async fn promote_emergency_relay(&self, peer: HostId, relay: HostId) -> FabricResult<()>;
}

/// Trait #2 (`linkd-core` -> `overwire`, `fabric-sched`, `cascade`).
#[async_trait]
pub trait UnderlayDiscovery: Send + Sync {
    async fn discover_underlays(&self, host_id: HostId) -> FabricResult<Vec<UnderlayPath>>;
    async fn measure_edge_metrics(
        &self,
        src: HostId,
        dst: HostId,
    ) -> FabricResult<EdgeLinkMetrics>;
    async fn subscribe_link_events(&self) -> FabricResult<Vec<LinkEvent>>;
    async fn infer_topology_domains(&self, host_id: HostId) -> FabricResult<TopologyInference>;
}

/// Trait #3 (`overwire` -> `fabric-proxy`, `fabric-sched`, `sockbridge`, `fabric-control`).
#[async_trait]
pub trait WgVipController: Send + Sync {
    fn derive_ula_ip(&self, fabric_id: FabricId, host_id: HostId, underlay_id: &str) -> Ipv6Addr;
    fn allocate_vip(&self, fabric_id: FabricId, entity_id: EntityId) -> Ipv6Addr;
    async fn bind_vip(&self, record: EndpointRecord) -> FabricResult<()>;
    async fn handoff_vip(&self, entity_id: EntityId, dst_host: HostId, epoch: u64) -> FabricResult<()>;
    async fn notify_vip_moved(&self, entity_id: EntityId, dst_wg_vip: Ipv6Addr) -> FabricResult<()>;
    async fn hrw_wake_dormant(&self, entity_id: EntityId) -> FabricResult<HostId>;
    async fn propose_psk(&self, proposal: PskProposal) -> FabricResult<()>;
    async fn ack_psk(&self, peer_id: HostId, boot_nonce: [u8; 16], psk_epoch: u64) -> FabricResult<()>;
    async fn set_cidr_route(&self, cidr_v4: Ipv4Addr, prefix_len: u8, via_host: HostId) -> FabricResult<()>;
}

/// Trait #4 (`cascade` engine+leasefs -> `StatePresenter`, `fabric-checkpoint`, `fabric-adopt`).
/// Strictly Tier A: contains ZERO FUSE/POSIX or OCI types.
#[async_trait]
pub trait CasLeaseStore: Send + Sync {
    async fn fetch_range(&self, cas_root: Digest32, offset: u64, len: u64) -> FabricResult<Vec<u8>>;
    async fn commit_extents_fenced(
        &self,
        lease: &LeaseRecord,
        writes: &[(u64, Vec<u8>)],
    ) -> FabricResult<ExtentCommitResult>;
    async fn advance_fence(&self, lease_id: [u8; 16], next: FencingToken) -> FabricResult<FencingToken>;
    async fn snapshot_cow(&self, source_root: Digest32) -> FabricResult<Digest32>;
    async fn reconcile_merkle(
        &self,
        base_root: Digest32,
        overlay_root: Digest32,
        include_globs: &[String],
        exclude_globs: &[String],
    ) -> FabricResult<ReconcileReport>;
    async fn pin_cas_pack(&self, root: &ArtifactRoot, ttl_ms: u64) -> FabricResult<Digest32>;

    /// Store at most `CAS_CHUNK_BYTES` bytes under their BLAKE3 digest. Storing the same bytes again has no effect.
    async fn put_chunk(&self, data: &[u8]) -> FabricResult<Digest32>;
    /// Return the bytes stored under `digest`, having checked that they still hash to it; `NotFound` when absent.
    async fn get_chunk(&self, digest: Digest32) -> FabricResult<Vec<u8>>;
    async fn has_chunk(&self, digest: Digest32) -> FabricResult<bool>;

    /// Snapshot the regular files under the directory `source` and return the root of their `MerkleTree`.
    async fn ingest_tree(&self, source: &Path) -> FabricResult<Digest32>;
    /// Replace the directory `target` with the snapshot `root`. An unknown `root` is `NotFound` and leaves `target` as it was.
    async fn materialise_tree(&self, root: Digest32, target: &Path) -> FabricResult<()>;
    /// Changes that lead from the snapshot `base` to the snapshot `next`.
    async fn diff_trees(&self, base: Digest32, next: Digest32) -> FabricResult<TreeDiff>;

    /// Highest durable epoch, which a checkpoint compares with its own to refuse a rollback behind acknowledged writes.
    async fn latest_fsync_epoch(&self) -> FabricResult<u64>;
    /// Durably advance the epoch and return its new value. `commit_extents_fenced` advances it too, and nothing lowers it.
    async fn advance_fsync_epoch(&self) -> FabricResult<u64>;

    /// Write whole pages of the `class = ephemeral-swap` device `swap_id`.
    ///
    /// Swap extents hold guest memory: they take no part in CAS roots, leases or the fsync epoch, and need not survive a restart. An implementation that lets them leave the memory of the process encrypts them. Offsets and lengths of every swap operation are multiples of `CAS_CHUNK_BYTES`, and any other range is refused.
    async fn write_swap_extent(&self, swap_id: [u8; 16], offset: u64, data: &[u8]) -> FabricResult<()>;
    /// Read whole pages; a page never written, or discarded since, reads as zeros.
    async fn read_swap_extent(&self, swap_id: [u8; 16], offset: u64, len: u64) -> FabricResult<Vec<u8>>;
    /// Release whole pages and the storage behind them.
    async fn discard_swap_extent(&self, swap_id: [u8; 16], offset: u64, len: u64) -> FabricResult<()>;
}

/// Page numbers covered by a swap range, refusing one that is not page-aligned or overflows.
pub fn swap_pages(offset: u64, len: u64) -> FabricResult<std::ops::Range<u64>> {
    const PAGE: u64 = fabric_schema::tree::CAS_CHUNK_BYTES as u64;
    let end = offset.checked_add(len).filter(|end| offset.is_multiple_of(PAGE) && end.is_multiple_of(PAGE));
    let end = end.ok_or_else(|| {
        FabricError::InvalidState(format!("swap range at {offset} of {len} bytes is not whole pages"))
    })?;
    Ok(offset / PAGE..end / PAGE)
}

/// Trait #5 (`presenter-{cas-direct,vm-attach,fuse}` -> `ExecutionRuntime`, `fabric-adopt`).
#[async_trait]
pub trait StatePresenter: Send + Sync {
    fn presenter_kind(&self) -> StatePresenterKind;
    async fn present(
        &self,
        artifact: &ArtifactRoot,
        mode: StatePresenterKind,
        read_only: bool,
    ) -> FabricResult<PresentedState>;
    async fn quiesce_mount(&self, session_id: [u8; 16]) -> FabricResult<()>;
}

/// Trait #6 (`fabric-vmm` Level 2 -> `remexec`).
#[async_trait]
pub trait RemoteRunner: Send + Sync {
    async fn spawn(&self, session_id: [u8; 16], spec: ExecSpec) -> FabricResult<ExecProcessHandle>;
    async fn signal_pgroup(&self, exec_id: [u8; 16], sig: i32) -> FabricResult<()>;
    async fn resize_pty(&self, exec_id: [u8; 16], rows: u16, cols: u16) -> FabricResult<()>;
    async fn wait(&self, exec_id: [u8; 16]) -> FabricResult<i32>;
    async fn upgrade_pipefs_cutthrough(&self, exec_id: [u8; 16], pid: u32) -> FabricResult<bool>;
    /// Clean executions recorded under `key`. The caller takes the output of one only after matching its `observed_input_root`.
    async fn lookup_hermetic_memoize(&self, key: &HermeticMemoizeKey) -> FabricResult<Vec<MemoizeEntry>>;
}

/// Trait #7 (`fabric-control` / `overwire` -> `sockbridge`).
///
/// The table keeps two things. A reservation is an address that the control plane hands out to one entity, such as a published container port: [`publish_bind`](Self::publish_bind) refuses an overlap. A listener is a socket that a `bind()` in a session has already opened: [`replicate_listeners`](Self::replicate_listeners) takes every one, and overlaps are settled by [`ListenerReplica::routes`](fabric_schema::route::ListenerReplica::routes).
#[async_trait]
pub trait RouteTableSync: Send + Sync {
    /// Reserves an address for `entity_id` by quorum and returns it, with a free port in place of 0 when `port_zero` is set.
    ///
    /// Not for the `bind()` of a workload, which must not wait for a quorum: the call names neither the member nor `SO_REUSEPORT`, so the table can only refuse an overlap.
    ///
    /// # Errors
    ///
    /// [`FabricError::AddrInUse`] when the address overlaps another reservation, or a listener that another entity shares over the mesh.
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple>;
    /// Writes the state of a reservation, or ends it when the count is 0. Leaves replicated listeners alone, since `state` does not say whose it is.
    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()>;
    /// The reservations of `entity_id` and those of its listeners that have the route to their address.
    async fn query_endpoint(&self, entity_id: EntityId) -> FabricResult<Vec<ListenerState>>;
    /// Ends a reservation whose first packet was rejected. To withdraw a replicated listener, replicate its record as [`withdrawn`](fabric_schema::route::ListenerRecord::withdrawn).
    async fn invalidate_rejected(&self, entity_id: EntityId, endpoint: EndpointTuple) -> FabricResult<()>;
    /// Joins `update` into the table's replica of that session and returns the whole replica, for the caller to join into its own. An update without listeners only reads.
    ///
    /// Call it after a `bind()` has succeeded and outside its path. A failure is a reason to send the listeners again, never to fail the `bind()`. The join needs no quorum, because its result does not depend on the order of updates, so the hosts of a minority partition can use the table too.
    ///
    /// # Errors
    ///
    /// [`FabricError::Unsupported`] from a table without this contract, which has then taken nothing. Do not fall back to [`publish_bind`](Self::publish_bind), which would lose the member and `SO_REUSEPORT`. [`FabricError::Schema`] for a listener with port 0. Never [`FabricError::AddrInUse`].
    async fn replicate_listeners(&self, update: ListenerUpdate) -> FabricResult<ListenerUpdate> {
        Err(FabricError::Unsupported(format!(
            "this route table does not replicate listeners; {} were not taken",
            update.listeners.len()
        )))
    }
}

/// Trait #8 (`devlease` -> `fabric-node`, `fabric-vmm`).
#[async_trait]
pub trait RemoteDeviceTransport: Send + Sync {
    async fn enumerate(&self) -> FabricResult<Vec<DeviceMetrics>>;
    async fn open_stub(&self, device_id: &str, arbiter_epoch: u64) -> FabricResult<DeviceAttachment>;
    async fn attach_remote(&self, session_id: [u8; 16], attachment: &DeviceAttachment) -> FabricResult<()>;
    async fn reject_pointer_ioctl_to_node_bound(&self, device_id: &str, ioctl_nr: u64) -> FabricResult<()>;
    async fn checkpoint_device_state(&self, device_id: &str) -> FabricResult<Digest32>;
    async fn detach(&self, session_id: [u8; 16], device_id: &str) -> FabricResult<()>;
}

/// Trait #9 (`fabric-vmm`, `fabric-node` -> `devlease`).
#[async_trait]
pub trait NodeBoundHandler: Send + Sync {
    async fn evacuate_to_host(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<()>;
    async fn vfio_hotplug(&self, session_id: [u8; 16], pci_bdf: &str, attach: bool) -> FabricResult<()>;
    async fn emit_resource_yield(&self, device_id: &str, target_state: &str) -> FabricResult<()>;
    async fn block_dormant_if_held(&self, session_id: [u8; 16]) -> FabricResult<bool>;
}

/// Trait #10 (`fabric-adopt` / `cascade::backend-local` -> `fabric-node`, `presenter-fuse`, `sockbridge`).
#[async_trait]
pub trait HostAdoptionBridge: Send + Sync {
    async fn adopt_path(&self, host_path: &str, posture: AdoptionPosture) -> FabricResult<Digest32>;
    async fn watch_external_mutations(&self, host_path: &str) -> FabricResult<Vec<String>>;
    async fn mount_io_uring_lockstep(&self, host_path: &str, mount_point: &str) -> FabricResult<()>;
    async fn project_host_socket(&self, host_sock: &str, guest_sock: &str) -> FabricResult<()>;
    async fn bridge_non_linux_accel(&self, endpoint: &str) -> FabricResult<RuntimeCapabilities>;
    async fn poll_owner_preempt_signals(&self) -> FabricResult<Option<PreemptReason>>;
}

/// Trait #11 (`fabric-vmm` & `/run/fabric/runtimes/*.sock` plugins -> `fabric-sched`, `fabric-checkpoint`, `fabric-proxy`).
#[async_trait]
pub trait ExecutionRuntime: Send + Sync {
    fn capabilities(&self) -> &RuntimeCapabilities;
    async fn claim(&self, spec: RuntimeClaimSpec) -> FabricResult<RuntimeHandle>;
    async fn resize(&self, handle: &RuntimeHandle, vcpus: u32, memory_bytes: u64) -> FabricResult<()>;
    /// Size of the claimed instance as it runs now. Read it after `claim` or `resize`, because a runtime may grant less or more than was asked.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] when `handle` names no claimed instance, and [`FabricError::Unsupported`] from a runtime that does not size its instances.
    async fn instance_status(&self, handle: &RuntimeHandle) -> FabricResult<RuntimeInstanceStatus> {
        Err(FabricError::Unsupported(format!(
            "{} does not report instance status",
            handle.runtime_id.as_str()
        )))
    }
    async fn checkpoint(&self, handle: &RuntimeHandle) -> FabricResult<CheckpointHandle>;
    async fn quiesce(&self, handle: &RuntimeHandle) -> FabricResult<()>;
}

/// Trait #12 (Tier B KVM internal — isolated inside `kvm_internal` away from Tier A).
pub mod kvm_internal {
    use super::*;

    /// Internal VMM driver backend (`cloud-hypervisor`, `qemu`, `firecracker` `n-2` ABI).
    #[async_trait]
    pub trait VmmDriver: Send + Sync {
        async fn claim_warm_vm(&self, vcpus: u32, mem_bytes: u64) -> FabricResult<[u8; 16]>;
        async fn attach_vm_payload(&self, vm_id: [u8; 16], artifact: &ArtifactRoot) -> FabricResult<()>;
        async fn attach_dax_pack(&self, vm_id: [u8; 16], pack_root: Digest32) -> FabricResult<()>;
        async fn map_private_cow(&self, vm_id: [u8; 16], cow_root: Digest32) -> FabricResult<()>;
        async fn resize_virtio_mem(&self, vm_id: [u8; 16], plugged_bytes: u64) -> FabricResult<()>;
        async fn set_vcpu_acpi_psci(&self, vm_id: [u8; 16], enabled_vcpus: u32) -> FabricResult<()>;
        async fn attach_display(&self, vm_id: [u8; 16], waypipe_socket: &str) -> FabricResult<()>;
        async fn rotate_non_cvm_clock_vsock(&self, vm_id: [u8; 16], boot_time: BootTime) -> FabricResult<()>;
        async fn multifd_precopy(&self, vm_id: [u8; 16], dst_host: HostId) -> FabricResult<()>;
        async fn quiesce(&self, vm_id: [u8; 16]) -> FabricResult<()>;
    }
}

/// Trait #13 (Tier C `fabric-oci` -> `ocishim` shim-v2, csi, cni, vk).
#[async_trait]
pub trait ContainerRuntime: Send + Sync {
    async fn resolve_oci(&self, image_ref: &str) -> FabricResult<ArtifactRoot>;
    async fn import_oci_stack_bundle(&self, bundle_ref: &str) -> FabricResult<StackReleaseSpec>;
    async fn create_pod_microvm(&self, pod_id: &str, root: &ArtifactRoot) -> FabricResult<RuntimeHandle>;
    async fn update_pod_secrets(&self, pod_id: &str, secrets: BTreeMap<String, Vec<u8>>) -> FabricResult<()>;
    async fn commit_merkle(&self, pod_id: &str) -> FabricResult<Digest32>;
    async fn exec(&self, pod_id: &str, spec: ExecSpec) -> FabricResult<ExecProcessHandle>;
    async fn attach_bind_mount(&self, pod_id: &str, src: &str, dst: &str) -> FabricResult<()>;
    async fn publish_port(&self, pod_id: &str, port: u16, scope: LoopbackScope) -> FabricResult<()>;
}

/// Trait #14 (Tier A `fabric-control` -> `fabric-proxy`, `fabric-ledger`, `ExecutionRuntime`).
#[async_trait]
pub trait AttestationVerifier: Send + Sync {
    async fn verify_profile(&self, profile: &AttestationProfile) -> FabricResult<bool>;
    async fn issue_attestation_nonce(&self, host_id: HostId) -> FabricResult<[u8; 32]>;
    async fn verify_boot_quote(&self, quote_cbor: &[u8], nonce: &[u8; 32]) -> FabricResult<bool>;
    async fn verify_device_spdm(&self, spdm_transcript: &[u8]) -> FabricResult<bool>;
    /// Release `kek`, a key that the caller has from its vault, to the guest of `host_id` that made the quote. Returns it encrypted to the ephemeral public key in the quote, so the host does not see it.
    ///
    /// Fails with `Denied` unless the quote answers the challenge that the host was issued last. It releases one key.
    async fn release_kek(&self, host_id: HostId, quote_cbor: &[u8], kek: &[u8; 32]) -> FabricResult<Vec<u8>>;
    /// The median of the clocks of the voters that are online, with a new random seed. Fails without a majority of the voters.
    async fn issue_quorum_clock_and_entropy(&self) -> FabricResult<QuorumClockStamp>;
}

/// Trait #15 (Tier A `fabric-control` -> `fabric-checkpoint`, `fabric-ledger`, `fabric-sched`).
#[async_trait]
pub trait QuorumStore: Send + Sync {
    async fn admit_stack_release(&self, spec: &StackReleaseSpec) -> FabricResult<Vec<String>>;
    async fn append_root_ref(&self, record: RootRefRecord) -> FabricResult<u64>;
    async fn pin_stack_release(&self, stack_id: &str, epoch: u64) -> FabricResult<()>;
    async fn pin_template_checkpoint(&self, template_id: &str, root: Digest32) -> FabricResult<()>;
    async fn advance_ownership_epoch(&self, member_id: MemberId, new_epoch: u64) -> FabricResult<()>;
    async fn verify_0rtt_proof(&self, cap_chain: &[CoseSign1Envelope]) -> FabricResult<bool>;
    async fn break_glass_recover(
        &self,
        t_recovery: u32,
        gen: u64,
    ) -> FabricResult<RecoveryStatus>;
}

/// Trait #16 (Tier A `fabric-ledger` -> `fabric-sched`, `fabric-proxy`, `fabric-node`).
#[async_trait]
pub trait UsageLedger: Send + Sync {
    /// Admit a `UsageReceipt` payload signed under `USAGE_RECEIPT_AAD` by its provider host and by one counter-signer.
    ///
    /// The receipt must extend the chain of its `(provider_host_id, workload_id)`. Same-owner usage and usage with an unknown owner are recorded without credit. An envelope that is refused leaves balances and the chain unchanged.
    async fn record_window_receipt(&self, envelope: CoseSignEnvelope) -> FabricResult<()>;
    /// Sign `receipt` as its provider host and as `counter_signer`, whose keys the ledger must both hold.
    async fn counter_sign_receipt(
        &self,
        receipt: &UsageReceipt,
        counter_signer: HostId,
    ) -> FabricResult<CoseSignEnvelope>;
    /// Commit a `BalanceCheckpoint` payload signed under `BALANCE_CHECKPOINT_AAD` by the two hosts it is between, or by a quorum.
    ///
    /// It states the balance that this ledger has after the records it covers, so a commit changes no balance. An envelope that is refused leaves the ledger unchanged.
    async fn commit_balance_checkpoint(&self, envelope: CoseSignEnvelope) -> FabricResult<()>;
    async fn settle_storage_byte_hours(&self, settlement: StorageSettlementReceipt) -> FabricResult<()>;
    async fn query_balance(&self, a: HostId, b: HostId) -> FabricResult<i64>;
    async fn check_bilateral_and_debit_caps(&self, a: HostId, b: HostId, delta: i64) -> FabricResult<bool>;
}

/// Trait #17 (Tier A `fabric-otel` -> `fabric-cli`, `fabric-node`).
#[async_trait]
pub trait ExplainQuerySource: Send + Sync {
    async fn query_trace_fanout(&self, trace_id: [u8; 16]) -> FabricResult<Vec<OtelRingRecord>>;
    async fn append_ring_record(&self, record: OtelRingRecord) -> FabricResult<()>;
    async fn export_batch_qos_p4(&self, max_records: usize) -> FabricResult<usize>;
    async fn ingest_guest_otlp(&self, signal: OtelSignalKind, payload: Vec<u8>) -> FabricResult<()>;
}
