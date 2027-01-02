//! Single-source resource taxonomy, aggregation semantics, quantized deadband
//! encoder, and compiled schema structs for `core.*` and `ext.<org>/*`.

use crate::clock::BootTime;
use crate::otel::OtelMetricDescriptor;
use fabric_schema_macros::FabricMetricRecord;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Scope at which a resource or network metric is measured and aggregated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum ResourceScope {
    #[n(0)]
    Host,
    #[n(1)]
    Instance,
    #[n(2)]
    Edge,
    #[n(3)]
    SharedDomain,
}

/// How the scheduler combines or reserves capacity across colocated workloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum AggregationSemantics {
    #[n(0)]
    DivisiblePool,
    #[n(1)]
    ExclusiveLock,
    #[n(2)]
    PartitionedSlice,
    #[n(3)]
    SharedContended,
    #[n(4)]
    NonSchedulableSignalOnly,
}

/// Role a telemetry field plays inside admission, placement, and preemption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum MetricRole {
    #[n(0)]
    ConstraintPredicate,
    #[n(1)]
    HeadroomDerater,
    #[n(2)]
    ScoringSignal,
    #[n(3)]
    PressureTrigger,
}

/// Direction in which a metric improves, so a scheduler can rank a metric it has no special knowledge of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[serde(rename_all = "snake_case")]
#[cbor(index_only)]
pub enum MetricPolarity {
    #[n(0)]
    HigherBetter,
    #[n(1)]
    LowerBetter,
    /// The sample is a condition that holds or does not; its magnitude carries no order.
    #[n(2)]
    ThresholdBool,
}

/// Who or what produced a metric sample, which decides how far a consumer trusts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[serde(rename_all = "snake_case")]
#[cbor(index_only)]
pub enum SourceClass {
    /// A counter or inventory value the host reads from its own hardware or kernel.
    #[n(0)]
    HardwareCounter,
    /// Linux pressure-stall information.
    #[n(1)]
    KernelPsi,
    /// Derived from traffic the host already carries.
    #[n(2)]
    ActiveFlow,
    /// Measured by the consuming peer, never claimed by the peer being measured.
    #[n(3)]
    PeerMeasured,
    /// Reported by the gateway of a shared uplink.
    #[n(4)]
    GatewayReported,
    /// Stated by an operator and not measured.
    #[n(5)]
    OperatorDeclared,
}

/// Media tier of a `core.storage.pool/*` provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum StorageMediaClass {
    #[n(0)]
    NvmeGen5,
    #[n(1)]
    NvmeSsd,
    #[n(2)]
    SataSsd,
    #[n(3)]
    HddBulk,
    #[n(4)]
    TmpfsRam,
}

/// Hardware endurance classification for wear-aware CAS placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum EnduranceClass {
    #[n(0)]
    EnterpriseHighDwpd,
    #[n(1)]
    StandardReadIntensive,
    #[n(2)]
    VolatileRam,
    /// Flash with few write cycles, such as QLC. It holds cold chunks and never write-heavy data.
    #[n(3)]
    WriteAverse,
}

impl EnduranceClass {
    /// Whether a pool of this class may hold data that is rewritten often: staging, the write-ahead log, a standby shadow or ephemeral swap.
    pub const fn accepts_write_heavy(self) -> bool {
        match self {
            Self::EnterpriseHighDwpd | Self::StandardReadIntensive | Self::VolatileRam => true,
            Self::WriteAverse => false,
        }
    }
}

/// Cost tier for `core.net.link/*` WAN-aware routing & transfer steering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum LinkCostClass {
    #[n(0)]
    LocalBusFree,
    #[n(1)]
    LanUnmetered,
    #[n(2)]
    WanUnmetered,
    #[n(3)]
    WanMetered,
    #[n(4)]
    SatelliteExpensive,
}

/// Pairwise transport underlay tier reported by `linkd-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum PairwiseLinkTier {
    #[n(0)]
    ThunderboltUsb4,
    #[n(1)]
    LanDirect,
    #[n(2)]
    WanDirect,
    #[n(3)]
    BlindRelay,
}

/// Quantized deadband gossip filter (`|next - prev| >= delta_publish`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeadbandFilter {
    pub delta_publish: f64,
}

impl DeadbandFilter {
    #[inline]
    pub const fn new(delta_publish: f64) -> Self {
        Self { delta_publish }
    }

    #[inline]
    pub fn should_publish(&self, previous: f64, current: f64) -> bool {
        if self.delta_publish <= 0.0 {
            return (current - previous).abs() > f64::EPSILON;
        }
        (current - previous).abs() >= self.delta_publish
    }
}

/// Publication deadline of a resource manifest whose values have not crossed their deadband.
///
/// A manifest is published at once when `DeadbandFilter::should_publish` holds for any of its metrics, and otherwise no later than `due_at`. The interval is one third of the shortest `freshness_ttl` in the manifest, so a consumer that misses one refresh receives the next before any metric expires, while the metrics of a publisher that stops expire without a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestRefresh {
    interval_ms: u64,
}

impl ManifestRefresh {
    /// Derive the refresh deadline of a manifest carrying `metrics`, or `None` when it carries no metric and nothing can expire.
    pub fn for_metrics<'a>(
        metrics: impl IntoIterator<Item = &'a OtelMetricDescriptor>,
    ) -> Option<Self> {
        metrics
            .into_iter()
            .map(|metric| metric.freshness_ttl_ms)
            .min()
            .map(|shortest_ttl_ms| Self { interval_ms: shortest_ttl_ms / 3 })
    }

    /// Latest time, on the publisher's boot clock, for the publication that follows one made at `last_published`.
    pub const fn due_at(self, last_published: BootTime) -> BootTime {
        last_published.saturating_add_ms(self.interval_ms)
    }
}

/// `core.compute/*` host compute capability and pressure record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode, FabricMetricRecord)]
#[fabric_record(version = 1)]
#[cbor(map)]
pub struct HostComputeMetrics {
    #[n(1)]
    pub arch: String,
    #[n(2)]
    pub cpu_isa: String,
    #[n(3)]
    pub host_page_size_bytes: u32,
    #[n(4)]
    pub cpu_abi_profile: String,
    #[n(5)]
    #[fabric(
        name = "core.compute.cpu_free_millis",
        unit = "milli_cores",
        scope = "host",
        agg = "divisible_pool",
        role = "constraint_predicate",
        polarity = "higher_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "hardware_counter",
        delta = 100.0
    )]
    pub cpu_free_millis: u64,
    #[n(6)]
    #[fabric(
        name = "core.compute.cpu_psi_some_avg10",
        unit = "ratio",
        scope = "host",
        agg = "shared_contended",
        role = "pressure_trigger",
        polarity = "lower_better",
        window = "10s",
        freshness_ttl = "30s",
        source_class = "kernel_psi",
        delta = 0.02,
        exemplar = "fabric.workload_id"
    )]
    pub cpu_psi_some_avg10: f64,
}

/// `core.compute/*` record of one VM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode, FabricMetricRecord)]
#[fabric_record(version = 1)]
#[cbor(map)]
pub struct VmComputeMetrics {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub session_id: [u8; 16],
    /// vCPUs that run in the VM now. They change while it runs, so they are never part of `RuntimeCapabilities`.
    #[n(2)]
    #[fabric(
        name = "core.compute.active_vcpus",
        unit = "1",
        scope = "instance",
        agg = "non_schedulable_signal_only",
        role = "scoring_signal",
        polarity = "higher_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "hardware_counter",
        delta = 1.0
    )]
    pub active_vcpus: u32,
}

/// `core.memory/*` host RAM & pressure record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode, FabricMetricRecord)]
#[fabric_record(version = 1)]
#[cbor(map)]
pub struct HostMemoryMetrics {
    #[n(1)]
    #[fabric(
        name = "core.memory.free_bytes",
        unit = "By",
        scope = "host",
        agg = "divisible_pool",
        role = "constraint_predicate",
        polarity = "higher_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "hardware_counter",
        delta = 67108864.0
    )]
    pub free_bytes: u64,
    #[n(2)]
    #[fabric(
        name = "core.memory.psi_some_avg10",
        unit = "ratio",
        scope = "host",
        agg = "shared_contended",
        role = "pressure_trigger",
        polarity = "lower_better",
        window = "10s",
        freshness_ttl = "30s",
        source_class = "kernel_psi",
        delta = 0.02,
        exemplar = "fabric.workload_id"
    )]
    pub mem_psi_some_avg10: f64,
    #[n(3)]
    #[fabric(
        name = "core.memory.hugepages_2m_free",
        unit = "1",
        scope = "host",
        agg = "partitioned_slice",
        role = "constraint_predicate",
        polarity = "higher_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "hardware_counter",
        delta = 4.0
    )]
    pub hugepages_2m_free: u64,
}

/// `core.storage.pool/*` per-pool performance, endurance, and staging headroom record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode, FabricMetricRecord)]
#[fabric_record(version = 1)]
#[cbor(map)]
pub struct StoragePoolMetrics {
    #[n(1)]
    pub pool_id: String,
    #[n(2)]
    pub media_class: StorageMediaClass,
    #[n(3)]
    pub endurance_class: EnduranceClass,
    #[n(4)]
    #[fabric(
        name = "core.storage.pool.rand_iops",
        unit = "iops",
        scope = "host",
        agg = "shared_contended",
        role = "scoring_signal",
        polarity = "higher_better",
        window = "10s",
        freshness_ttl = "60s",
        source_class = "hardware_counter",
        delta = 1000.0
    )]
    pub rand_iops: u64,
    #[n(5)]
    #[fabric(
        name = "core.storage.pool.seq_bw_bytes_sec",
        unit = "By/s",
        scope = "host",
        agg = "shared_contended",
        role = "scoring_signal",
        polarity = "higher_better",
        window = "10s",
        freshness_ttl = "60s",
        source_class = "hardware_counter",
        delta = 52428800.0
    )]
    pub seq_bw_bytes_sec: u64,
    #[n(6)]
    #[fabric(
        name = "core.storage.pool.staging_space_bytes",
        unit = "By",
        scope = "host",
        agg = "divisible_pool",
        role = "constraint_predicate",
        polarity = "higher_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "hardware_counter",
        delta = 134217728.0
    )]
    pub staging_space_bytes: u64,
}

/// `core.net.adapter/*` per-NIC hardware capabilities and ring-drop pressure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode, FabricMetricRecord)]
#[fabric_record(version = 1)]
#[cbor(map)]
pub struct NetAdapterMetrics {
    #[n(1)]
    pub ifname: String,
    #[n(2)]
    #[fabric(
        name = "core.net.adapter.tx_pps",
        unit = "pkt/s",
        scope = "host",
        agg = "shared_contended",
        role = "scoring_signal",
        polarity = "lower_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "hardware_counter",
        delta = 5000.0
    )]
    pub tx_pps: u64,
    #[n(3)]
    #[fabric(
        name = "core.net.adapter.ring_drops",
        unit = "pkt",
        scope = "host",
        agg = "non_schedulable_signal_only",
        role = "pressure_trigger",
        polarity = "lower_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "hardware_counter",
        delta = 1.0
    )]
    pub ring_drops: u64,
    #[n(4)]
    pub mtu: u32,
    #[n(5)]
    pub hw_offloads: Vec<String>,
}

/// `core.device/*` accelerator / device capability record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode, FabricMetricRecord)]
#[fabric_record(version = 1)]
#[cbor(map)]
pub struct DeviceMetrics {
    #[n(1)]
    pub device_id: String,
    #[n(2)]
    #[fabric(
        name = "core.device.vram_bytes",
        unit = "By",
        scope = "host",
        agg = "divisible_pool",
        role = "constraint_predicate",
        polarity = "higher_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "hardware_counter",
        delta = 268435456.0
    )]
    pub vram_bytes: u64,
    #[n(3)]
    #[fabric(
        name = "core.device.sriov_slices",
        unit = "1",
        scope = "host",
        agg = "partitioned_slice",
        role = "constraint_predicate",
        polarity = "higher_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "hardware_counter",
        delta = 1.0
    )]
    pub sriov_slices: u32,
    #[n(4)]
    pub hw_cc_gpu: bool,
    #[n(5)]
    pub checkpointable: bool,
}

/// `core.net.link/*` edge-scoped pairwise underlay metric record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode, FabricMetricRecord)]
#[fabric_record(version = 1)]
#[cbor(map)]
pub struct EdgeLinkMetrics {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub src_host_id: [u8; 32],
    #[cbor(n(2), with = "minicbor::bytes")]
    pub dst_host_id: [u8; 32],
    #[n(3)]
    pub pairwise_link_tier: PairwiseLinkTier,
    #[n(4)]
    #[fabric(
        name = "core.net.link.bw_up_bps",
        unit = "bit/s",
        scope = "edge",
        agg = "shared_contended",
        role = "headroom_derater",
        polarity = "higher_better",
        window = "5s",
        freshness_ttl = "30s",
        source_class = "peer_measured",
        delta = 10000000.0
    )]
    pub bw_up_bps: u64,
    #[n(5)]
    #[fabric(
        name = "core.net.link.bw_down_bps",
        unit = "bit/s",
        scope = "edge",
        agg = "shared_contended",
        role = "headroom_derater",
        polarity = "higher_better",
        window = "5s",
        freshness_ttl = "30s",
        source_class = "peer_measured",
        delta = 10000000.0
    )]
    pub bw_down_bps: u64,
    #[n(6)]
    #[fabric(
        name = "core.net.link.p95_rtt_ms",
        unit = "ms",
        scope = "edge",
        agg = "non_schedulable_signal_only",
        role = "scoring_signal",
        polarity = "lower_better",
        window = "5s",
        freshness_ttl = "30s",
        source_class = "peer_measured",
        delta = 1.5,
        exemplar = "fabric.stream_id"
    )]
    pub p95_rtt_ms: f64,
    #[n(7)]
    #[fabric(
        name = "core.net.link.bufferbloat_ms",
        unit = "ms",
        scope = "edge",
        agg = "non_schedulable_signal_only",
        role = "pressure_trigger",
        polarity = "lower_better",
        window = "2s",
        freshness_ttl = "30s",
        source_class = "peer_measured",
        delta = 2.0
    )]
    pub bufferbloat_ms: f64,
    #[n(8)]
    pub pmtu_bytes: u16,
    #[n(9)]
    pub link_cost_class: LinkCostClass,
    #[n(10)]
    #[fabric(
        name = "core.net.link.remote_wan_flow_bytes",
        unit = "By",
        scope = "edge",
        agg = "non_schedulable_signal_only",
        role = "pressure_trigger",
        polarity = "lower_better",
        window = "5s",
        freshness_ttl = "30s",
        source_class = "peer_measured",
        delta = 1048576.0
    )]
    pub remote_wan_flow_bytes: u64,
}

/// `core.net.wan/*` shared-domain uplink utilization & quota headroom record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode, FabricMetricRecord)]
#[fabric_record(version = 1)]
#[cbor(map)]
pub struct SharedWanMetrics {
    #[n(1)]
    pub shared_domain_id: String,
    #[n(2)]
    #[fabric(
        name = "core.net.wan.shared_uplink_utilization",
        unit = "ratio",
        scope = "shared_domain",
        agg = "shared_contended",
        role = "headroom_derater",
        polarity = "lower_better",
        window = "5s",
        freshness_ttl = "30s",
        source_class = "gateway_reported",
        delta = 0.05
    )]
    pub shared_uplink_utilization: f64,
    #[n(3)]
    #[fabric(
        name = "core.net.wan.remaining_quota_bytes",
        unit = "By",
        scope = "shared_domain",
        agg = "divisible_pool",
        role = "constraint_predicate",
        polarity = "higher_better",
        window = "10s",
        freshness_ttl = "60s",
        source_class = "gateway_reported",
        delta = 1073741824.0
    )]
    pub remaining_quota_bytes: u64,
}

/// Open domain-namespaced extension metric/capability bag `{ "<domain>/<key>": bstr }`.
pub type ExtensionBag = BTreeMap<String, Vec<u8>>;

/// Compiled registry helper returning all canonical `core.*` metric descriptors.
pub fn all_core_metric_descriptors() -> Vec<&'static OtelMetricDescriptor> {
    let mut out = Vec::new();
    out.extend(HostComputeMetrics::otel_descriptors().iter());
    out.extend(VmComputeMetrics::otel_descriptors().iter());
    out.extend(HostMemoryMetrics::otel_descriptors().iter());
    out.extend(StoragePoolMetrics::otel_descriptors().iter());
    out.extend(NetAdapterMetrics::otel_descriptors().iter());
    out.extend(DeviceMetrics::otel_descriptors().iter());
    out.extend(EdgeLinkMetrics::otel_descriptors().iter());
    out.extend(SharedWanMetrics::otel_descriptors().iter());
    out
}
