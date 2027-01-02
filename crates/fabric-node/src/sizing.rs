#![forbid(unsafe_code)]
//! Dynamic headroom-aware default VM right-sizing bounded safely across healthy eligible
//! failover peers (`M19-2`).

use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use crate::daemon::PeerMeta;

/// Granularity used when rounding VM RAM ceilings downward (`256 MiB`).
pub const RAM_ROUND_GRANULARITY_BYTES: u64 = 256 * 1024 * 1024;
/// Granularity used when rounding swap ceilings upward (`64 KiB`).
pub const SWAP_ROUND_GRANULARITY_BYTES: u64 = 64 * 1024;
/// PSI memory pressure threshold (basis points) above which a peer is excluded from failover sizing.
pub const MAX_HEALTHY_PSI_MEM_BP: u32 = 2_500;

/// Live resource headroom sample for one cluster host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct HostHeadroomSample {
    #[n(0)]
    pub node_name: String,
    #[n(1)]
    pub arch: String,
    #[n(2)]
    pub cpu_cores: u32,
    #[n(3)]
    pub mem_total_bytes: u64,
    #[n(4)]
    pub mem_free_bytes: u64,
    #[n(5)]
    pub psi_mem_bp: u32,
    #[n(6)]
    pub is_local: bool,
}

impl HostHeadroomSample {
    /// What the peer `meta` last said of itself. One that leaves something out counts as a small host.
    pub(crate) fn of_peer(meta: &PeerMeta) -> Self {
        Self {
            node_name: meta.node_name.clone(),
            arch: meta.arch.clone(),
            cpu_cores: meta.cpu_cores.unwrap_or(2),
            mem_total_bytes: meta.mem_total_bytes.unwrap_or(8 << 30),
            mem_free_bytes: meta.mem_free_bytes.unwrap_or(4 << 30),
            psi_mem_bp: meta.psi_mem_some_avg10_bp.unwrap_or(0),
            is_local: false,
        }
    }
}

/// Configurable bounds for headroom-aware right-sizing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct SizingPolicy {
    #[n(0)]
    pub min_vcpus: u32,
    #[n(1)]
    pub max_vcpus: u32,
    #[n(2)]
    pub min_memory_bytes: u64,
    #[n(3)]
    pub max_memory_bytes: u64,
    #[n(4)]
    pub min_swap_bytes: u64,
    #[n(5)]
    pub host_reserve_bytes: u64,
}

impl Default for SizingPolicy {
    fn default() -> Self {
        Self {
            min_vcpus: 2,
            max_vcpus: 8,
            min_memory_bytes: 1024 * 1024 * 1024,          // 1 GiB floor
            max_memory_bytes: 16 * 1024 * 1024 * 1024,     // 16 GiB cap
            min_swap_bytes: 2 * 1024 * 1024 * 1024,        // 2 GiB floor
            host_reserve_bytes: 2 * 1024 * 1024 * 1024,    // keep 2 GiB free for host OS
        }
    }
}

/// Computed right-sized VM envelope bounded across local host and eligible failover peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct ComputedVmSizing {
    #[n(0)]
    pub vm_name: String,
    #[n(1)]
    pub vcpus: u32,
    #[n(2)]
    pub memory_bytes: u64,
    #[n(3)]
    pub swap_ceiling_bytes: u64,
    #[n(4)]
    pub committed_swap_bytes: u64,
    #[n(5)]
    pub standby_shadow_reserved_vcpus: u32,
    #[n(6)]
    pub standby_shadow_reserved_mem_bytes: u64,
    #[n(7)]
    pub limiting_peer: String,
    #[n(8)]
    pub eligible_failover_peers: Vec<String>,
    #[n(9)]
    pub applied: bool,
}

fn host_budget(h: &HostHeadroomSample, policy: &SizingPolicy) -> (u32, u64) {
    let raw_vcpus = (h.cpu_cores / 2)
        .min(h.cpu_cores.saturating_sub(2))
        .min(policy.max_vcpus)
        .max(policy.min_vcpus);
    let vcpus = if raw_vcpus >= 4 {
        raw_vcpus & !1
    } else {
        raw_vcpus
    };
    let usable_free = h.mem_free_bytes.saturating_sub(policy.host_reserve_bytes);
    let raw_mem = (h.mem_total_bytes / 4)
        .min(usable_free)
        .min(policy.max_memory_bytes);
    let rounded_mem = (raw_mem / RAM_ROUND_GRANULARITY_BYTES) * RAM_ROUND_GRANULARITY_BYTES;
    let mem = rounded_mem.max(policy.min_memory_bytes).min(policy.max_memory_bytes);
    (vcpus, mem)
}

/// Maximum sparse fleet-backed `/dev/nbd0` remote swap ceiling (`128 GiB`).
pub const MAX_FLEET_SWAP_BYTES: u64 = 128 * 1024 * 1024 * 1024;
/// Minimum sparse fleet-backed `/dev/nbd0` remote swap floor (`8 GiB`).
pub const MIN_FLEET_SWAP_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Maximum elastic vCPU ceiling for boot topology (`M22-3`).
pub const MAX_ELASTIC_VCPUS: u32 = 20;
/// Maximum elastic RAM ceiling for boot topology (`96 GiB`, `M22-3`).
pub const MAX_ELASTIC_MEMORY_BYTES: u64 = 96 * 1024 * 1024 * 1024;
/// `128 MiB` hotplug section alignment required for Linux `virtio-mem`.
pub const VIRTIO_MEM_ALIGN_BYTES: u64 = 128 * 1024 * 1024;

/// Compute the sparse fleet-aggregate `/dev/nbd0` swap ceiling (`sum_healthy_free / 2`,
/// clamped to `[8 GiB, 128 GiB]`, and never below `max(memory_bytes * 2, committed_swap_bytes)`).
pub fn compute_fleet_swap_ceiling_bytes(
    local: &HostHeadroomSample,
    peers: &[HostHeadroomSample],
    memory_bytes: u64,
    committed_swap_bytes: u64,
) -> u64 {
    let mut healthy_free = local.mem_free_bytes;
    for p in peers {
        if p.psi_mem_bp < MAX_HEALTHY_PSI_MEM_BP {
            healthy_free = healthy_free.saturating_add(p.mem_free_bytes);
        }
    }
    let aggregate_target = (healthy_free / 2).clamp(MIN_FLEET_SWAP_BYTES, MAX_FLEET_SWAP_BYTES);
    let raw = aggregate_target
        .max(memory_bytes.saturating_mul(2))
        .max(committed_swap_bytes)
        .min(MAX_FLEET_SWAP_BYTES.max(committed_swap_bytes));
    raw.div_ceil(SWAP_ROUND_GRANULARITY_BYTES)
        .saturating_mul(SWAP_ROUND_GRANULARITY_BYTES)
}

/// Compute the active single-host elastic VM budget decoupled from the smallest failover peer.
/// Uses up to `cpu_cores - 2` (clamped `[2, 20]`) and `min(75% total, free - reserve)` capped at `96 GiB`.
pub fn compute_active_host_budget(local: &HostHeadroomSample, policy: &SizingPolicy) -> (u32, u64) {
    let vcpus = local
        .cpu_cores
        .saturating_sub(2)
        .clamp(policy.min_vcpus, MAX_ELASTIC_VCPUS);
    let usable_free = local.mem_free_bytes.saturating_sub(policy.host_reserve_bytes);
    let cap = (local.mem_total_bytes.saturating_mul(3) / 4)
        .min(usable_free)
        .min(MAX_ELASTIC_MEMORY_BYTES);
    let rounded = (cap / VIRTIO_MEM_ALIGN_BYTES) * VIRTIO_MEM_ALIGN_BYTES;
    let mem = rounded
        .max(policy.min_memory_bytes)
        .min(MAX_ELASTIC_MEMORY_BYTES);
    (vcpus, mem)
}

/// Compute the cluster-wide maximum boot topology `(max_vcpus, max_memory_bytes)` across the
/// local host and healthy same-arch peers so live `virtio-mem` and vCPU hotplug never need a reboot.
pub fn compute_max_cluster_topology(
    local: &HostHeadroomSample,
    peers: &[HostHeadroomSample],
) -> (u32, u64) {
    let mut max_vcpus = local.cpu_cores.clamp(2, MAX_ELASTIC_VCPUS);
    let mut max_mem = (local.mem_total_bytes.saturating_mul(3) / 4)
        .min(MAX_ELASTIC_MEMORY_BYTES);
    for p in peers {
        if p.arch != local.arch || p.psi_mem_bp >= MAX_HEALTHY_PSI_MEM_BP {
            continue;
        }
        max_vcpus = max_vcpus.max(p.cpu_cores.clamp(2, MAX_ELASTIC_VCPUS));
        max_mem = max_mem.max((p.mem_total_bytes.saturating_mul(3) / 4).min(MAX_ELASTIC_MEMORY_BYTES));
    }
    let aligned_mem = ((max_mem / VIRTIO_MEM_ALIGN_BYTES) * VIRTIO_MEM_ALIGN_BYTES)
        .max(1024 * 1024 * 1024);
    (max_vcpus, aligned_mem)
}

/// Action emitted by the elastic scaling hysteresis state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElasticScaleAction {
    None,
    GrowLocal { vcpus: u32, memory_bytes: u64 },
    ShrinkLocal { vcpus: u32, memory_bytes: u64 },
    AutoMigrate { target_node: String, target_vcpus: u32, target_mem_bytes: u64 },
}

/// Evaluate one hysteresis tick for elastic per-host scaling (`M22-3`).
/// Requires `required_ticks` consecutive high-pressure observations before growing or migrating,
/// and enforces `cooldown_active == false` before auto-migrating.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_elastic_scaling(
    cur_vcpus: u32,
    cur_mem_bytes: u64,
    local_budget_vcpus: u32,
    local_budget_mem_bytes: u64,
    psi_cpu_bp: u32,
    psi_mem_bp: u32,
    mem_available_bytes: u64,
    mem_total_bytes: u64,
    consecutive_pressure_ticks: &mut u32,
    required_ticks: u32,
    cooldown_active: bool,
    best_bigger_peer: Option<(&str, u32, u64)>,
) -> ElasticScaleAction {
    // Immediately shrink back inside host headroom after failover/landing on a smaller peer.
    if cur_vcpus > local_budget_vcpus || cur_mem_bytes > local_budget_mem_bytes {
        *consecutive_pressure_ticks = 0;
        return ElasticScaleAction::ShrinkLocal {
            vcpus: cur_vcpus.min(local_budget_vcpus),
            memory_bytes: cur_mem_bytes.min(local_budget_mem_bytes),
        };
    }

    let low_mem = mem_total_bytes > 0 && mem_available_bytes.saturating_mul(100) < mem_total_bytes.saturating_mul(15);
    let pressured = psi_cpu_bp >= 2_500 || psi_mem_bp >= 2_500 || low_mem;
    if !pressured {
        *consecutive_pressure_ticks = 0;
        return ElasticScaleAction::None;
    }

    *consecutive_pressure_ticks = consecutive_pressure_ticks.saturating_add(1);
    if *consecutive_pressure_ticks < required_ticks {
        return ElasticScaleAction::None;
    }

    // Step 1: grow locally first before considering migration.
    if cur_vcpus < local_budget_vcpus || cur_mem_bytes < local_budget_mem_bytes {
        let next_vcpus = cur_vcpus.saturating_add(2).min(local_budget_vcpus);
        let next_mem = cur_mem_bytes
            .saturating_add(2 * 1024 * 1024 * 1024)
            .min(local_budget_mem_bytes);
        *consecutive_pressure_ticks = 0;
        return ElasticScaleAction::GrowLocal {
            vcpus: next_vcpus,
            memory_bytes: next_mem,
        };
    }

    // Step 2: migrate only if cooldown expired and a same-arch peer has >= 1.5x headroom.
    if !cooldown_active {
        if let Some((node, pv, pm)) = best_bigger_peer {
            let much_more_cpu = pv.saturating_mul(2) >= local_budget_vcpus.saturating_mul(3);
            let much_more_mem = pm.saturating_mul(2) >= local_budget_mem_bytes.saturating_mul(3);
            if much_more_cpu || much_more_mem {
                *consecutive_pressure_ticks = 0;
                return ElasticScaleAction::AutoMigrate {
                    target_node: node.to_string(),
                    target_vcpus: pv,
                    target_mem_bytes: pm,
                };
            }
        }
    }
    ElasticScaleAction::None
}

/// Compute safe `(vcpus, memory_bytes, swap_ceiling_bytes)` clamped across `local` and all
/// healthy same-architecture eligible failover peers, never dropping swap below
/// `committed_swap_bytes` and reserving `0` CPU/RAM on `standby_shadow`.
pub fn compute_headroom_sizing(
    vm_name: &str,
    local: &HostHeadroomSample,
    peers: &[HostHeadroomSample],
    policy: &SizingPolicy,
    committed_swap_bytes: u64,
) -> ComputedVmSizing {
    let (mut best_vcpus, mut best_mem) = host_budget(local, policy);
    let mut limiting_peer = local.node_name.clone();
    let mut eligible_failover_peers = Vec::new();

    for p in peers {
        if p.arch != local.arch {
            continue;
        }
        if p.psi_mem_bp >= MAX_HEALTHY_PSI_MEM_BP {
            continue;
        }
        if p.mem_total_bytes < policy.min_memory_bytes.saturating_mul(2) {
            continue;
        }
        eligible_failover_peers.push(p.node_name.clone());
        let (pv, pm) = host_budget(p, policy);
        if pm < best_mem {
            best_mem = pm;
            limiting_peer = p.node_name.clone();
        }
        if pv < best_vcpus {
            best_vcpus = pv;
            if pm <= best_mem {
                limiting_peer = p.node_name.clone();
            }
        }
    }
    eligible_failover_peers.sort();

    let vcpus = best_vcpus.max(policy.min_vcpus).min(policy.max_vcpus);
    let memory_bytes = best_mem
        .max(policy.min_memory_bytes)
        .min(policy.max_memory_bytes);

    let swap_target = policy
        .min_swap_bytes
        .max(memory_bytes.saturating_mul(2))
        .max(committed_swap_bytes);
    let swap_ceiling_bytes = swap_target
        .div_ceil(SWAP_ROUND_GRANULARITY_BYTES)
        .saturating_mul(SWAP_ROUND_GRANULARITY_BYTES);

    ComputedVmSizing {
        vm_name: vm_name.to_string(),
        vcpus,
        memory_bytes,
        swap_ceiling_bytes,
        committed_swap_bytes,
        standby_shadow_reserved_vcpus: 0,
        standby_shadow_reserved_mem_bytes: 0,
        limiting_peer,
        eligible_failover_peers,
        applied: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gib(n: u64) -> u64 {
        n * 1024 * 1024 * 1024
    }

    #[test]
    fn clamps_to_healthy_same_arch_failover_peers_and_keeps_floors() {
        let local = HostHeadroomSample {
            node_name: "host-a".into(),
            arch: "aarch64".into(),
            cpu_cores: 12,
            mem_total_bytes: gib(96),
            mem_free_bytes: gib(60),
            psi_mem_bp: 0,
            is_local: true,
        };
        let peers = vec![
            HostHeadroomSample {
                node_name: "host-b".into(),
                arch: "aarch64".into(),
                cpu_cores: 10,
                mem_total_bytes: gib(32),
                mem_free_bytes: gib(10),
                psi_mem_bp: 0,
                is_local: false,
            },
            HostHeadroomSample {
                node_name: "host-c".into(),
                arch: "aarch64".into(),
                cpu_cores: 16,
                mem_total_bytes: gib(64),
                mem_free_bytes: gib(40),
                psi_mem_bp: 0,
                is_local: false,
            },
            HostHeadroomSample {
                node_name: "host-d".into(),
                arch: "aarch64".into(),
                cpu_cores: 20,
                mem_total_bytes: gib(120),
                mem_free_bytes: gib(14),
                psi_mem_bp: 200,
                is_local: false,
            },
            HostHeadroomSample {
                node_name: "host-x86".into(),
                arch: "x86_64".into(),
                cpu_cores: 4,
                mem_total_bytes: gib(15),
                mem_free_bytes: gib(7),
                psi_mem_bp: 0,
                is_local: false,
            },
        ];
        let policy = SizingPolicy::default();
        let sized = compute_headroom_sizing("default", &local, &peers, &policy, 0);
        assert_eq!(sized.vcpus, 4);
        assert_eq!(sized.memory_bytes, gib(8));
        assert_eq!(sized.swap_ceiling_bytes, gib(16));
        assert_eq!(sized.limiting_peer, "host-b");
        assert_eq!(sized.standby_shadow_reserved_vcpus, 0);
        assert_eq!(sized.standby_shadow_reserved_mem_bytes, 0);
        assert_eq!(
            sized.eligible_failover_peers,
            vec!["host-b", "host-c", "host-d"]
        );
    }

    #[test]
    fn never_shrinks_swap_below_committed_and_ignores_stressed_peers() {
        let local = HostHeadroomSample {
            node_name: "host-a".into(),
            arch: "aarch64".into(),
            cpu_cores: 12,
            mem_total_bytes: gib(96),
            mem_free_bytes: gib(40),
            psi_mem_bp: 0,
            is_local: true,
        };
        let peers = vec![HostHeadroomSample {
            node_name: "host-stressed".into(),
            arch: "aarch64".into(),
            cpu_cores: 4,
            mem_total_bytes: gib(16),
            mem_free_bytes: gib(1),
            psi_mem_bp: 3_000,
            is_local: false,
        }];
        let committed = gib(18) + 1234;
        let sized = compute_headroom_sizing("default", &local, &peers, &SizingPolicy::default(), committed);
        assert!(sized.eligible_failover_peers.is_empty());
        assert_eq!(sized.vcpus, 6);
        assert_eq!(sized.memory_bytes, gib(16));
        assert!(sized.swap_ceiling_bytes >= committed);
        assert_eq!(sized.swap_ceiling_bytes % SWAP_ROUND_GRANULARITY_BYTES, 0);
    }

    #[test]
    fn fleet_swap_ceiling_and_elastic_hysteresis_behave_safely() {
        let local = HostHeadroomSample {
            node_name: "host-a".into(),
            arch: "aarch64".into(),
            cpu_cores: 10,
            mem_total_bytes: gib(32),
            mem_free_bytes: gib(20),
            psi_mem_bp: 0,
            is_local: true,
        };
        let big_peer = HostHeadroomSample {
            node_name: "host-big".into(),
            arch: "aarch64".into(),
            cpu_cores: 20,
            mem_total_bytes: gib(121),
            mem_free_bytes: gib(100),
            psi_mem_bp: 0,
            is_local: false,
        };
        let swap = compute_fleet_swap_ceiling_bytes(&local, std::slice::from_ref(&big_peer), gib(6), 0);
        assert_eq!(swap, gib(60));
        let (max_v, max_m) = compute_max_cluster_topology(&local, &[big_peer]);
        assert_eq!(max_v, 20);
        assert!(max_m >= gib(90));

        let (lv, lm) = compute_active_host_budget(&local, &SizingPolicy::default());
        assert_eq!(lv, 8);
        assert_eq!(lm, gib(18));

        let mut ticks = 0;
        assert_eq!(
            evaluate_elastic_scaling(4, gib(6), lv, lm, 3000, 0, gib(4), gib(6), &mut ticks, 3, false, None),
            ElasticScaleAction::None
        );
        assert_eq!(ticks, 1);
        assert_eq!(
            evaluate_elastic_scaling(4, gib(6), lv, lm, 3000, 0, gib(4), gib(6), &mut ticks, 3, false, None),
            ElasticScaleAction::None
        );
        assert_eq!(
            evaluate_elastic_scaling(4, gib(6), lv, lm, 3000, 0, gib(4), gib(6), &mut ticks, 3, false, None),
            ElasticScaleAction::GrowLocal { vcpus: 6, memory_bytes: gib(8) }
        );
        // Once at local budget, migrates only when cooldown is off and peer has >= 1.5x headroom.
        ticks = 2;
        assert_eq!(
            evaluate_elastic_scaling(lv, lm, lv, lm, 3000, 0, gib(4), gib(18), &mut ticks, 3, true, Some(("host-big", 18, gib(80)))),
            ElasticScaleAction::None
        );
        ticks = 2;
        assert_eq!(
            evaluate_elastic_scaling(lv, lm, lv, lm, 3000, 0, gib(4), gib(18), &mut ticks, 3, false, Some(("host-big", 18, gib(80)))),
            ElasticScaleAction::AutoMigrate { target_node: "host-big".into(), target_vcpus: 18, target_mem_bytes: gib(80) }
        );
        // Shrinks immediately when exceeding local budget after failover.
        assert_eq!(
            evaluate_elastic_scaling(16, gib(64), lv, lm, 0, 0, gib(50), gib(64), &mut ticks, 3, false, None),
            ElasticScaleAction::ShrinkLocal { vcpus: lv, memory_bytes: lm }
        );
    }
}
