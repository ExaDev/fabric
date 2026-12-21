#![forbid(unsafe_code)]
//! Dynamic headroom-aware default VM right-sizing bounded safely across healthy eligible
//! failover peers (`M19-2`).

use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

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
}
