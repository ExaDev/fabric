//! Live vertical resize (`virtio-mem` / `ACPI` / `PSCI`), dwell-gated `T_consolidate`
//! bin-packing consolidation, and thermal/battery hysteresis power scheduling policies.

use std::collections::{BTreeMap, BTreeSet};

use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, FaultDomainTuple, HostId};
use fabric_traits::{FabricError, FabricResult};
use serde::{Deserialize, Serialize};

use crate::SynchronicityClass;
use crate::sleep_gate::{SleepGate, SleepProposal};

/// Bounds and block alignment governing live vertical resize for a workload allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResizeBounds {
    pub min_vcpus: u32,
    pub max_vcpus: u32,
    pub min_mem_bytes: u64,
    pub max_mem_bytes: u64,
    pub virtio_mem_block_bytes: u64,
}

/// Active resource allocation tracked by [`VerticalResizeController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveAllocation {
    pub entity_id: EntityId,
    pub host_id: HostId,
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub generation: u64,
    pub bounds: ResizeBounds,
}

/// Verified resize plan ready for Tier B runtime execution (`virtio-mem` / `ACPI` / `PSCI`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResizeDirective {
    pub entity_id: EntityId,
    pub new_vcpus: u32,
    pub new_memory_bytes: u64,
    pub vcpu_delta: i32,
    pub mem_delta_bytes: i64,
    pub generation: u64,
    pub requires_balloon_reclaim: bool,
}

/// Enforces `virtio-mem` block alignment, headroom, bounds, and balloon reclaim on live resizes.
#[derive(Debug, Default)]
pub struct VerticalResizeController {
    allocations: BTreeMap<EntityId, LiveAllocation>,
}

impl VerticalResizeController {
    pub fn register_allocation(&mut self, allocation: LiveAllocation) {
        self.allocations.insert(allocation.entity_id, allocation);
    }

    pub fn get(&self, entity_id: &EntityId) -> Option<&LiveAllocation> {
        self.allocations.get(entity_id)
    }

    pub fn plan_vertical_resize(
        &mut self,
        entity_id: EntityId,
        target_vcpus: u32,
        target_mem_bytes: u64,
        host_free_vcpus: u32,
        host_free_mem_bytes: u64,
    ) -> FabricResult<ResizeDirective> {
        let alloc = self
            .allocations
            .get_mut(&entity_id)
            .ok_or_else(|| FabricError::NotFound("unknown workload allocation for resize".into()))?;

        if target_vcpus < alloc.bounds.min_vcpus || target_vcpus > alloc.bounds.max_vcpus {
            return Err(FabricError::Denied(format!(
                "target vcpus {target_vcpus} outside bounds [{}, {}]",
                alloc.bounds.min_vcpus, alloc.bounds.max_vcpus
            )));
        }
        if target_mem_bytes < alloc.bounds.min_mem_bytes
            || target_mem_bytes > alloc.bounds.max_mem_bytes
        {
            return Err(FabricError::Denied(format!(
                "target memory {target_mem_bytes} outside bounds [{}, {}]",
                alloc.bounds.min_mem_bytes, alloc.bounds.max_mem_bytes
            )));
        }
        let block = alloc.bounds.virtio_mem_block_bytes;
        if block == 0 || !target_mem_bytes.is_multiple_of(block) {
            return Err(FabricError::InvalidState(format!(
                "target memory {target_mem_bytes} is not aligned to virtio-mem block {block}"
            )));
        }

        if target_vcpus > alloc.vcpus {
            let need = target_vcpus.saturating_sub(alloc.vcpus);
            if need > host_free_vcpus {
                return Err(FabricError::Denied(format!(
                    "insufficient host free vcpus ({host_free_vcpus} < {need})"
                )));
            }
        }
        if target_mem_bytes > alloc.memory_bytes {
            let need = target_mem_bytes.saturating_sub(alloc.memory_bytes);
            if need > host_free_mem_bytes {
                return Err(FabricError::Denied(format!(
                    "insufficient host free memory ({host_free_mem_bytes} < {need})"
                )));
            }
        }

        let vcpu_delta = i32::try_from(target_vcpus)
            .unwrap_or(i32::MAX)
            .saturating_sub(i32::try_from(alloc.vcpus).unwrap_or(i32::MAX));
        let mem_delta_bytes = i64::try_from(target_mem_bytes)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(alloc.memory_bytes).unwrap_or(i64::MAX));
        let requires_balloon_reclaim = target_mem_bytes < alloc.memory_bytes;

        alloc.vcpus = target_vcpus;
        alloc.memory_bytes = target_mem_bytes;
        alloc.generation = alloc.generation.saturating_add(1);

        Ok(ResizeDirective {
            entity_id,
            new_vcpus: alloc.vcpus,
            new_memory_bytes: alloc.memory_bytes,
            vcpu_delta,
            mem_delta_bytes,
            generation: alloc.generation,
            requires_balloon_reclaim,
        })
    }
}

/// Host utilization and headroom snapshot fed to [`ConsolidationPlanner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostConsolidationSnapshot {
    pub host_id: HostId,
    pub fault_domain: FaultDomainTuple,
    pub cpu_util_pct: u8,
    pub mem_util_pct: u8,
    pub free_cpu_millis: u64,
    pub free_mem_bytes: u64,
}

/// Candidate workload evaluated for consolidation / defragmentation migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidatableWorkload {
    pub entity_id: EntityId,
    pub host_id: HostId,
    pub cpu_millis: u64,
    pub mem_bytes: u64,
    pub node_bound: bool,
    pub anti_affinity_sites: Vec<String>,
}

/// Planned consolidation migration after `T_consolidate` dwell expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationMove {
    pub entity_id: EntityId,
    pub from_host: HostId,
    pub to_host: HostId,
    pub dwell_elapsed_ms: u64,
}

/// Moves that empty hosts, and the hosts that sleep once their moves are done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolidationPlan {
    pub moves: Vec<ConsolidationMove>,
    pub sleep: SleepProposal,
}

/// Dwell-gated bin-packing consolidation planner (`T_consolidate` anchored on `BootTime`).
#[derive(Debug)]
pub struct ConsolidationPlanner {
    low_util_threshold_pct: u8,
    dwell_t_consolidate_ms: u64,
    low_util_since: BTreeMap<HostId, BootTime>,
}

impl ConsolidationPlanner {
    pub fn new(low_util_threshold_pct: u8, dwell_t_consolidate_ms: u64) -> Self {
        Self {
            low_util_threshold_pct,
            dwell_t_consolidate_ms,
            low_util_since: BTreeMap::new(),
        }
    }

    /// Plan which hosts to empty and put to sleep.
    ///
    /// A host qualifies once its load has been low for `T_consolidate`, which starts again when the load returns. It is emptied completely or not at all, and only when `gate` lets it sleep, so no workload moves without a host going to sleep for it. A host with a `node_bound` workload stays. No workload goes to a host that is asleep, that this plan empties, or that is in one of the workload's `anti_affinity_sites`, and a host that receives a workload stays awake.
    pub fn evaluate(
        &mut self,
        now_boot: BootTime,
        hosts: &[HostConsolidationSnapshot],
        workloads: &[ConsolidatableWorkload],
        mut gate: SleepGate<'_>,
    ) -> ConsolidationPlan {
        let mut free_by_host: BTreeMap<HostId, (u64, u64)> = BTreeMap::new();
        for host in hosts {
            free_by_host.insert(host.host_id, (host.free_cpu_millis, host.free_mem_bytes));
            let max_util = host.cpu_util_pct.max(host.mem_util_pct);
            if max_util <= self.low_util_threshold_pct {
                self.low_util_since.entry(host.host_id).or_insert(now_boot);
            } else {
                self.low_util_since.remove(&host.host_id);
            }
        }
        // The densest destination comes first.
        let mut destinations: Vec<&HostConsolidationSnapshot> = hosts.iter().collect();
        destinations.sort_by_key(|dst| std::cmp::Reverse((dst.cpu_util_pct, dst.mem_util_pct)));

        let mut moves = Vec::new();
        let mut receivers = BTreeSet::new();
        for src in hosts {
            let Some(&since) = self.low_util_since.get(&src.host_id) else {
                continue;
            };
            let dwell_elapsed_ms = now_boot.saturating_sub_ms(since);
            if dwell_elapsed_ms < self.dwell_t_consolidate_ms
                || receivers.contains(&src.host_id)
                || gate.is_asleep(&src.host_id)
                || gate.check(src.host_id).is_err()
            {
                continue;
            }
            let mut to_move = workloads.iter().filter(|w| w.host_id == src.host_id);
            if to_move.clone().any(|w| w.node_bound) {
                continue;
            }

            let mut free = free_by_host.clone();
            let drained: Option<Vec<ConsolidationMove>> = to_move.try_fold(Vec::new(), |mut planned, w| {
                let dst = destinations.iter().find(|dst| {
                    dst.host_id != src.host_id
                        && !gate.is_asleep(&dst.host_id)
                        && !w.anti_affinity_sites.contains(&dst.fault_domain.site)
                        && free
                            .get(&dst.host_id)
                            .is_some_and(|(cpu, mem)| *cpu >= w.cpu_millis && *mem >= w.mem_bytes)
                })?;
                let (cpu, mem) = free.get_mut(&dst.host_id)?;
                *cpu -= w.cpu_millis;
                *mem -= w.mem_bytes;
                planned.push(ConsolidationMove {
                    entity_id: w.entity_id,
                    from_host: src.host_id,
                    to_host: dst.host_id,
                    dwell_elapsed_ms,
                });
                Some(planned)
            });
            let Some(drained) = drained else {
                continue;
            };
            if gate.admit(src.host_id).is_ok() {
                free_by_host = free;
                receivers.extend(drained.iter().map(|m| m.to_host));
                moves.extend(drained);
            }
        }
        ConsolidationPlan { moves, sleep: gate.into_proposal() }
    }
}

/// Thermal, battery, and off-peak scheduling posture managed with hysteresis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerPosture {
    FullPerformance,
    BalancedOffPeak,
    ThermalOrBatteryConserve,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPowerTelemetry {
    pub battery_pct: Option<u8>,
    pub thermal_celsius: u8,
    pub contention_pct: u8,
    pub off_peak_window: bool,
}

/// Hysteresis-guarded power & thermal scheduler gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerSchedulePolicy {
    posture: PowerPosture,
    conserve_enter_battery_pct: u8,
    conserve_exit_battery_pct: u8,
    conserve_enter_thermal_c: u8,
    conserve_exit_thermal_c: u8,
    hysteresis_dwell_ms: u64,
    recovery_started_at: Option<BootTime>,
    last_telemetry: HostPowerTelemetry,
}

impl Default for PowerSchedulePolicy {
    fn default() -> Self {
        Self {
            posture: PowerPosture::FullPerformance,
            conserve_enter_battery_pct: 20,
            conserve_exit_battery_pct: 30,
            conserve_enter_thermal_c: 85,
            conserve_exit_thermal_c: 75,
            hysteresis_dwell_ms: 15_000,
            recovery_started_at: None,
            last_telemetry: HostPowerTelemetry {
                battery_pct: None,
                thermal_celsius: 45,
                contention_pct: 10,
                off_peak_window: false,
            },
        }
    }
}

impl PowerSchedulePolicy {
    pub fn new(hysteresis_dwell_ms: u64) -> Self {
        Self {
            hysteresis_dwell_ms,
            ..Self::default()
        }
    }

    pub const fn posture(&self) -> PowerPosture {
        self.posture
    }

    pub fn update(&mut self, now_boot: BootTime, tel: HostPowerTelemetry) -> PowerPosture {
        self.last_telemetry = tel;
        let low_battery = tel
            .battery_pct
            .is_some_and(|pct| pct <= self.conserve_enter_battery_pct);
        let over_temp = tel.thermal_celsius >= self.conserve_enter_thermal_c;

        if low_battery || over_temp {
            self.posture = PowerPosture::ThermalOrBatteryConserve;
            self.recovery_started_at = None;
            return self.posture;
        }

        if self.posture == PowerPosture::ThermalOrBatteryConserve {
            let battery_recovered = tel
                .battery_pct
                .is_none_or(|pct| pct >= self.conserve_exit_battery_pct);
            let temp_recovered = tel.thermal_celsius <= self.conserve_exit_thermal_c;
            if battery_recovered && temp_recovered {
                let start = *self.recovery_started_at.get_or_insert(now_boot);
                if now_boot.saturating_sub_ms(start) < self.hysteresis_dwell_ms {
                    return self.posture;
                }
            } else {
                self.recovery_started_at = None;
                return self.posture;
            }
        }

        self.recovery_started_at = None;
        self.posture = if tel.battery_pct.is_some() || tel.contention_pct >= 50 || tel.off_peak_window
        {
            PowerPosture::BalancedOffPeak
        } else {
            PowerPosture::FullPerformance
        };
        self.posture
    }

    pub const fn admit_synchronicity(&self, class: SynchronicityClass) -> bool {
        match self.posture {
            PowerPosture::FullPerformance => true,
            PowerPosture::BalancedOffPeak => match class {
                SynchronicityClass::RealTimeInteractive
                | SynchronicityClass::SynchronousRpc
                | SynchronicityClass::GangBulkSynchronous => true,
                SynchronicityClass::ElasticBatch => {
                    self.last_telemetry.off_peak_window || self.last_telemetry.contention_pct < 50
                }
                SynchronicityClass::PreemptibleScrub => self.last_telemetry.off_peak_window,
            },
            PowerPosture::ThermalOrBatteryConserve => matches!(
                class,
                SynchronicityClass::RealTimeInteractive | SynchronicityClass::SynchronousRpc
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sleep_gate::{AwakeRequirements, SleepState};

    fn ent(v: u8) -> EntityId {
        EntityId([v; 32])
    }

    fn h(v: u8) -> HostId {
        HostId([v; 32])
    }

    #[test]
    fn vertical_resize_validates_alignment_bounds_and_balloon_reclaim() {
        let mut ctrl = VerticalResizeController::default();
        let e = ent(1);
        let blk = 2 * 1024 * 1024;
        ctrl.register_allocation(LiveAllocation {
            entity_id: e,
            host_id: h(1),
            vcpus: 2,
            memory_bytes: 256 * blk,
            generation: 1,
            bounds: ResizeBounds {
                min_vcpus: 1,
                max_vcpus: 8,
                min_mem_bytes: 64 * blk,
                max_mem_bytes: 512 * blk,
                virtio_mem_block_bytes: blk,
            },
        });

        assert!(ctrl.plan_vertical_resize(e, 4, 256 * blk + 1, 8, 1024 * blk).is_err());
        assert!(ctrl.plan_vertical_resize(e, 9, 256 * blk, 8, 1024 * blk).is_err());
        assert!(ctrl.plan_vertical_resize(e, 6, 300 * blk, 2, 1024 * blk).is_err());

        let up = ctrl
            .plan_vertical_resize(e, 4, 384 * blk, 4, 512 * blk)
            .unwrap();
        assert_eq!(up.vcpu_delta, 2);
        assert!(!up.requires_balloon_reclaim);

        let down = ctrl
            .plan_vertical_resize(e, 2, 128 * blk, 0, 0)
            .unwrap();
        assert!(down.requires_balloon_reclaim);
        assert_eq!(down.generation, 3);
    }

    #[test]
    fn consolidation_enforces_dwell_resets_and_skips_node_bound() {
        let mut planner = ConsolidationPlanner::new(25, 10_000);
        let fd_a = FaultDomainTuple {
            site: "site-a".into(),
            host: "h1".into(),
            rack_or_switch: None,
            shared_domain_id: None,
            asn: None,
        };
        let fd_b = FaultDomainTuple {
            site: "site-b".into(),
            host: "h2".into(),
            rack_or_switch: None,
            shared_domain_id: None,
            asn: None,
        };

        let hosts_idle = vec![
            HostConsolidationSnapshot {
                host_id: h(1),
                fault_domain: fd_a.clone(),
                cpu_util_pct: 15,
                mem_util_pct: 10,
                free_cpu_millis: 8_000,
                free_mem_bytes: 8_000,
            },
            HostConsolidationSnapshot {
                host_id: h(2),
                fault_domain: fd_b.clone(),
                cpu_util_pct: 60,
                mem_util_pct: 55,
                free_cpu_millis: 4_000,
                free_mem_bytes: 4_000,
            },
        ];

        let workloads = vec![ConsolidatableWorkload {
            entity_id: ent(5),
            host_id: h(1),
            cpu_millis: 1_000,
            mem_bytes: 1_000,
            node_bound: false,
            anti_affinity_sites: vec![],
        }];

        let (state, required) = (SleepState::default(), AwakeRequirements::default());
        let gate = || SleepGate::new(&state, &required).unwrap();
        let t0 = BootTime::from_millis(1_000);
        assert!(planner.evaluate(t0, &hosts_idle, &workloads, gate()).moves.is_empty());

        // Spike util at t0 + 5s -> timer resets!
        let mut spiked = hosts_idle.clone();
        spiked[0].cpu_util_pct = 80;
        assert!(
            planner
                .evaluate(t0.saturating_add_ms(5_000), &spiked, &workloads, gate())
                .moves
                .is_empty()
        );
        // Back to idle at t0 + 6s, then check at t0 + 12s (only 6s elapsed since reset < 10s dwell).
        assert!(
            planner
                .evaluate(t0.saturating_add_ms(6_000), &hosts_idle, &workloads, gate())
                .moves
                .is_empty()
        );
        assert!(
            planner
                .evaluate(t0.saturating_add_ms(12_000), &hosts_idle, &workloads, gate())
                .moves
                .is_empty()
        );

        // At t0 + 16s (10s since reset), consolidation triggers!
        let plan = planner.evaluate(t0.saturating_add_ms(16_000), &hosts_idle, &workloads, gate());
        assert_eq!(plan.moves.len(), 1);
        assert_eq!(plan.moves[0].to_host, h(2));
        assert_eq!(plan.sleep.hosts, BTreeSet::from([h(1)]));

        // Node-bound pinned workload never evacuates.
        let pinned = vec![ConsolidatableWorkload {
            entity_id: ent(6),
            host_id: h(1),
            cpu_millis: 1_000,
            mem_bytes: 1_000,
            node_bound: true,
            anti_affinity_sites: vec![],
        }];
        assert!(
            planner
                .evaluate(t0.saturating_add_ms(20_000), &hosts_idle, &pinned, gate())
                .moves
                .is_empty()
        );
    }

    /// Hosts 1 to `utils.len()`, each with its utilisation and room for four units, after `T_consolidate` at low load.
    fn plan_after_dwell(
        utils: &[u8],
        placed: &[(u8, u8)],
        required: &AwakeRequirements,
    ) -> ConsolidationPlan {
        let hosts: Vec<_> = (1..)
            .zip(utils)
            .map(|(v, util)| HostConsolidationSnapshot {
                host_id: h(v),
                fault_domain: FaultDomainTuple {
                    site: "site-a".into(),
                    host: format!("h{v}"),
                    rack_or_switch: None,
                    shared_domain_id: None,
                    asn: None,
                },
                cpu_util_pct: *util,
                mem_util_pct: *util,
                free_cpu_millis: 4,
                free_mem_bytes: 4,
            })
            .collect();
        let workloads: Vec<_> = (1..)
            .zip(placed)
            .map(|(v, (host, units))| ConsolidatableWorkload {
                entity_id: ent(v),
                host_id: h(*host),
                cpu_millis: u64::from(*units),
                mem_bytes: u64::from(*units),
                node_bound: false,
                anti_affinity_sites: vec![],
            })
            .collect();
        let state = SleepState::default();
        let mut planner = ConsolidationPlanner::new(25, 1_000);
        let mut plan = |now| {
            let gate = SleepGate::new(&state, required).unwrap();
            planner.evaluate(BootTime::from_millis(now), &hosts, &workloads, gate)
        };
        plan(0);
        plan(1_000)
    }

    fn routes(plan: &ConsolidationPlan) -> Vec<(HostId, HostId)> {
        plan.moves.iter().map(|m| (m.from_host, m.to_host)).collect()
    }

    #[test]
    fn a_host_is_emptied_completely_or_not_at_all() {
        // The second workload of host 1 fits nowhere.
        let plan = plan_after_dwell(&[10, 60], &[(1, 1), (1, 4)], &AwakeRequirements::default());
        assert_eq!(routes(&plan), []);
        assert!(plan.sleep.hosts.is_empty());
    }

    #[test]
    fn no_workload_moves_to_a_host_that_goes_to_sleep() {
        let plan = plan_after_dwell(&[10, 11, 60], &[(1, 1), (2, 1)], &AwakeRequirements::default());
        assert_eq!(routes(&plan), [(h(1), h(3)), (h(2), h(3))]);
        assert_eq!(plan.sleep.hosts, BTreeSet::from([h(1), h(2)]));

        // With no other destination, host 2 takes the workload of host 1 and stays awake.
        let plan = plan_after_dwell(&[10, 11], &[(1, 1), (2, 1)], &AwakeRequirements::default());
        assert_eq!(routes(&plan), [(h(1), h(2))]);
        assert_eq!(plan.sleep.hosts, BTreeSet::from([h(1)]));
    }

    #[test]
    fn nothing_moves_for_a_host_that_has_to_stay_awake() {
        let required = AwakeRequirements {
            voters: BTreeSet::from([h(1), h(2), h(3)]),
            t_quorum: 2,
            ..Default::default()
        };
        let plan = plan_after_dwell(&[10, 11, 60], &[(1, 1), (2, 1)], &required);
        assert_eq!(routes(&plan), [(h(1), h(3))]);
        assert_eq!(plan.sleep.hosts, BTreeSet::from([h(1)]));
    }

    #[test]
    fn power_schedule_hysteresis_and_off_peak_admission() {
        let mut pol = PowerSchedulePolicy::new(5_000);
        let t0 = BootTime::from_millis(10_000);
        pol.update(
            t0,
            HostPowerTelemetry {
                battery_pct: Some(18),
                thermal_celsius: 88,
                contention_pct: 60,
                off_peak_window: false,
            },
        );
        assert_eq!(pol.posture(), PowerPosture::ThermalOrBatteryConserve);
        assert!(!pol.admit_synchronicity(SynchronicityClass::ElasticBatch));
        assert!(pol.admit_synchronicity(SynchronicityClass::RealTimeInteractive));

        // Recovered telemetry inside hysteresis band (battery 25 < 30 exit threshold) stays Conserve.
        pol.update(
            t0.saturating_add_ms(2_000),
            HostPowerTelemetry {
                battery_pct: Some(25),
                thermal_celsius: 70,
                contention_pct: 10,
                off_peak_window: true,
            },
        );
        assert_eq!(pol.posture(), PowerPosture::ThermalOrBatteryConserve);

        // Above exit thresholds, still waits dwell before leaving Conserve.
        pol.update(
            t0.saturating_add_ms(3_000),
            HostPowerTelemetry {
                battery_pct: Some(40),
                thermal_celsius: 68,
                contention_pct: 70,
                off_peak_window: true,
            },
        );
        assert_eq!(pol.posture(), PowerPosture::ThermalOrBatteryConserve);

        // Past dwell -> transitions to BalancedOffPeak and admits ElasticBatch during off_peak_window.
        pol.update(
            t0.saturating_add_ms(8_500),
            HostPowerTelemetry {
                battery_pct: Some(40),
                thermal_celsius: 68,
                contention_pct: 70,
                off_peak_window: true,
            },
        );
        assert_eq!(pol.posture(), PowerPosture::BalancedOffPeak);
        assert!(pol.admit_synchronicity(SynchronicityClass::ElasticBatch));
    }
}
