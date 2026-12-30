#![forbid(unsafe_code)]
//! Tier A open [`RuntimeId`] scheduler (`FabricScheduler`):
//! - Matches arbitrary runtimes (`core.kvm` or `ext.<org>/<name>`) without closed enums
//! - 5 workload synchronicity classes & preemption order
//! - Lexicographic placement: hard predicates (`residency_allow`, arch/ABI, headroom, `max_debit`)
//!   -> `FaultDomainTuple` anti-affinity -> `PairwiseLinkTier` locality -> sparse H-DRF
//!   with `wait_age_boost` & `tier_ceiling`
//! - Owner budgets, grant ceilings and time-windowed pool policies that all bind on each host
//! - Static-`site_id` gang HRW co-location under `(arbiter_epoch, reservation_ttl)` locks & `4 KB` dirty-page live-migration deduplication

use std::collections::{BTreeMap, BTreeSet};

pub mod admission;
pub mod gang_lock;
pub mod resize_consolidate;
pub mod silicon_gate;
pub mod sleep_gate;

use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, FaultDomainTuple, HostId, PoolPath, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::resources::{EnduranceClass, PairwiseLinkTier};
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricError, FabricResult};
use serde::{Deserialize, Serialize};

use crate::admission::{
    CapacityGrant, Ceiling, Demand, GrantId, GrantTable, PlacementScope, PoolSchedule,
};
use crate::gang_lock::{GangLock, HostGangLocks, gang_arbiter};
use crate::silicon_gate::MovingGuest;

/// Five first-class workload synchronicity classes governing preemption and placement priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SynchronicityClass {
    /// Highest-priority latency-sensitive interactive sessions.
    RealTimeInteractive = 0,
    /// Synchronous RPC/request-response microservices.
    SynchronousRpc = 1,
    /// Barrier-synchronized multi-node gang workloads.
    GangBulkSynchronous = 2,
    /// Elastic batch compute tolerating suspension/rescheduling.
    ElasticBatch = 3,
    /// Opportunistic background compaction/scrub/indexing.
    PreemptibleScrub = 4,
}

/// Free space of one storage pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoragePoolHeadroom {
    pub endurance_class: EnduranceClass,
    pub free_bytes: u64,
}

impl StoragePoolHeadroom {
    /// Pool of ordinary flash.
    pub const fn standard(free_bytes: u64) -> Self {
        Self {
            endurance_class: EnduranceClass::StandardReadIntensive,
            free_bytes,
        }
    }
}

/// What a workload keeps in the storage it asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageUse {
    HotStaging,
    WriteAheadLog,
    StandbyShadow,
    EphemeralSwap,
    /// Immutable chunks that are written once and rarely read.
    ColdChunks,
}

impl StorageUse {
    /// Whether a pool of class `endurance_class` may hold this data.
    pub const fn accepts(self, endurance_class: EnduranceClass) -> bool {
        match self {
            Self::HotStaging | Self::WriteAheadLog | Self::StandbyShadow | Self::EphemeralSwap => {
                endurance_class.accepts_write_heavy()
            }
            Self::ColdChunks => true,
        }
    }
}

/// Host resource & topology inventory published to the Tier A scheduler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCapacityProfile {
    pub host_id: HostId,
    pub supported_runtimes: Vec<RuntimeId>,
    pub arch: String,
    pub cpu_abi_profile: String,
    /// The processors of an ARM64 host, as [`fabric_schema::cpu_abi::Arm64HostCpu::silicon`] names them.
    pub silicon: Option<String>,
    pub region: String,
    pub fault_domain: FaultDomainTuple,
    pub cpu_total_millis: u64,
    pub cpu_free_millis: u64,
    pub mem_total_bytes: u64,
    pub mem_free_bytes: u64,
    pub storage_pools: Vec<StoragePoolHeadroom>,
    /// The largest share of the host, in percent, that the workloads of one tenant take together. Zero sets no limit.
    pub tier_ceiling_pct: u32,
    /// Current mutual-credit net debit (`< 0` owes work) vs `max_debit`.
    pub net_credit_balance: i64,
    pub max_debit: i64,
    /// Best pairwise transport tier toward remote peer hosts.
    pub peer_link_tiers: BTreeMap<HostId, PairwiseLinkTier>,
}

impl HostCapacityProfile {
    /// Pool that takes `bytes` of `storage_use`: of those that accept the use and have the room, the one with the most free space. A request cannot span pools.
    fn storage_pool_for(&self, storage_use: StorageUse, bytes: u64) -> Option<usize> {
        self.storage_pools
            .iter()
            .enumerate()
            .filter(|(_, pool)| storage_use.accepts(pool.endurance_class) && pool.free_bytes >= bytes)
            .max_by_key(|(_, pool)| pool.free_bytes)
            .map(|(index, _)| index)
    }
}

/// Placement request submitted to [`FabricScheduler::place_workload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadPlacementRequest {
    pub entity_id: EntityId,
    pub tenant_id: String,
    pub runtime_id: RuntimeId,
    pub synchronicity: SynchronicityClass,
    pub required_arch: String,
    pub required_abi: String,
    pub cpu_millis: u64,
    pub mem_bytes: u64,
    pub storage_bytes: u64,
    pub storage_use: StorageUse,
    pub residency_allow: Vec<String>,
    pub anti_affinity_sites: Vec<String>,
    pub preferred_peer: Option<HostId>,
    pub queued_since_boot: BootTime,
}

/// Record of an active colocated workload considered during preemption / H-DRF scoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledWorkload {
    pub entity_id: EntityId,
    pub tenant_id: String,
    pub host_id: HostId,
    pub runtime_id: RuntimeId,
    pub synchronicity: SynchronicityClass,
    pub cpu_millis: u64,
    pub mem_bytes: u64,
}

/// Placement decision emitted by [`FabricScheduler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementDecision {
    pub entity_id: EntityId,
    pub host_id: HostId,
    pub link_tier: PairwiseLinkTier,
    pub effective_hdrf_bps: u64,
}

/// Plan returned for `4 KB` dirty-page BLAKE3 deduplicated live migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveMigrationPlan {
    pub total_pages: usize,
    pub skipped_dedup_pages: usize,
    pub dirty_page_indices: Vec<usize>,
    pub transfer_digests: Vec<Digest32>,
}

impl LiveMigrationPlan {
    /// Plan incremental `4 KB` dirty-page transfer, skipping any page already cached/matching
    /// on the destination host by BLAKE3 content digest.
    pub fn plan_4kb_dedup(pages_4k: &[&[u8]], remote_known: &BTreeSet<Digest32>) -> Self {
        let mut dirty_page_indices = Vec::new();
        let mut transfer_digests = Vec::new();
        let mut skipped_dedup_pages = 0usize;

        for (idx, page) in pages_4k.iter().enumerate() {
            let dig = Digest32(*blake3::hash(page).as_bytes());
            if remote_known.contains(&dig) {
                skipped_dedup_pages = skipped_dedup_pages.saturating_add(1);
            } else {
                dirty_page_indices.push(idx);
                transfer_digests.push(dig);
            }
        }
        Self {
            total_pages: pages_4k.len(),
            skipped_dedup_pages,
            dirty_page_indices,
            transfer_digests,
        }
    }
}

fn link_tier_rank(tier: PairwiseLinkTier) -> u8 {
    match tier {
        PairwiseLinkTier::ThunderboltUsb4 => 0,
        PairwiseLinkTier::LanDirect => 1,
        PairwiseLinkTier::WanDirect => 2,
        PairwiseLinkTier::BlindRelay => 3,
    }
}

/// What one placement asks of a host.
#[derive(Clone, Copy)]
struct Ask<'a> {
    tenant_id: &'a str,
    demand: Demand,
    class: SynchronicityClass,
    /// The exercised grant and those above it.
    chain: &'a [&'a CapacityGrant],
    scope: &'a PlacementScope,
    now: BootTime,
    /// The gang that the placement is for. Its present lock makes way for the new one.
    gang_id: Option<[u8; 16]>,
}

/// Tier A runtime-neutral Fabric scheduler.
#[derive(Debug, Default)]
pub struct FabricScheduler {
    hosts: BTreeMap<HostId, HostCapacityProfile>,
    active: Vec<ScheduledWorkload>,
    /// What the owner of each host lets guests take from it, for a host with a budget.
    owner_budgets: BTreeMap<HostId, Ceiling>,
    /// Hosts that take no guest: their owner has taken them back, or their key is revoked.
    closed: BTreeSet<HostId>,
    grants: GrantTable,
    /// The grant that an active workload exercises, for those that exercise one.
    exercised: BTreeMap<EntityId, GrantId>,
    /// The pools that each host is enrolled in.
    pools: BTreeMap<HostId, BTreeSet<PoolPath>>,
    /// Schedules by the pool that they are for.
    schedules: BTreeMap<PoolPath, PoolSchedule>,
    gang_locks: BTreeMap<HostId, HostGangLocks>,
    /// The gang of each active workload that is a member of one.
    gang_of: BTreeMap<EntityId, [u8; 16]>,
    /// The owner of each host that has one. Hosts of a fabric without owners belong to whoever enrolled them, so they count as those of one owner.
    owners: BTreeMap<HostId, PrincipalId>,
    /// Active workloads that run on other processors than those they booted on.
    off_origin: BTreeSet<EntityId>,
}

impl FabricScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take over what a host says of itself, in place of what it said before.
    ///
    /// A placement lowers the free room of its host until the next profile, which is what counts from then on.
    pub fn upsert_host(&mut self, profile: HostCapacityProfile) {
        self.hosts.insert(profile.host_id, profile);
    }

    /// Forget every host that `keep` does not pick, with the workloads recorded on it. What the owners allow stays.
    pub fn retain_hosts(&mut self, keep: impl Fn(&HostId) -> bool) {
        self.hosts.retain(|host_id, _| keep(host_id));
        let gone: Vec<EntityId> =
            self.active.iter().filter(|w| !keep(&w.host_id)).map(|w| w.entity_id).collect();
        for entity_id in gone {
            self.finish(entity_id);
        }
    }

    /// Whether `host_id` takes no guest: its owner has taken it back, or its key is revoked.
    #[must_use]
    pub fn is_closed(&self, host_id: &HostId) -> bool {
        self.closed.contains(host_id)
    }

    /// What the workloads recorded on `host_id` take together.
    #[must_use]
    pub fn load(&self, host_id: &HostId) -> Demand {
        self.active.iter().filter(|w| w.host_id == *host_id).fold(Demand::default(), |sum, w| {
            sum.plus(Demand { cpu_millis: w.cpu_millis, mem_bytes: w.mem_bytes })
        })
    }

    /// What `host_id` still takes under the budget of its owner, which is nothing for a host that is closed or not known.
    #[must_use]
    pub fn room(&self, host_id: &HostId) -> Demand {
        let Some(host) = self.hosts.get(host_id).filter(|_| !self.is_closed(host_id)) else {
            return Demand::default();
        };
        let used = self.load(host_id);
        let budget = self.owner_budgets.get(host_id).copied().unwrap_or_default();
        let left = |free: u64, limit: Option<u64>, used: u64| {
            limit.map_or(free, |limit| free.min(limit.saturating_sub(used)))
        };
        Demand {
            cpu_millis: left(host.cpu_free_millis, budget.cpu_millis, used.cpu_millis),
            mem_bytes: left(host.mem_free_bytes, budget.mem_bytes, used.mem_bytes),
        }
    }

    /// Record `workload` on the host that it names, if the limits on that host allow it. Only [`Self::finish`] ends it.
    ///
    /// Unlike a placement this does not ask whether the host is a good one, nor whether it has the runtime.
    ///
    /// Fails with `NotFound` for a host without a profile, with `AlreadyExists` for a workload that is recorded, and with `Denied` for one that a limit refuses.
    pub fn admit(
        &mut self,
        workload: ScheduledWorkload,
        scope: &PlacementScope,
        now_boot: BootTime,
    ) -> FabricResult<()> {
        if self.active.iter().any(|w| w.entity_id == workload.entity_id) {
            return Err(FabricError::AlreadyExists("the workload runs already".into()));
        }
        self.check(&workload, scope, now_boot)?;
        if let Some(grant) = scope.grant {
            self.exercised.insert(workload.entity_id, grant);
        }
        self.note_silicon(workload.entity_id, workload.host_id, scope);
        self.active.push(workload);
        Ok(())
    }

    /// Whether the host that `workload` names takes it. Fails as [`Self::admit`] does, but for a workload that is recorded.
    pub fn check(
        &self,
        workload: &ScheduledWorkload,
        scope: &PlacementScope,
        now_boot: BootTime,
    ) -> FabricResult<()> {
        let host = self
            .hosts
            .get(&workload.host_id)
            .ok_or_else(|| FabricError::NotFound("the scheduler does not know the host".into()))?;
        let chain = scope.grant.map_or(Ok(Vec::new()), |grant| self.grants.chain(grant))?;
        let ask = Ask {
            tenant_id: &workload.tenant_id,
            demand: Demand { cpu_millis: workload.cpu_millis, mem_bytes: workload.mem_bytes },
            class: workload.synchronicity,
            chain: &chain,
            scope,
            now: now_boot,
            gang_id: None,
        };
        if self.admits(host, &ask) {
            return Ok(());
        }
        let name = &host.fault_domain.host;
        if let Err(why) = self.check_silicon(host, &ask) {
            return Err(FabricError::Denied(format!("{name} {why}")));
        }
        Err(FabricError::Denied(if self.is_closed(&host.host_id) {
            format!("{name} takes no guest: its owner has taken it back, or its key is revoked")
        } else {
            format!(
                "{name} has no room for a guest with {} thousandths of a processor and {} bytes of memory within the limits that its owner set",
                workload.cpu_millis, workload.mem_bytes
            )
        }))
    }

    /// Take a workload that has ended out, and return what was recorded of it.
    pub fn finish(&mut self, entity_id: EntityId) -> Option<ScheduledWorkload> {
        let index = self.active.iter().position(|w| w.entity_id == entity_id)?;
        self.exercised.remove(&entity_id);
        self.gang_of.remove(&entity_id);
        self.off_origin.remove(&entity_id);
        Some(self.active.remove(index))
    }

    /// Give a recorded workload another size.
    ///
    /// A growth has to be within the limits on its host, and fails with `Denied` otherwise, which changes nothing. A workload may always shrink. Fails with `NotFound` for one that is not recorded.
    pub fn resize(
        &mut self,
        entity_id: EntityId,
        cpu_millis: u64,
        mem_bytes: u64,
        now_boot: BootTime,
    ) -> FabricResult<()> {
        let Some(index) = self.active.iter().position(|w| w.entity_id == entity_id) else {
            return Err(FabricError::NotFound("the scheduler does not know the workload".into()));
        };
        let old = self.active.remove(index);
        let new = ScheduledWorkload { cpu_millis, mem_bytes, ..old.clone() };
        let scope = PlacementScope {
            grant: self.exercised.get(&entity_id).copied(),
            ..PlacementScope::default()
        };
        let allowed = if cpu_millis > old.cpu_millis || mem_bytes > old.mem_bytes {
            self.check(&new, &scope, now_boot)
        } else {
            Ok(())
        };
        self.active.insert(index, if allowed.is_ok() { new } else { old });
        allowed
    }

    pub fn record_active(&mut self, w: ScheduledWorkload) {
        self.active.push(w);
    }

    fn hard_constraints_pass(host: &HostCapacityProfile, req: &WorkloadPlacementRequest) -> bool {
        if !req.residency_allow.is_empty() && !req.residency_allow.iter().any(|r| r == &host.region)
        {
            return false;
        }
        if !host.supported_runtimes.iter().any(|rt| rt == &req.runtime_id) {
            return false;
        }
        if host.arch != req.required_arch || host.cpu_abi_profile != req.required_abi {
            return false;
        }
        if req.storage_bytes > 0
            && host
                .storage_pool_for(req.storage_use, req.storage_bytes)
                .is_none()
        {
            return false;
        }
        if host.net_credit_balance < -host.max_debit {
            return false;
        }
        true
    }

    /// Whether the processors of `host` suit the guest that is asked for and those that run there: see [`silicon_gate`].
    fn check_silicon(&self, host: &HostCapacityProfile, ask: &Ask<'_>) -> Result<(), String> {
        let others = || {
            self.active.iter().filter(|w| w.host_id == host.host_id && w.tenant_id != ask.tenant_id)
        };
        if let Some(MovingGuest { from, origin }) = &ask.scope.moving {
            let one_owner = self.owners.get(from) == self.owners.get(&host.host_id);
            silicon_gate::check(origin, host.silicon.as_deref(), one_owner && others().next().is_none())?;
        }
        if others().any(|w| self.off_origin.contains(&w.entity_id)) {
            return Err("runs a guest of another tenant that booted on other processors".into());
        }
        Ok(())
    }

    /// Record whether the workload runs on other processors than those it booted on.
    fn note_silicon(&mut self, entity_id: EntityId, host_id: HostId, scope: &PlacementScope) {
        let Some(moving) = &scope.moving else { return };
        let silicon = self.hosts.get(&host_id).and_then(|host| host.silicon.as_ref());
        if silicon != Some(&moving.origin.silicon) {
            self.off_origin.insert(entity_id);
        }
    }

    /// Take over what `registry` records about every machine: its owner, the budget and the pools that its owner set, whether the owner has taken it back, and whether its key is revoked. It replaces all that an earlier call took over.
    ///
    /// Nothing else sets these. The registry records only what the owner of a machine or a `machine.admin` delegate signed, so whoever calls this cannot choose them.
    pub fn follow_owners(&mut self, registry: &MachineOwnershipRegistry) {
        self.owners = registry
            .owners()
            .map(|ownership| (ownership.host_id, ownership.owner_principal.clone()))
            .collect();
        self.owner_budgets = registry
            .budgets()
            .map(|budget| {
                let ceiling = Ceiling {
                    cpu_millis: budget.cpu_millis,
                    mem_bytes: budget.mem_bytes,
                };
                (budget.host_id, ceiling)
            })
            .collect();
        self.closed = registry
            .budgets()
            .filter(|budget| budget.owner_preempt)
            .map(|budget| budget.host_id)
            .chain(registry.revoked_hosts().copied())
            .collect();
        self.pools = registry
            .pools()
            .map(|statement| {
                let pools = statement.pools.iter().cloned().collect();
                (statement.host_id, pools)
            })
            .collect();
    }

    /// Record a grant that requests can exercise. Fails with `NotFound` when its parent is not recorded, and with `AlreadyExists` when another grant has its id.
    pub fn add_grant(&mut self, grant: CapacityGrant) -> FabricResult<()> {
        self.grants.insert(grant)
    }

    /// Give a pool its schedule, in place of the one that it has. Fails as [`PoolSchedule::validate`] does.
    pub fn set_pool_schedule(&mut self, schedule: PoolSchedule) -> FabricResult<()> {
        schedule.validate()?;
        self.schedules.insert(schedule.pool.clone(), schedule);
        Ok(())
    }

    /// The schedules of every pool that `host_id` belongs to.
    fn schedules_of(&self, host_id: HostId) -> impl Iterator<Item = &PoolSchedule> {
        let pools = self.pools.get(&host_id);
        self.schedules.values().filter(move |schedule| {
            pools.is_some_and(|pools| pools.iter().any(|pool| schedule.pool.contains(pool)))
        })
    }

    /// Whether `host` has the room for `demand` and every limit on it allows it: the budget of the owner, who may have taken the host back, the ceiling of each exercised grant, the policy of each of its pools, and the processors that a running guest needs.
    ///
    /// The locks of other gangs count as used.
    fn admits(&self, host: &HostCapacityProfile, ask: &Ask<'_>) -> bool {
        let Ask {
            tenant_id: _,
            demand,
            class,
            chain,
            scope,
            now,
            gang_id,
        } = *ask;
        if self.closed.contains(&host.host_id) || self.check_silicon(host, ask).is_err() {
            return false;
        }
        let locked: Vec<&GangLock> = self
            .gang_locks
            .get(&host.host_id)
            .into_iter()
            .flat_map(|locks| locks.held(now, gang_id))
            .collect();
        let active = self
            .active
            .iter()
            .filter(|w| w.host_id == host.host_id)
            .map(|w| {
                let demand = Demand {
                    cpu_millis: w.cpu_millis,
                    mem_bytes: w.mem_bytes,
                };
                (
                    demand,
                    w.synchronicity,
                    self.exercised.get(&w.entity_id).copied(),
                )
            });
        let used: Vec<(Demand, SynchronicityClass, Option<GrantId>)> = locked
            .iter()
            .map(|lock| {
                (
                    lock.demand,
                    SynchronicityClass::GangBulkSynchronous,
                    lock.grant,
                )
            })
            .chain(active)
            .collect();
        let total = |counts: &dyn Fn(SynchronicityClass, Option<GrantId>) -> bool| {
            used.iter()
                .filter(|(_, class, grant)| counts(*class, *grant))
                .fold(Demand::default(), |sum, (demand, ..)| sum.plus(*demand))
        };

        if let Some(budget) = self.owner_budgets.get(&host.host_id) {
            if !budget.admits(total(&|_, _| true).plus(demand)) {
                return false;
            }
        }
        for grant in chain {
            let exercises = |_: SynchronicityClass, held: Option<GrantId>| {
                held.is_some_and(|held| self.grants.descends(held, grant.grant_id))
            };
            if !grant.ceiling.admits(total(&exercises).plus(demand)) {
                return false;
            }
        }

        // The largest guarantee of each class among the pools binds, because it covers the smaller ones.
        let mut guaranteed: BTreeMap<SynchronicityClass, Demand> = BTreeMap::new();
        for schedule in self.schedules_of(host.host_id) {
            let Some(quorum_time_ms) = scope.quorum_time_ms else {
                return false;
            };
            for (of_class, policy) in schedule.policy_at(quorum_time_ms) {
                if *of_class == class {
                    if !policy
                        .ceiling
                        .admits(total(&|c, _| c == class).plus(demand))
                    {
                        return false;
                    }
                } else {
                    let largest = guaranteed.entry(*of_class).or_default();
                    largest.cpu_millis = largest.cpu_millis.max(policy.guaranteed.cpu_millis);
                    largest.mem_bytes = largest.mem_bytes.max(policy.guaranteed.mem_bytes);
                }
            }
        }
        let kept = guaranteed
            .iter()
            .fold(Demand::default(), |sum, (of_class, guarantee)| {
                sum.plus(guarantee.minus(total(&|c, _| c == *of_class)))
            });
        let held = locked
            .iter()
            .fold(Demand::default(), |sum, lock| sum.plus(lock.demand));
        let free = Demand {
            cpu_millis: host.cpu_free_millis,
            mem_bytes: host.mem_free_bytes,
        };
        demand.plus(held).plus(kept).fits(free)
    }

    /// The smallest weight that the pools of `host_id` give to `class`.
    fn class_weight_pct(
        &self,
        host_id: HostId,
        class: SynchronicityClass,
        scope: &PlacementScope,
    ) -> u32 {
        scope
            .quorum_time_ms
            .into_iter()
            .flat_map(|at| {
                self.schedules_of(host_id)
                    .map(move |schedule| schedule.policy_at(at))
            })
            .filter_map(|policy| policy.get(&class))
            .map(|policy| policy.weight_pct)
            .min()
            .unwrap_or(100)
    }

    /// Compute effective dominant share in basis points (`0..=10_000`) with `wait_age_boost`.
    fn effective_hdrf_bps(
        &self,
        host: &HostCapacityProfile,
        req: &WorkloadPlacementRequest,
        now_boot: BootTime,
    ) -> Option<u64> {
        let mut tenant_cpu: u64 = req.cpu_millis;
        let mut tenant_mem: u64 = req.mem_bytes;
        for w in &self.active {
            if w.host_id == host.host_id && w.tenant_id == req.tenant_id {
                tenant_cpu = tenant_cpu.saturating_add(w.cpu_millis);
                tenant_mem = tenant_mem.saturating_add(w.mem_bytes);
            }
        }
        let cpu_tot = host.cpu_total_millis.max(1);
        let mem_tot = host.mem_total_bytes.max(1);
        let cpu_bps = tenant_cpu.saturating_mul(10_000) / cpu_tot;
        let mem_bps = tenant_mem.saturating_mul(10_000) / mem_tot;
        let dominant_bps = cpu_bps.max(mem_bps);

        let ceiling_bps = u64::from(host.tier_ceiling_pct).saturating_mul(100);
        if ceiling_bps > 0 && dominant_bps > ceiling_bps {
            return None;
        }

        // Wait-age boost gently lowers effective score for starved requests without inverting tier ceilings.
        let wait_ms = now_boot.saturating_sub_ms(req.queued_since_boot);
        let boost_pct = (wait_ms / 1_000).min(50);
        let boosted = dominant_bps.saturating_mul(100) / (100 + boost_pct);
        Some(boosted)
    }

    /// Lexicographic 4-tier placement:
    /// 1) Hard constraints -> 2) Fault-domain anti-affinity -> 3) Pairwise link locality -> 4) Sparse H-DRF.
    ///
    /// The request exercises no grant and carries no quorum time; [`Self::place_workload_in`] places one that does.
    pub fn place_workload(
        &mut self,
        req: &WorkloadPlacementRequest,
        now_boot: BootTime,
    ) -> FabricResult<PlacementDecision> {
        self.place_workload_in(req, &PlacementScope::default(), now_boot)
    }

    /// Place a request as [`Self::place_workload`] does, under the grant and at the time of `scope`.
    ///
    /// Fails with `Denied` for a grant that is not recorded, and when no host has the room within the budget of its owner, the ceiling of every grant in the chain and the policy of its pools.
    pub fn place_workload_in(
        &mut self,
        req: &WorkloadPlacementRequest,
        scope: &PlacementScope,
        now_boot: BootTime,
    ) -> FabricResult<PlacementDecision> {
        let decision = self.choose_host(req, scope, now_boot)?;
        if let Some(h) = self.hosts.get_mut(&decision.host_id) {
            h.cpu_free_millis = h.cpu_free_millis.saturating_sub(req.cpu_millis);
            h.mem_free_bytes = h.mem_free_bytes.saturating_sub(req.mem_bytes);
            if let Some(index) = h.storage_pool_for(req.storage_use, req.storage_bytes) {
                h.storage_pools[index].free_bytes -= req.storage_bytes;
            }
        }
        if let Some(grant) = scope.grant {
            self.exercised.insert(req.entity_id, grant);
        }
        self.note_silicon(req.entity_id, decision.host_id, scope);
        self.active.push(ScheduledWorkload {
            entity_id: req.entity_id,
            tenant_id: req.tenant_id.clone(),
            host_id: decision.host_id,
            runtime_id: req.runtime_id.clone(),
            synchronicity: req.synchronicity,
            cpu_millis: req.cpu_millis,
            mem_bytes: req.mem_bytes,
        });
        Ok(decision)
    }

    /// Choose the host for a request as [`Self::place_workload_in`] does, and record nothing. For a host that records its own workloads.
    pub fn choose_host(
        &self,
        req: &WorkloadPlacementRequest,
        scope: &PlacementScope,
        now_boot: BootTime,
    ) -> FabricResult<PlacementDecision> {
        let chain = scope
            .grant
            .map_or(Ok(Vec::new()), |grant| self.grants.chain(grant))?;
        let ask = Ask {
            tenant_id: &req.tenant_id,
            demand: Demand {
                cpu_millis: req.cpu_millis,
                mem_bytes: req.mem_bytes,
            },
            class: req.synchronicity,
            chain: &chain,
            scope,
            now: now_boot,
            gang_id: None,
        };
        let mut candidates: Vec<(u8, u8, u64, HostId, PairwiseLinkTier)> = Vec::new();
        for host in self.hosts.values() {
            if !Self::hard_constraints_pass(host, req) || !self.admits(host, &ask) {
                continue;
            }
            let Some(hdrf_bps) = self.effective_hdrf_bps(host, req, now_boot) else {
                continue;
            };
            let weight_pct = self.class_weight_pct(host.host_id, req.synchronicity, scope);
            let hdrf_bps = hdrf_bps.saturating_mul(100) / u64::from(weight_pct);
            let anti_affinity_penalty: u8 =
                if req.anti_affinity_sites.contains(&host.fault_domain.site) {
                    1
                } else {
                    0
                };
            let link_tier = req
                .preferred_peer
                .and_then(|peer| host.peer_link_tiers.get(&peer).copied())
                .unwrap_or(PairwiseLinkTier::LanDirect);
            candidates.push((
                anti_affinity_penalty,
                link_tier_rank(link_tier),
                hdrf_bps,
                host.host_id,
                link_tier,
            ));
        }

        if candidates.is_empty() {
            return Err(FabricError::Denied(format!(
                "no host satisfies hard placement constraints for runtime '{}' / residency {:?}",
                req.runtime_id.as_str(),
                req.residency_allow
            )));
        }

        candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.3.cmp(&b.3))
        });

        let (_, _, hdrf_bps, winner_host, link_tier) = candidates[0];
        Ok(PlacementDecision {
            entity_id: req.entity_id,
            host_id: winner_host,
            link_tier,
            effective_hdrf_bps: hdrf_bps,
        })
    }
}

/// Request parameters for static-site gang HRW co-location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GangPlacementSpec {
    pub gang_id: [u8; 16],
    pub site_id: String,
    pub runtime_id: RuntimeId,
    pub per_member_cpu: u64,
    pub per_member_mem: u64,
    pub gang_size: usize,
    pub residency_allow: Vec<String>,
}

/// Claim of the host that arbitrates the gangs of a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArbiterClaim {
    pub arbiter: HostId,
    /// Raised each time that a site gets a new arbiter.
    pub arbiter_epoch: u64,
    /// How long each host holds the capacity for the gang to be committed.
    pub reservation_ttl_ms: u64,
}

/// Capacity that is locked for every member of a gang.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GangReservation {
    pub gang_id: [u8; 16],
    pub runtime_id: RuntimeId,
    pub arbiter_epoch: u64,
    /// One host for each member, the best ranked one first.
    pub hosts: Vec<HostId>,
}

/// What one member of a gang asks of its host.
fn member_ask<'a>(
    spec: &GangPlacementSpec,
    chain: &'a [&'a CapacityGrant],
    scope: &'a PlacementScope,
    now: BootTime,
) -> Ask<'a> {
    Ask {
        // The reservation does not say whose the gang is, so every tenant counts as another.
        tenant_id: "",
        demand: Demand {
            cpu_millis: spec.per_member_cpu,
            mem_bytes: spec.per_member_mem,
        },
        class: SynchronicityClass::GangBulkSynchronous,
        chain,
        scope,
        now,
        gang_id: Some(spec.gang_id),
    }
}

/// The lock that holds what one member of a gang asks of its host.
const fn member_lock(
    spec: &GangPlacementSpec,
    claim: &ArbiterClaim,
    scope: &PlacementScope,
    expires_at: BootTime,
) -> GangLock {
    GangLock {
        arbiter_epoch: claim.arbiter_epoch,
        expires_at,
        demand: Demand {
            cpu_millis: spec.per_member_cpu,
            mem_bytes: spec.per_member_mem,
        },
        grant: scope.grant,
    }
}

impl FabricScheduler {
    /// Lock capacity for all members of a gang, one on each of `gang_size` hosts within `site_id`, or for none of them.
    ///
    /// Rendezvous hashing ranks the hosts that qualify. A reservation of the same gang replaces the earlier one. The capacity is held until [`Self::commit_gang`], [`Self::release_gang`] or the end of `reservation_ttl_ms`.
    ///
    /// Fails with `StaleFence` when a host of the site follows a later arbiter, and with `Denied` when `claim` does not come from the arbiter of its epoch or fewer than `gang_size` hosts qualify. Fails with `AlreadyExists` for a gang of which a member is placed. A failure locks nothing, but the hosts follow a valid claim of a later epoch even then.
    pub fn reserve_gang(
        &mut self,
        spec: &GangPlacementSpec,
        claim: &ArbiterClaim,
        scope: &PlacementScope,
        now_boot: BootTime,
    ) -> FabricResult<GangReservation> {
        if spec.gang_size == 0 || claim.reservation_ttl_ms == 0 {
            return Err(FabricError::InvalidState(
                "a gang needs a member and a time to hold its reservation".into(),
            ));
        }
        self.refuse_placed(&spec.gang_id)?;
        let expires_at = now_boot.checked_add_ms(claim.reservation_ttl_ms)?;
        let site: Vec<HostId> = self
            .hosts
            .values()
            .filter(|host| host.fault_domain.site == spec.site_id)
            .map(|host| host.host_id)
            .collect();
        if gang_arbiter(&spec.site_id, claim.arbiter_epoch, site.iter().copied())
            != Some(claim.arbiter)
        {
            return Err(FabricError::Denied(format!(
                "the claim does not come from the arbiter of site '{}' in epoch {}",
                spec.site_id, claim.arbiter_epoch
            )));
        }
        for host in &site {
            self.gang_locks
                .entry(*host)
                .or_default()
                .check_epoch(claim.arbiter_epoch)?;
        }
        for host in &site {
            self.gang_locks
                .entry(*host)
                .or_default()
                .follow(claim.arbiter_epoch, now_boot)?;
        }

        let hosts = self.rank_gang_hosts(spec, scope, now_boot)?;
        let lock = member_lock(spec, claim, scope, expires_at);
        for host in &site {
            let locks = self.gang_locks.entry(*host).or_default();
            if hosts.contains(host) {
                locks.lock(spec.gang_id, lock, now_boot)?;
            } else {
                locks.release(spec.gang_id, claim.arbiter_epoch)?;
            }
        }
        Ok(GangReservation {
            gang_id: spec.gang_id,
            runtime_id: spec.runtime_id.clone(),
            arbiter_epoch: claim.arbiter_epoch,
            hosts,
        })
    }

    /// Lock capacity on `host_id` for one member of a gang that the host of `claim` arbitrates. For a host that decides on its own room.
    ///
    /// A lock of the same gang replaces the earlier one. The caller has checked who arbitrates, which takes the hosts of the whole site.
    ///
    /// Fails with `StaleFence` when the host follows a later arbiter, with `AlreadyExists` for a gang of which a member is placed, with `NotFound` for a host without a profile, and with `Denied` when the host does not qualify. The host follows a valid claim of a later epoch even then.
    pub fn lock_gang_member(
        &mut self,
        host_id: HostId,
        spec: &GangPlacementSpec,
        claim: &ArbiterClaim,
        scope: &PlacementScope,
        now_boot: BootTime,
    ) -> FabricResult<()> {
        self.refuse_placed(&spec.gang_id)?;
        let expires_at = now_boot.checked_add_ms(claim.reservation_ttl_ms)?;
        self.gang_locks
            .entry(host_id)
            .or_default()
            .follow(claim.arbiter_epoch, now_boot)?;
        let chain = scope
            .grant
            .map_or(Ok(Vec::new()), |grant| self.grants.chain(grant))?;
        let host = self
            .hosts
            .get(&host_id)
            .ok_or_else(|| FabricError::NotFound("the scheduler does not know the host".into()))?;
        if !self.takes_member(host, spec, &member_ask(spec, &chain, scope, now_boot)) {
            return Err(FabricError::Denied(format!(
                "{} does not take a member of the gang",
                host.fault_domain.host
            )));
        }
        let lock = member_lock(spec, claim, scope, expires_at);
        self.gang_locks
            .entry(host_id)
            .or_default()
            .lock(spec.gang_id, lock, now_boot)
    }

    /// Fails with `AlreadyExists` while a member of the gang is placed.
    ///
    /// Once all have finished, a late commit fails without this, because the first one gave up the locks.
    fn refuse_placed(&self, gang_id: &[u8; 16]) -> FabricResult<()> {
        if self.gang_of.values().any(|placed| placed == gang_id) {
            return Err(FabricError::AlreadyExists("the gang has been committed".into()));
        }
        Ok(())
    }

    /// Whether the workload is a member of a gang, which cannot run without it.
    #[must_use]
    pub fn is_gang_member(&self, entity_id: &EntityId) -> bool {
        self.gang_of.contains_key(entity_id)
    }

    /// Turn a reservation into placements of `members`, the first on the first host of the reservation and so on, and return the hosts.
    ///
    /// Fails, and places none of them, with `Denied` when a host takes no guests any more, with `StaleFence` when a host follows a later arbiter by now, with `NotFound` when the lock of a host has expired or is gone, and with `InvalidState` when the number of members is not that of the hosts.
    pub fn commit_gang(
        &mut self,
        reservation: &GangReservation,
        tenant_id: &str,
        members: &[EntityId],
        now_boot: BootTime,
    ) -> FabricResult<Vec<HostId>> {
        if members.len() != reservation.hosts.len() {
            return Err(FabricError::InvalidState(format!(
                "{} members cannot take a reservation of {} hosts",
                members.len(),
                reservation.hosts.len()
            )));
        }
        let mut locked = Vec::with_capacity(members.len());
        for host in &reservation.hosts {
            if self.closed.contains(host) {
                return Err(FabricError::Denied(
                    "a host of the gang takes no guests any more".into(),
                ));
            }
            let locks = self
                .gang_locks
                .get(host)
                .ok_or_else(|| FabricError::NotFound("the host holds no gang lock".into()))?;
            locked.push(*locks.locked(reservation.gang_id, reservation.arbiter_epoch, now_boot)?);
        }
        for ((host_id, lock), entity_id) in reservation.hosts.iter().zip(locked).zip(members) {
            if let Some(locks) = self.gang_locks.get_mut(host_id) {
                locks.release(reservation.gang_id, reservation.arbiter_epoch)?;
            }
            if let Some(host) = self.hosts.get_mut(host_id) {
                host.cpu_free_millis = host.cpu_free_millis.saturating_sub(lock.demand.cpu_millis);
                host.mem_free_bytes = host.mem_free_bytes.saturating_sub(lock.demand.mem_bytes);
            }
            if let Some(grant) = lock.grant {
                self.exercised.insert(*entity_id, grant);
            }
            self.gang_of.insert(*entity_id, reservation.gang_id);
            self.active.push(ScheduledWorkload {
                entity_id: *entity_id,
                tenant_id: tenant_id.to_owned(),
                host_id: *host_id,
                runtime_id: reservation.runtime_id.clone(),
                synchronicity: SynchronicityClass::GangBulkSynchronous,
                cpu_millis: lock.demand.cpu_millis,
                mem_bytes: lock.demand.mem_bytes,
            });
        }
        Ok(reservation.hosts.clone())
    }

    /// Give up a reservation before it expires. Fails with `StaleFence`, and gives up nothing, when a host follows a later arbiter, which may have reserved the gang again.
    pub fn release_gang(&mut self, reservation: &GangReservation) -> FabricResult<()> {
        for locks in reservation
            .hosts
            .iter()
            .filter_map(|host| self.gang_locks.get(host))
        {
            locks.check_epoch(reservation.arbiter_epoch)?;
        }
        for host in &reservation.hosts {
            if let Some(locks) = self.gang_locks.get_mut(host) {
                locks.release(reservation.gang_id, reservation.arbiter_epoch)?;
            }
        }
        Ok(())
    }

    /// Whether `host` qualifies for the gang of `spec` and has the room for a member that asks for `ask`.
    fn takes_member(&self, host: &HostCapacityProfile, spec: &GangPlacementSpec, ask: &Ask<'_>) -> bool {
        host.fault_domain.site == spec.site_id
            && (spec.residency_allow.is_empty() || spec.residency_allow.contains(&host.region))
            && host.supported_runtimes.contains(&spec.runtime_id)
            && self.admits(host, ask)
    }

    /// The `gang_size` best ranked hosts of the site that have the room for one member each.
    fn rank_gang_hosts(
        &self,
        spec: &GangPlacementSpec,
        scope: &PlacementScope,
        now_boot: BootTime,
    ) -> FabricResult<Vec<HostId>> {
        let chain = scope
            .grant
            .map_or(Ok(Vec::new()), |grant| self.grants.chain(grant))?;
        let ask = member_ask(spec, &chain, scope, now_boot);
        let mut eligible: Vec<(u64, HostId)> = Vec::new();
        for host in self.hosts.values() {
            if !self.takes_member(host, spec, &ask) {
                continue;
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"fabric/gang_hrw/v1");
            hasher.update(&spec.gang_id);
            hasher.update(spec.site_id.as_bytes());
            hasher.update(&host.host_id.0);
            let dig = hasher.finalize();
            let score = u64::from_le_bytes(dig.as_bytes()[0..8].try_into().unwrap_or([0; 8]));
            eligible.push((score, host.host_id));
        }

        if eligible.len() < spec.gang_size {
            return Err(FabricError::Denied(format!(
                "static site '{}' lacks {} qualifying hosts (found {})",
                spec.site_id,
                spec.gang_size,
                eligible.len()
            )));
        }
        eligible.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        Ok(eligible
            .into_iter()
            .take(spec.gang_size)
            .map(|(_, h)| h)
            .collect())
    }

    /// The workloads that `chosen` picks and every other member of their gangs, whatever host it is on, the least important ones first.
    ///
    /// A gang cannot run without one of its members, so they all make way together.
    fn with_their_gangs(&self, chosen: impl Fn(&ScheduledWorkload) -> bool) -> Vec<EntityId> {
        let gangs: BTreeSet<&[u8; 16]> = self
            .active
            .iter()
            .filter(|w| chosen(w))
            .filter_map(|w| self.gang_of.get(&w.entity_id))
            .collect();
        let in_those = |w: &ScheduledWorkload| {
            self.gang_of
                .get(&w.entity_id)
                .is_some_and(|gang| gangs.contains(gang))
        };
        let mut leaving: Vec<&ScheduledWorkload> = self
            .active
            .iter()
            .filter(|w| chosen(w) || in_those(w))
            .collect();
        leaving.sort_by_key(|w| std::cmp::Reverse(w.synchronicity));
        leaving.into_iter().map(|w| w.entity_id).collect()
    }

    /// Every workload that has to make way because its host takes no guest any more: the owner has taken the host back, or its key is revoked. The rest of its gang makes way with it.
    ///
    /// Work of the owner makes way too, because a workload does not record the principal that runs it.
    pub fn displaced(&self) -> Vec<EntityId> {
        self.with_their_gangs(|w| self.closed.contains(&w.host_id))
    }

    /// Select lowest-priority preemptable workloads on `host_id` to free at least `need_cpu`/`need_mem` there, with the rest of the gang of each.
    pub fn plan_preemption(
        &self,
        host_id: HostId,
        incoming_class: SynchronicityClass,
        need_cpu: u64,
        need_mem: u64,
    ) -> FabricResult<Vec<EntityId>> {
        let mut victims: Vec<&ScheduledWorkload> = self
            .active
            .iter()
            .filter(|w| w.host_id == host_id && w.synchronicity > incoming_class)
            .collect();
        // Preempt lowest importance (highest numeric SynchronicityClass) first.
        victims.sort_by_key(|a| std::cmp::Reverse(a.synchronicity));

        let mut reclaimed_cpu = 0u64;
        let mut reclaimed_mem = 0u64;
        let mut chosen = BTreeSet::new();
        for v in victims {
            chosen.insert(v.entity_id);
            reclaimed_cpu = reclaimed_cpu.saturating_add(v.cpu_millis);
            reclaimed_mem = reclaimed_mem.saturating_add(v.mem_bytes);
            if reclaimed_cpu >= need_cpu && reclaimed_mem >= need_mem {
                return Ok(self.with_their_gangs(|w| chosen.contains(&w.entity_id)));
            }
        }
        Err(FabricError::HeldNodeBound(
            "insufficient lower-synchronicity workloads to preempt".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(b: u8) -> HostId {
        HostId([b; 32])
    }

    fn entity(b: u8) -> EntityId {
        EntityId([b; 32])
    }

    fn profile(
        b: u8,
        site: &str,
        region: &str,
        runtimes: Vec<RuntimeId>,
        credit: i64,
    ) -> HostCapacityProfile {
        HostCapacityProfile {
            host_id: host(b),
            supported_runtimes: runtimes,
            arch: "x86_64".into(),
            cpu_abi_profile: "x86_64-v3".into(),
            silicon: None,
            region: region.into(),
            fault_domain: FaultDomainTuple {
                site: site.into(),
                host: format!("h-{b}"),
                rack_or_switch: Some("rack-1".into()),
                shared_domain_id: None,
                asn: Some(64512),
            },
            cpu_total_millis: 16_000,
            cpu_free_millis: 12_000,
            mem_total_bytes: 64 * 1024 * 1024 * 1024,
            mem_free_bytes: 32 * 1024 * 1024 * 1024,
            storage_pools: vec![StoragePoolHeadroom::standard(500 * 1024 * 1024 * 1024)],
            tier_ceiling_pct: 80,
            net_credit_balance: credit,
            max_debit: 1000,
            peer_link_tiers: BTreeMap::new(),
        }
    }

    fn storage_request(storage_use: StorageUse, storage_bytes: u64) -> WorkloadPlacementRequest {
        WorkloadPlacementRequest {
            entity_id: entity(1),
            tenant_id: "t1".into(),
            runtime_id: RuntimeId::new("core.kvm").unwrap(),
            synchronicity: SynchronicityClass::ElasticBatch,
            required_arch: "x86_64".into(),
            required_abi: "x86_64-v3".into(),
            cpu_millis: 100,
            mem_bytes: 1_000,
            storage_bytes,
            storage_use,
            residency_allow: Vec::new(),
            anti_affinity_sites: Vec::new(),
            preferred_peer: None,
            queued_since_boot: BootTime::from_millis(0),
        }
    }

    fn storage_host(b: u8, pools: &[(EnduranceClass, u64)]) -> HostCapacityProfile {
        let kvm = RuntimeId::new("core.kvm").unwrap();
        let mut host = profile(b, "site-a", "eu-west", vec![kvm], 0);
        host.storage_pools = pools
            .iter()
            .map(|&(endurance_class, free_bytes)| StoragePoolHeadroom {
                endurance_class,
                free_bytes,
            })
            .collect();
        host
    }

    const WRITE_HEAVY: [StorageUse; 4] = [
        StorageUse::HotStaging,
        StorageUse::WriteAheadLog,
        StorageUse::StandbyShadow,
        StorageUse::EphemeralSwap,
    ];

    #[test]
    fn write_averse_pool_rejects_write_heavy_data_and_takes_cold_chunks() {
        let now = BootTime::from_millis(0);
        let place = |host: HostCapacityProfile, storage_use| {
            let mut sched = FabricScheduler::new();
            sched.upsert_host(host);
            sched.place_workload(&storage_request(storage_use, 10), now)
        };
        for class in [
            EnduranceClass::EnterpriseHighDwpd,
            EnduranceClass::StandardReadIntensive,
            EnduranceClass::VolatileRam,
            EnduranceClass::WriteAverse,
        ] {
            for storage_use in WRITE_HEAVY {
                assert_eq!(
                    place(storage_host(1, &[(class, 1_000)]), storage_use).is_ok(),
                    class != EnduranceClass::WriteAverse,
                    "{storage_use:?} on {class:?}"
                );
            }
            assert!(place(storage_host(1, &[(class, 1_000)]), StorageUse::ColdChunks).is_ok());
        }
    }

    #[test]
    fn write_heavy_data_counts_only_the_free_space_of_pools_that_accept_it() {
        let now = BootTime::from_millis(0);
        let mut sched = FabricScheduler::new();
        // The write-averse pool is by far the larger one, and the two pools never add up.
        sched.upsert_host(storage_host(
            1,
            &[
                (EnduranceClass::WriteAverse, 1_000_000),
                (EnduranceClass::StandardReadIntensive, 100),
            ],
        ));
        let swap = |bytes| storage_request(StorageUse::EphemeralSwap, bytes);
        assert!(sched.place_workload(&swap(101), now).is_err());
        assert!(sched.place_workload(&swap(60), now).is_ok());
        assert!(sched.place_workload(&swap(60), now).is_err(), "the first claim used the room");
        assert!(sched.place_workload(&swap(40), now).is_ok());
        assert!(
            sched
                .place_workload(&storage_request(StorageUse::ColdChunks, 500_000), now)
                .is_ok()
        );
    }

    #[test]
    fn open_runtime_residency_anti_affinity_locality_gang_preempt_and_dedup() {
        let mut sched = FabricScheduler::new();
        let rt_kvm = RuntimeId::new("core.kvm").unwrap();
        let rt_ext = RuntimeId::new("ext.acme/gpu-worker").unwrap();

        let mut h1 = profile(1, "site-a", "eu-west", vec![rt_kvm.clone()], 0);
        h1.peer_link_tiers.insert(host(9), PairwiseLinkTier::WanDirect);

        let mut h2 = profile(2, "site-b", "eu-west", vec![rt_kvm.clone(), rt_ext.clone()], 0);
        h2.peer_link_tiers.insert(host(9), PairwiseLinkTier::ThunderboltUsb4);

        let h3 = profile(3, "site-b", "eu-west", vec![rt_kvm.clone(), rt_ext.clone()], -5000); // exceeds max_debit!
        let h4 = profile(4, "site-c", "us-east", vec![rt_ext.clone()], 0);

        sched.upsert_host(h1);
        sched.upsert_host(h2);
        sched.upsert_host(h3);
        sched.upsert_host(h4);

        // Placement of custom ext.acme/gpu-worker inside eu-west picks h2 (only valid + TB locality; h3 exceeds max_debit; h4 outside eu-west).
        let dec = sched
            .place_workload(
                &WorkloadPlacementRequest {
                    entity_id: entity(1),
                    tenant_id: "t1".into(),
                    runtime_id: rt_ext.clone(),
                    synchronicity: SynchronicityClass::RealTimeInteractive,
                    required_arch: "x86_64".into(),
                    required_abi: "x86_64-v3".into(),
                    cpu_millis: 2_000,
                    mem_bytes: 1_000_000,
                    storage_bytes: 10_000,
                    storage_use: StorageUse::HotStaging,
                    residency_allow: vec!["eu-west".into()],
                    anti_affinity_sites: vec!["site-a".into()],
                    preferred_peer: Some(host(9)),
                    queued_since_boot: BootTime::from_millis(100),
                },
                BootTime::from_millis(5_000),
            )
            .unwrap();
        assert_eq!(dec.host_id, host(2));
        assert_eq!(dec.link_tier, PairwiseLinkTier::ThunderboltUsb4);

        // Preemption chooses PreemptibleScrub before SynchronousRpc.
        sched.record_active(ScheduledWorkload {
            entity_id: entity(99),
            tenant_id: "bg".into(),
            host_id: host(1),
            runtime_id: rt_kvm,
            synchronicity: SynchronicityClass::PreemptibleScrub,
            cpu_millis: 4_000,
            mem_bytes: 4_000,
        });
        let victims = sched
            .plan_preemption(host(1), SynchronicityClass::RealTimeInteractive, 3_000, 1_000)
            .unwrap();
        assert_eq!(victims, vec![entity(99)]);

        // 4KB live migration dedup skips clean/identical pages.
        let p0 = [1u8; 4096];
        let p1 = [2u8; 4096];
        let mut known = BTreeSet::new();
        known.insert(Digest32(*blake3::hash(&p0).as_bytes()));
        let plan = LiveMigrationPlan::plan_4kb_dedup(&[&p0, &p1], &known);
        assert_eq!(plan.total_pages, 2);
        assert_eq!(plan.skipped_dedup_pages, 1);
        assert_eq!(plan.dirty_page_indices, vec![1]);
    }
}
