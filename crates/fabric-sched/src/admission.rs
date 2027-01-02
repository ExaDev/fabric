//! What a host may give to guests: the budget of its owner, the ceilings of the grants that a request exercises, and the policy that a pool has at the time (Architecture Section 6.6).
//!
//! Every limit is for one host, and all of them bind at once. These are limits on CPU and memory. The storage that a workload takes is limited by the free space of its storage pool alone, and the kernel of the host enforces the weights, I/O and network limits of a budget.

use std::collections::BTreeMap;

use fabric_schema::identity::PoolPath;
use fabric_traits::{FabricError, FabricResult};

use crate::SynchronicityClass;
use crate::silicon_gate::MovingGuest;

/// Identifies one delegation of capacity.
pub type GrantId = [u8; 16];

/// CPU and memory that a workload takes, or that is kept for one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Demand {
    pub cpu_millis: u64,
    pub mem_bytes: u64,
}

impl Demand {
    pub(crate) const fn plus(self, other: Self) -> Self {
        Self {
            cpu_millis: self.cpu_millis.saturating_add(other.cpu_millis),
            mem_bytes: self.mem_bytes.saturating_add(other.mem_bytes),
        }
    }

    /// What is left of this demand once `other` is served.
    pub(crate) const fn minus(self, other: Self) -> Self {
        Self {
            cpu_millis: self.cpu_millis.saturating_sub(other.cpu_millis),
            mem_bytes: self.mem_bytes.saturating_sub(other.mem_bytes),
        }
    }

    pub(crate) const fn fits(self, room: Self) -> bool {
        self.cpu_millis <= room.cpu_millis && self.mem_bytes <= room.mem_bytes
    }
}

/// Upper limit on the demand of one host. A dimension without a value has none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ceiling {
    pub cpu_millis: Option<u64>,
    pub mem_bytes: Option<u64>,
}

impl Ceiling {
    pub(crate) fn admits(self, demand: Demand) -> bool {
        self.cpu_millis
            .is_none_or(|limit| demand.cpu_millis <= limit)
            && self.mem_bytes.is_none_or(|limit| demand.mem_bytes <= limit)
    }
}

/// Capacity that a principal lends, or passes on from a grant that it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityGrant {
    pub grant_id: GrantId,
    /// The grant that this one was delegated from. Its ceiling binds as well, and so do those above it.
    pub parent: Option<GrantId>,
    /// Limit for all workloads together that exercise this grant or one delegated from it, on each host.
    pub ceiling: Ceiling,
}

/// The grants that requests can exercise.
#[derive(Debug, Clone, Default)]
pub(crate) struct GrantTable {
    grants: BTreeMap<GrantId, CapacityGrant>,
}

impl GrantTable {
    /// Record a grant whose parent is recorded. A recorded grant never changes, so the chains have no cycle.
    pub(crate) fn insert(&mut self, grant: CapacityGrant) -> FabricResult<()> {
        if let Some(recorded) = self.grants.get(&grant.grant_id) {
            return if *recorded == grant {
                Ok(())
            } else {
                Err(FabricError::AlreadyExists(
                    "another grant has this id".into(),
                ))
            };
        }
        if let Some(parent) = grant.parent {
            if !self.grants.contains_key(&parent) {
                return Err(FabricError::NotFound(
                    "the parent of the grant is not recorded".into(),
                ));
            }
        }
        self.grants.insert(grant.grant_id, grant);
        Ok(())
    }

    /// `grant_id` and the grants above it. Fails with `Denied` for a grant that is not recorded.
    pub(crate) fn chain(&self, grant_id: GrantId) -> FabricResult<Vec<&CapacityGrant>> {
        let mut chain = Vec::new();
        let mut next = Some(grant_id);
        while let Some(id) = next {
            let grant = self.grants.get(&id).ok_or_else(|| {
                FabricError::Denied("the request exercises an unknown grant".into())
            })?;
            next = grant.parent;
            chain.push(grant);
        }
        Ok(chain)
    }

    /// Whether `grant_id` is `ancestor` or was delegated from it.
    pub(crate) fn descends(&self, grant_id: GrantId, ancestor: GrantId) -> bool {
        self.chain(grant_id)
            .is_ok_and(|chain| chain.iter().any(|grant| grant.grant_id == ancestor))
    }
}

/// How a pool treats the workloads of one class on each of its hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassPolicy {
    /// Weight of the class when hosts are compared by fair share. A host where the class has twice the weight counts as half as loaded.
    pub weight_pct: u32,
    /// Room that the other classes leave for this one.
    pub guaranteed: Demand,
    /// Limit for all workloads of the class together.
    pub ceiling: Ceiling,
}

impl Default for ClassPolicy {
    fn default() -> Self {
        Self {
            weight_pct: 100,
            guaranteed: Demand::default(),
            ceiling: Ceiling::default(),
        }
    }
}

/// Policy of a pool, with [`ClassPolicy::default`] for a class that it does not name.
pub type PoolPolicy = BTreeMap<SynchronicityClass, ClassPolicy>;

/// A part of each period, from `start_ms` up to `end_ms`, in which `policy` is in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolWindow {
    pub start_ms: u64,
    pub end_ms: u64,
    pub policy: PoolPolicy,
}

/// The policies of one pool over a repeating period, such as a day.
///
/// The time comes from the control quorum, so every scheduler finds the same policy for a pool. A host belongs to the pools it is enrolled in and to every pool above those: a host in `pool/org/lab` follows the schedule of `pool/org` too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSchedule {
    pub pool: PoolPath,
    pub period_ms: u64,
    pub windows: Vec<PoolWindow>,
    /// Policy outside of every window.
    pub otherwise: PoolPolicy,
}

impl PoolSchedule {
    /// Fails with `InvalidState` for a pool that [`PoolPath::validate`] refuses, a period of zero, a window that is empty or leaves the period, two windows that overlap, or a class without weight.
    pub fn validate(&self) -> FabricResult<()> {
        let invalid = |reason: &str| {
            Err(FabricError::InvalidState(format!(
                "schedule of pool '{}': {reason}",
                self.pool.0
            )))
        };
        if self.pool.validate().is_err() {
            return invalid("the path of the pool is not valid");
        }
        if self.period_ms == 0 {
            return invalid("the period is zero");
        }
        if self
            .windows
            .iter()
            .any(|w| w.start_ms >= w.end_ms || w.end_ms > self.period_ms)
        {
            return invalid("a window is empty or leaves the period");
        }
        let mut order: Vec<_> = self
            .windows
            .iter()
            .map(|w| (w.start_ms, w.end_ms))
            .collect();
        order.sort_unstable();
        if order.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return invalid("two windows overlap");
        }
        let mut policies = self
            .windows
            .iter()
            .map(|w| &w.policy)
            .chain([&self.otherwise]);
        if policies.any(|policy| policy.values().any(|class| class.weight_pct == 0)) {
            return invalid("a class has no weight");
        }
        Ok(())
    }

    /// The policy in force at `quorum_time_ms`.
    pub fn policy_at(&self, quorum_time_ms: u64) -> &PoolPolicy {
        let at = quorum_time_ms % self.period_ms;
        self.windows
            .iter()
            .find(|w| (w.start_ms..w.end_ms).contains(&at))
            .map_or(&self.otherwise, |w| &w.policy)
    }
}

/// The authority and the time that a request is placed under.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlacementScope {
    /// The grant that the request exercises, absent for one that uses none.
    pub grant: Option<GrantId>,
    /// Time that the control quorum has agreed on. A host with a pool schedule takes nothing without it.
    pub quorum_time_ms: Option<u64>,
    /// Set for a guest that goes on running elsewhere, and absent for one that boots there.
    pub moving: Option<MovingGuest>,
}
