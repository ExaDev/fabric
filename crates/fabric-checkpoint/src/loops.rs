//! Tier A distributed repair & failover loops:
//! - Loop 1 (`CasRebalanceLoop`): degraded stripe repair within `residency_allow` + `C1` `"active-rolled"` GC
//! - Loop 2 (`WorkloadFailoverLoop`): `CLOCK_BOOTTIME` host-death fenced failover & `drain_host`

use std::collections::{BTreeMap, BTreeSet};

use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, HostId};
use fabric_schema::lease::{Digest32, FencingToken, LeaseRecord, RootRefRecord};
use fabric_traits::{FabricError, FabricResult};

/// Placement state of a replicated CAS stripe monitored by Loop 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeHealthRecord {
    pub stripe_id: [u8; 16],
    pub required_replicas: usize,
    pub healthy_holders: Vec<HostId>,
    pub residency_allow: Vec<String>,
}

/// Loop 1 rebalance target plan produced when a stripe drops below `k + m`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebalancePlan {
    pub stripe_id: [u8; 16],
    pub target_hosts: Vec<HostId>,
}

/// Tier A Loop 1 controller: CAS rebalance planning & `C1` `"active-rolled"` GC verification.
#[derive(Debug, Default)]
pub struct CasRebalanceLoop;

impl CasRebalanceLoop {
    /// Detect under-replicated stripes and assign replacement holders strictly inside `residency_allow`.
    pub fn plan_repairs(
        stripes: &[StripeHealthRecord],
        candidate_hosts: &[(HostId, String)],
    ) -> FabricResult<Vec<RebalancePlan>> {
        let mut plans = Vec::new();
        for s in stripes {
            if s.healthy_holders.len() >= s.required_replicas {
                continue;
            }
            let deficit = s.required_replicas.saturating_sub(s.healthy_holders.len());
            let mut chosen = Vec::new();
            for (h, region) in candidate_hosts {
                if s.healthy_holders.contains(h) {
                    continue;
                }
                if !s.residency_allow.is_empty() && !s.residency_allow.iter().any(|r| r == region) {
                    continue;
                }
                chosen.push(*h);
                if chosen.len() == deficit {
                    break;
                }
            }
            if chosen.len() < deficit {
                return Err(FabricError::Denied(format!(
                    "Loop 1 fail-closed: cannot repair stripe {:?} inside residency_allow {:?}",
                    s.stripe_id, s.residency_allow
                )));
            }
            plans.push(RebalancePlan {
                stripe_id: s.stripe_id,
                target_hosts: chosen,
            });
        }
        Ok(plans)
    }

    /// Loop 1 safe reclamation guard: enforces `RootRefRecord::can_reclaim_unreferenced_chunks(now_boot)`
    /// (`gc_epoch >= g_cleared + 2`, `barrier_cleared`, `amnesia_until_boot`) AND `C1` `"active-rolled"`.
    pub fn can_prune_storage_roll_epoch(
        root_ref: &RootRefRecord,
        now_boot: BootTime,
        old_roll_epoch: u64,
        candidate_digest: Digest32,
        live_roots: &BTreeSet<Digest32>,
    ) -> bool {
        !live_roots.contains(&candidate_digest)
            && root_ref.can_reclaim_unreferenced_chunks(now_boot)
            && root_ref.active_rolled_c1_signed
            && old_roll_epoch < root_ref.storage_roll_epoch
    }
}

/// Failover action emitted by Loop 2 when an owner host's `CLOCK_BOOTTIME` lease expires or drains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverTransition {
    pub entity_id: EntityId,
    pub old_host: HostId,
    pub new_host: HostId,
    pub new_fence: FencingToken,
}

/// Tier A Loop 2 controller: `CLOCK_BOOTTIME` host-death failover, fencing, and `drain_host`.
#[derive(Debug, Default)]
pub struct WorkloadFailoverLoop {
    /// Active entity leases indexed by `entity_id`.
    leases: BTreeMap<EntityId, LeaseRecord>,
    /// Minimum permitted fence per entity (Reject stale writers immediately).
    min_valid_fence: BTreeMap<EntityId, FencingToken>,
}

impl WorkloadFailoverLoop {
    pub fn register_lease(&mut self, entity_id: EntityId, lease: LeaseRecord) {
        self.min_valid_fence
            .entry(entity_id)
            .and_modify(|f| {
                if lease.fencing_token > *f {
                    *f = lease.fencing_token;
                }
            })
            .or_insert(lease.fencing_token);
        self.leases.insert(entity_id, lease);
    }

    /// Reject any write from a stale/fenced host after Loop 2 advances ownership fence.
    pub fn assert_fence_current(&self, entity_id: EntityId, incoming: FencingToken) -> FabricResult<()> {
        if let Some(&min_f) = self.min_valid_fence.get(&entity_id) {
            if incoming < min_f {
                return Err(FabricError::StaleFence {
                    have: min_f,
                    incoming,
                });
            }
        }
        Ok(())
    }

    /// Detect expired `CLOCK_BOOTTIME` leases and reassign cleanly via deterministic HRW.
    pub fn poll_failover(
        &mut self,
        now_boot: BootTime,
        healthy_candidates: &[HostId],
    ) -> FabricResult<Vec<FailoverTransition>> {
        let expired_ids: Vec<EntityId> = self
            .leases
            .iter()
            .filter(|(_, l)| !l.is_active_at(now_boot) || !healthy_candidates.contains(&l.owner_host_id))
            .map(|(eid, _)| *eid)
            .collect();

        let mut transitions = Vec::new();
        for eid in expired_ids {
            let trans = self.evacuate_entity(eid, now_boot, healthy_candidates)?;
            transitions.push(trans);
        }
        Ok(transitions)
    }

    /// Explicitly drain all workloads off `draining_host` onto healthy candidates while advancing fences.
    pub fn drain_host(
        &mut self,
        draining_host: HostId,
        now_boot: BootTime,
        healthy_candidates: &[HostId],
    ) -> FabricResult<Vec<FailoverTransition>> {
        let filtered: Vec<HostId> = healthy_candidates
            .iter()
            .copied()
            .filter(|h| *h != draining_host)
            .collect();
        let victims: Vec<EntityId> = self
            .leases
            .iter()
            .filter(|(_, l)| l.owner_host_id == draining_host)
            .map(|(eid, _)| *eid)
            .collect();

        let mut out = Vec::new();
        for eid in victims {
            out.push(self.evacuate_entity(eid, now_boot, &filtered)?);
        }
        Ok(out)
    }

    fn evacuate_entity(
        &mut self,
        entity_id: EntityId,
        now_boot: BootTime,
        candidates: &[HostId],
    ) -> FabricResult<FailoverTransition> {
        let lease = self
            .leases
            .get_mut(&entity_id)
            .ok_or_else(|| FabricError::NotFound("entity lease absent".into()))?;
        let old_host = lease.owner_host_id;
        let replacement = Self::select_hrw(entity_id, lease.fencing_token.seq, old_host, candidates)?;
        let next_fence = FencingToken::new(
            lease.fencing_token.persisted_gen.saturating_add(1),
            lease.fencing_token.seq.saturating_add(1),
        );
        lease.owner_host_id = replacement;
        lease.fencing_token = next_fence;
        lease.issued_at_boot = now_boot;
        lease.deadline_boot = BootTime::from_millis(now_boot.as_millis().saturating_add(lease.lease_ttl_ms));
        self.min_valid_fence.insert(entity_id, next_fence);

        Ok(FailoverTransition {
            entity_id,
            old_host,
            new_host: replacement,
            new_fence: next_fence,
        })
    }

    fn select_hrw(
        entity_id: EntityId,
        epoch: u64,
        exclude: HostId,
        candidates: &[HostId],
    ) -> FabricResult<HostId> {
        let mut best: Option<(u64, HostId)> = None;
        for &c in candidates {
            if c == exclude {
                continue;
            }
            let mut h = blake3::Hasher::new();
            h.update(b"fabric/loop2_failover_hrw/v1");
            h.update(&entity_id.0);
            h.update(&epoch.to_le_bytes());
            h.update(&c.0);
            let dig = h.finalize();
            let score = u64::from_le_bytes(dig.as_bytes()[0..8].try_into().unwrap_or([0; 8]));
            match best {
                None => best = Some((score, c)),
                Some((bs, bh)) if score > bs || (score == bs && c < bh) => best = Some((score, c)),
                _ => {}
            }
        }
        best.map(|(_, h)| h).ok_or_else(|| {
            FabricError::Denied("Loop 2 cannot find healthy replacement host for failover".into())
        })
    }
}
