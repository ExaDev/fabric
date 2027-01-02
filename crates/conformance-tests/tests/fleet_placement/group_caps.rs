//! A machine in several overlapping groups gives no more than each limit on it allows: the budget of its owner, every grant of the exercised chain, and the schedule of every group that it is in or below.

use fabric_sched::FabricScheduler;
use fabric_sched::SynchronicityClass::{ElasticBatch, RealTimeInteractive};
use fabric_sched::admission::{CapacityGrant, Ceiling, ClassPolicy, PlacementScope, PoolPolicy, PoolSchedule, PoolWindow};
use fabric_schema::identity::PoolPath;

use crate::support::{ALICE, Records, START, refused, scheduler, workload};

const ORG: &str = "pool/org";
/// Two groups that overlap in the machine, neither of which contains the other.
const TRAINING: &str = "pool/org/training";
const NIGHTLY: &str = "pool/org/ci/nightly";

const OUTER: [u8; 16] = [1; 16];
const INNER: [u8; 16] = [2; 16];
const SIBLING: [u8; 16] = [3; 16];

const NARROW: u64 = 1_500;
const WIDE: u64 = 6_000;

/// Which of two dimensions a ceiling is for.
#[derive(Debug, Clone, Copy)]
enum Dimension {
    Cpu,
    Memory,
}

impl Dimension {
    fn ceiling(self, limit: u64) -> Ceiling {
        match self {
            Self::Cpu => Ceiling { cpu_millis: Some(limit), mem_bytes: None },
            Self::Memory => Ceiling { cpu_millis: None, mem_bytes: Some(limit) },
        }
    }
}

fn batch(ceiling: Ceiling) -> PoolPolicy {
    PoolPolicy::from([(ElasticBatch, ClassPolicy { ceiling, ..ClassPolicy::default() })])
}

fn always(pool: &str, ceiling: Ceiling) -> PoolSchedule {
    PoolSchedule { pool: PoolPath(pool.into()), period_ms: 1, windows: vec![], otherwise: batch(ceiling) }
}

fn grant(grant_id: [u8; 16], parent: Option<[u8; 16]>, ceiling: Ceiling) -> CapacityGrant {
    CapacityGrant { grant_id, parent, ceiling }
}

fn under(grant: [u8; 16], quorum_time_ms: u64) -> PlacementScope {
    PlacementScope { grant: Some(grant), quorum_time_ms: Some(quorum_time_ms), ..PlacementScope::default() }
}

/// Machine 1 of Alice in both groups, with `budget`.
fn in_both_groups(budget: Ceiling) -> FabricScheduler {
    let mut records = Records::owned_by_alice(&[1]);
    records.set_budget(1, ALICE, budget.cpu_millis, budget.mem_bytes).unwrap();
    records.set_pools(1, ALICE, &[TRAINING, NIGHTLY]).unwrap();
    let mut sched = scheduler(&[1]);
    records.publish(&mut sched);
    sched
}

#[test]
fn the_narrowest_of_all_limits_binds_whichever_it_is() {
    const LIMITS: [&str; 6] = ["the budget", "the outer grant", "the exercised grant", ORG, TRAINING, NIGHTLY];
    for dimension in [Dimension::Cpu, Dimension::Memory] {
        for narrow in LIMITS {
            let limit = |name| dimension.ceiling(if name == narrow { NARROW } else { WIDE });
            let mut sched = in_both_groups(limit("the budget"));
            sched.add_grant(grant(OUTER, None, limit("the outer grant"))).unwrap();
            sched.add_grant(grant(INNER, Some(OUTER), limit("the exercised grant"))).unwrap();
            for pool in [ORG, TRAINING, NIGHTLY] {
                sched.set_pool_schedule(always(pool, limit(pool))).unwrap();
            }
            let takes = |amount| match dimension {
                Dimension::Cpu => workload(1, 1, ElasticBatch, amount, 1),
                Dimension::Memory => workload(1, 1, ElasticBatch, 1, amount),
            };
            let scope = under(INNER, 0);
            refused(sched.check(&takes(NARROW + 1), &scope, START));
            assert_eq!(sched.check(&takes(NARROW), &scope, START), Ok(()), "{dimension:?}: {narrow}");
        }
    }
}

#[test]
fn work_under_different_grants_adds_up_in_a_group_and_in_the_budget() {
    let cpu = |limit| Dimension::Cpu.ceiling(limit);
    let mut sched = in_both_groups(cpu(3_000));
    sched.set_pool_schedule(always(TRAINING, cpu(WIDE))).unwrap();
    sched.set_pool_schedule(always(NIGHTLY, cpu(2_000))).unwrap();
    for id in [INNER, SIBLING] {
        sched.add_grant(grant(id, None, cpu(WIDE))).unwrap();
    }
    let (first, second) = (under(INNER, 0), under(SIBLING, 0));

    sched.admit(workload(1, 1, ElasticBatch, 1_200, 1), &first, START).unwrap();
    // Each grant has room, and the group has 800 left for its batch work.
    refused(sched.admit(workload(2, 1, ElasticBatch, 801, 1), &second, START));
    sched.admit(workload(2, 1, ElasticBatch, 800, 1), &second, START).unwrap();
    // The groups do not limit interactive work, and the owner has 1000 left.
    refused(sched.admit(workload(3, 1, RealTimeInteractive, 1_001, 1), &first, START));
    sched.admit(workload(3, 1, RealTimeInteractive, 1_000, 1), &first, START).unwrap();
    refused(sched.admit(workload(4, 1, RealTimeInteractive, 1, 1), &second, START));
}

#[test]
fn the_windows_of_overlapping_groups_bind_together() {
    const DAY: u64 = 1_000;
    const NIGHT_STARTS: u64 = 600;
    let cpu = |limit| Dimension::Cpu.ceiling(limit);
    let schedule = |pool: &str, by_day, by_night| PoolSchedule {
        pool: PoolPath(pool.into()),
        period_ms: DAY,
        windows: vec![PoolWindow { start_ms: NIGHT_STARTS, end_ms: DAY, policy: batch(cpu(by_night)) }],
        otherwise: batch(cpu(by_day)),
    };
    let mut sched = in_both_groups(cpu(WIDE));
    sched.add_grant(grant(INNER, None, cpu(WIDE))).unwrap();
    sched.set_pool_schedule(schedule(TRAINING, 1_000, 5_000)).unwrap();
    sched.set_pool_schedule(schedule(NIGHTLY, 4_000, 2_000)).unwrap();
    for (quorum_time_ms, limit) in [(0, 1_000), (NIGHT_STARTS - 1, 1_000), (NIGHT_STARTS, 2_000), (DAY - 1, 2_000), (DAY, 1_000)] {
        let scope = under(INNER, quorum_time_ms);
        refused(sched.check(&workload(1, 1, ElasticBatch, limit + 1, 1), &scope, START));
        assert_eq!(sched.check(&workload(1, 1, ElasticBatch, limit, 1), &scope, START), Ok(()), "at {quorum_time_ms}");
    }
}
