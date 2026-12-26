//! The budget of an owner, the ceilings of a grant chain and the policy of a pool all limit what a host takes, whatever room it has.

mod support;

use std::collections::BTreeSet;

use SynchronicityClass::{ElasticBatch, GangBulkSynchronous, RealTimeInteractive};
use fabric_sched::admission::{
    CapacityGrant, Ceiling, ClassPolicy, Demand, PlacementScope, PoolPolicy, PoolSchedule,
    PoolWindow,
};
use fabric_sched::gang_lock::gang_arbiter;
use fabric_sched::{
    ArbiterClaim, FabricScheduler, GangPlacementSpec, StorageUse, SynchronicityClass,
    WorkloadPlacementRequest,
};
use fabric_schema::identity::{HostId, PoolPath};
use fabric_traits::{FabricError, FabricResult};
use support::{HOST_CPU, HOST_MEM, SITE, at, entity, host, runtime, scheduler};

const OUTER: [u8; 16] = [1; 16];
const LEFT: [u8; 16] = [2; 16];
const RIGHT: [u8; 16] = [3; 16];

fn cpu(cpu_millis: u64) -> Ceiling {
    Ceiling {
        cpu_millis: Some(cpu_millis),
        mem_bytes: None,
    }
}

fn grant(grant_id: [u8; 16], parent: Option<[u8; 16]>, ceiling: Ceiling) -> CapacityGrant {
    CapacityGrant {
        grant_id,
        parent,
        ceiling,
    }
}

fn under(grant: [u8; 16]) -> PlacementScope {
    PlacementScope {
        grant: Some(grant),
        quorum_time_ms: None,
    }
}

fn at_time(quorum_time_ms: u64) -> PlacementScope {
    PlacementScope {
        grant: None,
        quorum_time_ms: Some(quorum_time_ms),
    }
}

/// Place entity `id` in `class`, and return its host, or `None` when no host may take it.
fn place(
    sched: &mut FabricScheduler,
    id: u8,
    class: SynchronicityClass,
    demand: Demand,
    scope: &PlacementScope,
) -> Option<HostId> {
    let request = WorkloadPlacementRequest {
        entity_id: entity(id),
        tenant_id: format!("tenant-{id}"),
        runtime_id: runtime(),
        synchronicity: class,
        required_arch: "x86_64".into(),
        required_abi: "x86_64-v3".into(),
        cpu_millis: demand.cpu_millis,
        mem_bytes: demand.mem_bytes,
        storage_bytes: 0,
        storage_use: StorageUse::ColdChunks,
        residency_allow: vec![],
        anti_affinity_sites: vec![],
        preferred_peer: None,
        queued_since_boot: at(0),
    };
    match sched.place_workload_in(&request, scope, at(0)) {
        Ok(decision) => Some(decision.host_id),
        Err(FabricError::Denied(_)) => None,
        Err(other) => panic!("unexpected failure: {other}"),
    }
}

fn takes(cpu_millis: u64) -> Demand {
    Demand {
        cpu_millis,
        mem_bytes: 1,
    }
}

fn reserve_gang(
    sched: &mut FabricScheduler,
    member_cpu: u64,
    scope: &PlacementScope,
) -> FabricResult<()> {
    let spec = GangPlacementSpec {
        gang_id: [9; 16],
        site_id: SITE.into(),
        runtime_id: runtime(),
        per_member_cpu: member_cpu,
        per_member_mem: 1,
        gang_size: 1,
        residency_allow: vec![],
    };
    let claim = ArbiterClaim {
        arbiter: gang_arbiter(SITE, 1, [host(1)]).unwrap(),
        arbiter_epoch: 1,
        reservation_ttl_ms: 1_000,
    };
    sched.reserve_gang(&spec, &claim, scope, at(0)).map(drop)
}

#[test]
fn guests_of_every_grant_share_the_budget_of_the_owner() {
    let mut sched = scheduler([1]);
    sched.set_owner_budget(host(1), cpu(3_000));
    sched.add_grant(grant(LEFT, None, cpu(2_000))).unwrap();
    sched.add_grant(grant(RIGHT, None, cpu(2_000))).unwrap();

    assert!(place(&mut sched, 1, ElasticBatch, takes(2_000), &under(LEFT)).is_some());
    // The second grant has 2000 of its own, but the owner has only 1000 left to give.
    assert!(place(&mut sched, 2, ElasticBatch, takes(1_001), &under(RIGHT)).is_none());
    assert!(place(&mut sched, 3, ElasticBatch, takes(1_000), &under(RIGHT)).is_some());
}

#[test]
fn an_owner_can_limit_memory_alone() {
    let mut sched = scheduler([1]);
    sched.set_owner_budget(
        host(1),
        Ceiling {
            cpu_millis: None,
            mem_bytes: Some(100),
        },
    );
    let demand = |mem_bytes| Demand {
        cpu_millis: HOST_CPU,
        mem_bytes,
    };
    assert!(
        place(
            &mut sched,
            1,
            ElasticBatch,
            demand(101),
            &PlacementScope::default()
        )
        .is_none()
    );
    assert!(
        place(
            &mut sched,
            2,
            ElasticBatch,
            demand(100),
            &PlacementScope::default()
        )
        .is_some()
    );
}

#[test]
fn grants_passed_on_from_one_grant_share_its_ceiling() {
    let mut sched = scheduler([1]);
    sched.add_grant(grant(OUTER, None, cpu(3_000))).unwrap();
    sched
        .add_grant(grant(LEFT, Some(OUTER), cpu(2_000)))
        .unwrap();
    sched
        .add_grant(grant(RIGHT, Some(OUTER), cpu(HOST_CPU)))
        .unwrap();

    // The narrower ceiling of the grant itself binds,
    assert!(place(&mut sched, 1, ElasticBatch, takes(2_001), &under(LEFT)).is_none());
    assert!(place(&mut sched, 2, ElasticBatch, takes(2_000), &under(LEFT)).is_some());
    // and so does what the sibling has left of the outer one.
    assert!(place(&mut sched, 3, ElasticBatch, takes(1_001), &under(RIGHT)).is_none());
    assert!(place(&mut sched, 4, ElasticBatch, takes(1_000), &under(RIGHT)).is_some());
    // A workload that exercises neither is not held to them.
    assert!(
        place(
            &mut sched,
            5,
            ElasticBatch,
            takes(1_001),
            &PlacementScope::default()
        )
        .is_some()
    );
}

#[test]
fn a_gang_lock_counts_against_the_ceilings() {
    let mut sched = scheduler([1]);
    sched.add_grant(grant(LEFT, None, cpu(2_000))).unwrap();
    assert!(matches!(
        reserve_gang(&mut sched, 2_001, &under(LEFT)),
        Err(FabricError::Denied(_))
    ));
    reserve_gang(&mut sched, 1_500, &under(LEFT)).unwrap();
    assert!(place(&mut sched, 1, ElasticBatch, takes(501), &under(LEFT)).is_none());
    assert!(place(&mut sched, 2, ElasticBatch, takes(500), &under(LEFT)).is_some());
}

#[test]
fn an_unknown_grant_gives_nothing() {
    let mut sched = scheduler([1]);
    assert!(place(&mut sched, 1, ElasticBatch, takes(1), &under(LEFT)).is_none());
    assert!(matches!(
        sched.add_grant(grant(LEFT, Some(OUTER), cpu(1))),
        Err(FabricError::NotFound(_))
    ));
}

#[test]
fn a_recorded_grant_cannot_be_widened() {
    let mut sched = scheduler([1]);
    sched.add_grant(grant(LEFT, None, cpu(1))).unwrap();
    sched.add_grant(grant(LEFT, None, cpu(1))).unwrap();
    assert!(matches!(
        sched.add_grant(grant(LEFT, None, cpu(2))),
        Err(FabricError::AlreadyExists(_))
    ));
}

const NIGHT_START: u64 = 600;
const DAY: u64 = 1_000;

/// Interactive work is guaranteed 5000 by day; batch may take no more than 1000 by day and all of it by night.
fn day_and_night(pool: &str) -> PoolSchedule {
    let interactive = ClassPolicy {
        guaranteed: takes(5_000),
        ..ClassPolicy::default()
    };
    let batch = ClassPolicy {
        ceiling: cpu(1_000),
        ..ClassPolicy::default()
    };
    PoolSchedule {
        pool: PoolPath(pool.into()),
        period_ms: DAY,
        windows: vec![PoolWindow {
            start_ms: NIGHT_START,
            end_ms: DAY,
            policy: PoolPolicy::new(),
        }],
        otherwise: PoolPolicy::from([(RealTimeInteractive, interactive), (ElasticBatch, batch)]),
    }
}

fn enrolled(pool: &str, schedule: PoolSchedule) -> FabricScheduler {
    let mut sched = scheduler([1]);
    sched.set_host_pools(host(1), BTreeSet::from([PoolPath(pool.into())]));
    sched.set_pool_schedule(schedule).unwrap();
    sched
}

#[test]
fn the_ceiling_of_a_class_follows_the_time_of_the_quorum() {
    for (quorum_time_ms, admitted) in [
        (0, false),
        (NIGHT_START - 1, false),
        (NIGHT_START, true),
        (DAY - 1, true),
        (DAY, false),
        (7 * DAY + NIGHT_START, true),
    ] {
        let mut sched = enrolled("pool/org/lab", day_and_night("pool/org/lab"));
        let host = place(
            &mut sched,
            1,
            ElasticBatch,
            takes(1_001),
            &at_time(quorum_time_ms),
        );
        assert_eq!(host.is_some(), admitted, "at {quorum_time_ms}");
    }
}

#[test]
fn a_host_with_a_schedule_takes_nothing_without_the_time_of_the_quorum() {
    let mut sched = enrolled("pool/org/lab", day_and_night("pool/org/lab"));
    let unknown = PlacementScope::default();
    assert!(place(&mut sched, 1, RealTimeInteractive, takes(1), &unknown).is_none());
    assert!(place(&mut sched, 2, RealTimeInteractive, takes(1), &at_time(0)).is_some());
}

#[test]
fn other_classes_leave_the_guaranteed_room_of_a_class() {
    let free = HOST_CPU - 5_000;
    let mut sched = enrolled("pool/org/lab", day_and_night("pool/org/lab"));
    let day = at_time(0);
    assert!(matches!(
        reserve_gang(&mut sched, free + 1, &day),
        Err(FabricError::Denied(_))
    ));
    // What the guaranteed class uses comes out of its guarantee, not on top of it.
    assert!(place(&mut sched, 1, RealTimeInteractive, takes(4_000), &day).is_some());
    assert!(place(&mut sched, 2, GangBulkSynchronous, takes(free + 1), &day).is_none());
    assert!(place(&mut sched, 3, GangBulkSynchronous, takes(free), &day).is_some());
    assert!(place(&mut sched, 4, RealTimeInteractive, takes(1_000), &day).is_some());
}

#[test]
fn a_schedule_covers_the_pools_below_its_own() {
    for (pool, covered) in [
        ("pool/org", true),
        ("pool/org/lab", true),
        ("pool/org/lab/gpu", true),
        ("pool/org/la", false),
        ("pool/org/lab/gpu/a", false),
    ] {
        let mut sched = enrolled("pool/org/lab/gpu", day_and_night(pool));
        let host = place(&mut sched, 1, ElasticBatch, takes(1_001), &at_time(0));
        assert_eq!(host.is_none(), covered, "the schedule of {pool}");
    }
}

#[test]
fn a_heavier_class_prefers_the_pool_that_favours_it() {
    let demand = Demand {
        cpu_millis: 1_000,
        mem_bytes: HOST_MEM / 8,
    };
    for favoured in [1, 2] {
        let mut sched = scheduler([1, 2]);
        let policy = ClassPolicy {
            weight_pct: 200,
            ..ClassPolicy::default()
        };
        sched.set_host_pools(host(favoured), BTreeSet::from([PoolPath("pool/batch".into())]));
        sched
            .set_pool_schedule(PoolSchedule {
                pool: PoolPath("pool/batch".into()),
                period_ms: DAY,
                windows: vec![],
                otherwise: PoolPolicy::from([(ElasticBatch, policy)]),
            })
            .unwrap();
        assert_eq!(
            place(&mut sched, 1, ElasticBatch, demand, &at_time(0)),
            Some(host(favoured))
        );
    }
}

#[test]
fn a_schedule_that_has_no_single_answer_is_refused() {
    let window = |start_ms, end_ms| PoolWindow {
        start_ms,
        end_ms,
        policy: PoolPolicy::new(),
    };
    let schedule = |windows| PoolSchedule {
        windows,
        ..day_and_night("pool/org")
    };
    let weightless = ClassPolicy {
        weight_pct: 0,
        ..ClassPolicy::default()
    };
    for (refused, reason) in [
        (day_and_night("org"), "not the path of a pool"),
        (
            PoolSchedule {
                period_ms: 0,
                windows: vec![],
                ..day_and_night("pool/org")
            },
            "no period",
        ),
        (schedule(vec![window(5, 5)]), "empty window"),
        (schedule(vec![window(0, DAY + 1)]), "window past the period"),
        (schedule(vec![window(10, 20), window(0, 11)]), "overlap"),
        (
            PoolSchedule {
                otherwise: PoolPolicy::from([(ElasticBatch, weightless)]),
                ..day_and_night("pool/org")
            },
            "no weight",
        ),
    ] {
        let mut sched = scheduler([1]);
        assert!(
            matches!(
                sched.set_pool_schedule(refused),
                Err(FabricError::InvalidState(_))
            ),
            "{reason}"
        );
    }
    scheduler([1])
        .set_pool_schedule(schedule(vec![window(10, 20), window(0, 10)]))
        .unwrap();
}
