//! The budget of an owner, the ceilings of a grant chain and the policy of a pool all limit what a host takes, whatever room it has.

mod support;

use std::collections::BTreeMap;

use SynchronicityClass::{ElasticBatch, GangBulkSynchronous, RealTimeInteractive};
use fabric_control::ControlQuorum;
use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_sched::admission::{
    CapacityGrant, Ceiling, ClassPolicy, Demand, PlacementScope, PoolPolicy, PoolSchedule,
    PoolWindow,
};
use fabric_sched::gang_lock::gang_arbiter;
use fabric_sched::silicon_gate::MovingGuest;
use fabric_sched::{
    ArbiterClaim, FabricScheduler, GangPlacementSpec, GangReservation, ScheduledWorkload, StorageUse,
    SynchronicityClass, WorkloadPlacementRequest,
};
use fabric_schema::identity::{HostId, MachineOwnership, PoolPath, PrincipalId};
use fabric_schema::ownership::{
    MachineBudget, MachineEnrolmentProof, MachineOwnershipCertificate, MachinePools,
    MachineRevocation, PrincipalAuthority, PrincipalKeyset, statement_digest,
};
use fabric_schema::cpu_abi::GuestOrigin;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{AttestationProfile, GuestIntegrationLevel, VcpuElasticityMode};
use fabric_traits::{FabricError, FabricResult};
use support::{HOST_CPU, HOST_MEM, SITE, at, entity, host, key, runtime, scheduler};

const OUTER: [u8; 16] = [1; 16];
const LEFT: [u8; 16] = [2; 16];
const RIGHT: [u8; 16] = [3; 16];

/// Device key of the principal that owns every host.
const OWNER: u8 = 10;
/// Device key of a principal that owns no host.
const STRANGER: u8 = 20;

/// The machines of one owner, as the control quorum records them.
struct Machines {
    quorum: ControlQuorum,
    registry: MachineOwnershipRegistry,
}

impl Machines {
    fn new(hosts: impl IntoIterator<Item = u8> + Clone) -> Self {
        let trusted = hosts
            .clone()
            .into_iter()
            .map(|byte| (host(byte), key(byte).verifying_key()))
            .collect::<BTreeMap<_, _>>();
        let mut machines = Self {
            quorum: ControlQuorum::new(host(OWNER), vec![host(OWNER)], trusted),
            registry: MachineOwnershipRegistry::default(),
        };
        for (name, device) in [("owner", OWNER), ("stranger", STRANGER)] {
            let keyset = PrincipalKeyset {
                principal: PrincipalId(name.into()),
                keyset_epoch: 1,
                authority: PrincipalAuthority::User {
                    device_keys: vec![host(device)],
                },
            };
            machines
                .quorum
                .register_principal(&mut machines.registry, keyset)
                .unwrap();
        }
        for byte in hosts {
            machines.enrol(byte).unwrap();
        }
        machines
    }

    fn enrol(&mut self, byte: u8) -> FabricResult<MachineOwnership> {
        self.enrol_for("owner", OWNER, byte)
    }

    /// Enrol host `byte` for the principal `name`, which has the key `device`.
    fn enrol_for(&mut self, name: &str, device: u8, byte: u8) -> FabricResult<MachineOwnership> {
        let owner_principal = PrincipalId(name.into());
        let proof = MachineEnrolmentProof {
            host_id: host(byte),
            owner_principal: owner_principal.clone(),
            challenge: self.quorum.issue_enrolment_challenge(host(byte))?,
        }
        .sign(&key(byte))?;
        let certificate = MachineOwnershipCertificate {
            host_id: host(byte),
            owner_principal,
            ownership_epoch: MachineOwnership::DAY0_EPOCH,
            follows: statement_digest(&proof.payload),
            signer_keyset_epoch: 1,
        }
        .sign(&[&key(device)])?;
        self.quorum
            .enrol_machine(&mut self.registry, &proof, certificate)
    }

    fn present(&self, byte: u8) -> Digest32 {
        statement_digest(&self.registry.certificate(&host(byte)).unwrap().payload)
    }

    /// Set the budget of host `byte` with a statement that `device` signs.
    fn set_budget(
        &mut self,
        byte: u8,
        device: u8,
        ceiling: Ceiling,
        owner_preempt: bool,
    ) -> FabricResult<()> {
        let last = self
            .registry
            .budgets()
            .find(|budget| budget.host_id == host(byte));
        let budget = MachineBudget {
            host_id: host(byte),
            follows: self.present(byte),
            revision: last.map_or(1, |last| last.revision + 1),
            cpu_millis: ceiling.cpu_millis,
            mem_bytes: ceiling.mem_bytes,
            owner_preempt,
            signer_keyset_epoch: 1,
        }
        .sign(&[&key(device)])?;
        self.quorum
            .set_machine_budget(&mut self.registry, budget, &[], 0)
    }

    fn enrol_in(&mut self, byte: u8, pool: &str) {
        let pools = MachinePools {
            host_id: host(byte),
            follows: self.present(byte),
            revision: 1,
            pools: vec![PoolPath(pool.into())],
            signer_keyset_epoch: 1,
        }
        .sign(&[&key(OWNER)])
        .unwrap();
        self.quorum
            .set_machine_pools(&mut self.registry, pools, &[], 0)
            .unwrap();
    }

    fn revoke(&mut self, byte: u8) {
        let revocation = MachineRevocation {
            host_id: host(byte),
            follows: self.present(byte),
            signer_keyset_epoch: 1,
        }
        .sign(&[&key(OWNER)])
        .unwrap();
        self.quorum
            .revoke_machine(&mut self.registry, revocation, &[], 0)
            .unwrap();
    }
}

/// Limits nothing.
const OPEN: Ceiling = Ceiling {
    cpu_millis: None,
    mem_bytes: None,
};

/// A scheduler with host 1, whose owner has set `budget`.
fn budgeted(budget: Ceiling) -> FabricScheduler {
    let mut machines = Machines::new([1]);
    machines.set_budget(1, OWNER, budget, false).unwrap();
    let mut sched = scheduler([1]);
    sched.follow_owners(&machines.registry);
    sched
}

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
        ..PlacementScope::default()
    }
}

fn at_time(quorum_time_ms: u64) -> PlacementScope {
    PlacementScope {
        quorum_time_ms: Some(quorum_time_ms),
        ..PlacementScope::default()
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
    match sched.place_workload_in(&request(id, class, demand), scope, at(0)) {
        Ok(decision) => Some(decision.host_id),
        Err(FabricError::Denied(_)) => None,
        Err(other) => panic!("unexpected failure: {other}"),
    }
}

/// Entity `id` in `class`, as a request that any host has the runtime for.
fn request(id: u8, class: SynchronicityClass, demand: Demand) -> WorkloadPlacementRequest {
    WorkloadPlacementRequest {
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
    }
}

fn takes(cpu_millis: u64) -> Demand {
    Demand {
        cpu_millis,
        mem_bytes: 1,
    }
}

/// Reserve a gang of `gang_size` members on `hosts`, which are all that the site has.
fn reserve_gang(
    sched: &mut FabricScheduler,
    hosts: &[u8],
    gang_size: usize,
    member_cpu: u64,
    scope: &PlacementScope,
) -> FabricResult<GangReservation> {
    let spec = GangPlacementSpec {
        gang_id: [9; 16],
        site_id: SITE.into(),
        runtime_id: runtime(),
        per_member_cpu: member_cpu,
        per_member_mem: 1,
        gang_size,
        residency_allow: vec![],
    };
    let claim = ArbiterClaim {
        arbiter: gang_arbiter(SITE, 1, hosts.iter().map(|byte| host(*byte))).unwrap(),
        arbiter_epoch: 1,
        reservation_ttl_ms: 1_000,
    };
    sched.reserve_gang(&spec, &claim, scope, at(0))
}

#[test]
fn guests_of_every_grant_share_the_budget_of_the_owner() {
    let mut sched = budgeted(cpu(3_000));
    sched.add_grant(grant(LEFT, None, cpu(2_000))).unwrap();
    sched.add_grant(grant(RIGHT, None, cpu(2_000))).unwrap();

    assert!(place(&mut sched, 1, ElasticBatch, takes(2_000), &under(LEFT)).is_some());
    // The second grant has 2000 of its own, but the owner has only 1000 left to give.
    assert!(place(&mut sched, 2, ElasticBatch, takes(1_001), &under(RIGHT)).is_none());
    assert!(place(&mut sched, 3, ElasticBatch, takes(1_000), &under(RIGHT)).is_some());
}

#[test]
fn an_owner_can_limit_memory_alone() {
    let mut sched = budgeted(Ceiling {
        cpu_millis: None,
        mem_bytes: Some(100),
    });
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
fn only_a_budget_that_the_owner_signed_reaches_a_host() {
    let mut machines = Machines::new([1]);
    machines.set_budget(1, OWNER, cpu(1_000), false).unwrap();
    let refused = machines.set_budget(1, STRANGER, OPEN, false);
    assert!(matches!(refused, Err(FabricError::Denied(_))));

    let mut sched = scheduler([1]);
    sched.follow_owners(&machines.registry);
    let any = PlacementScope::default();
    assert!(place(&mut sched, 1, ElasticBatch, takes(1_001), &any).is_none());

    // The next budget of the owner takes the place of the first.
    machines.set_budget(1, OWNER, cpu(1_001), false).unwrap();
    sched.follow_owners(&machines.registry);
    assert!(place(&mut sched, 1, ElasticBatch, takes(1_001), &any).is_some());
}

#[test]
fn a_host_that_its_owner_takes_back_is_closed_until_the_owner_opens_it() {
    let mut machines = Machines::new([1]);
    let mut sched = scheduler([1]);
    let any = PlacementScope::default();
    assert!(place(&mut sched, 1, RealTimeInteractive, takes(1), &any).is_some());
    assert!(place(&mut sched, 2, ElasticBatch, takes(1), &any).is_some());
    let reservation = reserve_gang(&mut sched, &[1], 1, 1, &any).unwrap();
    assert_eq!(sched.displaced(), []);

    machines.set_budget(1, OWNER, OPEN, true).unwrap();
    sched.follow_owners(&machines.registry);
    assert_eq!(sched.displaced(), [entity(2), entity(1)], "the least important first");
    assert_eq!((sched.is_closed(&host(1)), sched.room(&host(1))), (true, Demand::default()));
    assert!(matches!(sched.admit(running(3, 1), &any, at(0)), Err(FabricError::Denied(_))));
    assert!(place(&mut sched, 3, RealTimeInteractive, takes(1), &any).is_none());
    // A reservation from before does not get in either.
    assert!(matches!(
        sched.commit_gang(&reservation, "tenant", &[entity(4)], at(0)),
        Err(FabricError::Denied(_))
    ));

    machines.set_budget(1, OWNER, OPEN, false).unwrap();
    sched.follow_owners(&machines.registry);
    assert_eq!(sched.displaced(), []);
    assert!(place(&mut sched, 3, RealTimeInteractive, takes(1), &any).is_some());
    sched
        .commit_gang(&reservation, "tenant", &[entity(4)], at(0))
        .unwrap();
}

/// Workload `id` on host 1, of which nothing but its size differs from others.
fn running(id: u8, cpu_millis: u64) -> ScheduledWorkload {
    ScheduledWorkload {
        entity_id: entity(id),
        tenant_id: "tenant".into(),
        host_id: host(1),
        runtime_id: runtime(),
        synchronicity: ElasticBatch,
        cpu_millis,
        mem_bytes: 1,
    }
}

#[test]
fn a_budget_limits_the_sum_of_what_runs_and_what_ended_gives_its_part_back() {
    let any = PlacementScope::default();
    let mut sched = budgeted(cpu(3_000));
    let room = |sched: &FabricScheduler| sched.room(&host(1)).cpu_millis;
    sched.admit(running(1, 2_000), &any, at(0)).unwrap();
    assert_eq!((sched.load(&host(1)).cpu_millis, room(&sched)), (2_000, 1_000));
    let again = sched.admit(running(1, 1), &any, at(0));
    assert!(matches!(again, Err(FabricError::AlreadyExists(_))));
    let refused = sched.admit(running(2, 1_001), &any, at(0));
    assert!(matches!(refused, Err(FabricError::Denied(_))));
    assert_eq!(room(&sched), 1_000, "a refused workload takes nothing");
    sched.admit(running(2, 1_000), &any, at(0)).unwrap();

    assert_eq!(sched.finish(entity(1)), Some(running(1, 2_000)));
    assert_eq!(sched.finish(entity(1)), None);
    sched.admit(running(3, 2_000), &any, at(0)).unwrap();
    assert_eq!(room(&sched), 0);
    let elsewhere = ScheduledWorkload { host_id: host(2), ..running(4, 1) };
    assert!(matches!(sched.admit(elsewhere, &any, at(0)), Err(FabricError::NotFound(_))));
}

#[test]
fn a_workload_grows_only_within_the_budget_and_always_shrinks() {
    let any = PlacementScope::default();
    let mut machines = Machines::new([1]);
    machines.set_budget(1, OWNER, cpu(3_000), false).unwrap();
    let mut sched = scheduler([1]);
    sched.follow_owners(&machines.registry);
    sched.admit(running(1, 1_000), &any, at(0)).unwrap();
    sched.admit(running(2, 1_000), &any, at(0)).unwrap();
    sched.resize(entity(1), 2_000, 1, at(0)).unwrap();
    let refused = sched.resize(entity(1), 2_001, 1, at(0));
    assert!(matches!(refused, Err(FabricError::Denied(_))));
    assert_eq!(sched.load(&host(1)).cpu_millis, 3_000);

    // The two are over the new budget even after one has shrunk.
    machines.set_budget(1, OWNER, cpu(500), false).unwrap();
    sched.follow_owners(&machines.registry);
    sched.resize(entity(1), 1_000, 1, at(0)).unwrap();
    assert_eq!(sched.load(&host(1)).cpu_millis, 2_000);
    let unknown = sched.resize(entity(3), 1, 1, at(0));
    assert!(matches!(unknown, Err(FabricError::NotFound(_))));
}

#[test]
fn a_host_that_left_is_not_chosen_and_choosing_records_nothing() {
    let mut sched = scheduler([1, 2]);
    let any = PlacementScope::default();
    let req = request(1, ElasticBatch, takes(HOST_CPU));
    let chosen = sched.choose_host(&req, &any, at(0)).unwrap().host_id;
    assert_eq!(sched.choose_host(&req, &any, at(0)).unwrap().host_id, chosen);
    let on_it = ScheduledWorkload { host_id: chosen, ..running(1, 1) };
    sched.admit(on_it, &any, at(0)).unwrap();
    sched.retain_hosts(|id| *id != chosen);
    assert_eq!(sched.finish(entity(1)), None, "it went with its host");
    assert_ne!(sched.choose_host(&req, &any, at(0)).unwrap().host_id, chosen);
    assert_eq!(sched.room(&chosen), Demand::default());
}

#[test]
fn a_revoked_host_takes_nothing() {
    let mut machines = Machines::new([1]);
    let mut sched = scheduler([1]);
    let any = PlacementScope::default();
    assert!(place(&mut sched, 1, ElasticBatch, takes(1), &any).is_some());

    machines.revoke(1);
    sched.follow_owners(&machines.registry);
    assert_eq!(sched.displaced(), [entity(1)]);
    assert!(place(&mut sched, 2, ElasticBatch, takes(1), &any).is_none());
}

#[test]
fn a_gang_makes_way_as_a_whole() {
    let mut machines = Machines::new([1, 2, 3]);
    let mut sched = scheduler([1, 2, 3]);
    let any = PlacementScope::default();
    let reservation = reserve_gang(&mut sched, &[1, 2, 3], 2, HOST_CPU, &any).unwrap();
    let hosts = sched
        .commit_gang(&reservation, "tenant", &[entity(1), entity(2)], at(0))
        .unwrap();
    // The gang fills its two hosts, so this one goes to the third.
    let alone = place(&mut sched, 3, ElasticBatch, takes(1), &any).unwrap();
    assert!(!hosts.contains(&alone));

    let both = [entity(1), entity(2)];
    for member in &hosts {
        let plan = sched.plan_preemption(*member, RealTimeInteractive, 1, 1);
        assert_eq!(plan.unwrap(), both, "to make room on the host of one member");
    }
    let taken_back = [1, 2, 3]
        .into_iter()
        .find(|byte| host(*byte) == hosts[1])
        .unwrap();
    machines.set_budget(taken_back, OWNER, OPEN, true).unwrap();
    sched.follow_owners(&machines.registry);
    assert_eq!(sched.displaced(), both);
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
        reserve_gang(&mut sched, &[1], 1, 2_001, &under(LEFT)),
        Err(FabricError::Denied(_))
    ));
    reserve_gang(&mut sched, &[1], 1, 1_500, &under(LEFT)).unwrap();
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
    let mut machines = Machines::new([1]);
    machines.enrol_in(1, pool);
    let mut sched = scheduler([1]);
    sched.follow_owners(&machines.registry);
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
        reserve_gang(&mut sched, &[1], 1, free + 1, &day),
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
        let mut machines = Machines::new([1, 2]);
        machines.enrol_in(favoured, "pool/batch");
        sched.follow_owners(&machines.registry);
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

/// Host `byte` with the processors `silicon`.
fn give_silicon(sched: &mut FabricScheduler, byte: u8, silicon: Option<&str>) {
    let mut profile = support::profile(SITE, byte);
    profile.silicon = silicon.map(str::to_owned);
    sched.upsert_host(profile);
}

/// The running guest `id` of `tenant`, on host `byte`.
fn guest(id: u8, tenant: &str, byte: u8) -> ScheduledWorkload {
    ScheduledWorkload {
        entity_id: entity(id),
        tenant_id: tenant.into(),
        host_id: host(byte),
        runtime_id: runtime(),
        synchronicity: RealTimeInteractive,
        cpu_millis: 1,
        mem_bytes: 1,
    }
}

/// The scope of a guest that booted on processors `a` of host 1, where it runs, and moves.
fn moving(elasticity: VcpuElasticityMode, level: GuestIntegrationLevel, attestation: AttestationProfile) -> PlacementScope {
    let origin = GuestOrigin { silicon: "a".into(), elasticity, level, attestation };
    PlacementScope { moving: Some(MovingGuest { from: host(1), origin }), ..PlacementScope::default() }
}

fn refusal(outcome: FabricResult<()>) -> String {
    match outcome {
        Err(FabricError::Denied(why)) => why,
        other => panic!("expected a refusal: {other:?}"),
    }
}

/// Hosts 1 and 2 have processors `a` and `b`, and one owner.
fn two_kinds_of_silicon() -> (FabricScheduler, Machines) {
    let machines = Machines::new([1, 2]);
    let mut sched = FabricScheduler::new();
    give_silicon(&mut sched, 1, Some("a"));
    give_silicon(&mut sched, 2, Some("b"));
    sched.follow_owners(&machines.registry);
    (sched, machines)
}

#[test]
fn a_running_guest_changes_silicon_only_with_all_its_vcpus_online() {
    use GuestIntegrationLevel::{BlackBox, FullAgent};
    use VcpuElasticityMode::{AcpiHotplug, Fixed, OriginMaxVcpusCpuset, PsciHotplug};
    let (sched, _) = two_kinds_of_silicon();
    let check = |byte, mode, level| {
        sched.check(&guest(1, "t", byte), &moving(mode, level, AttestationProfile::SignedArtifactOnly), at(0))
    };
    for (mode, level) in [(OriginMaxVcpusCpuset, FullAgent), (Fixed, FullAgent), (Fixed, BlackBox)] {
        assert_eq!(check(2, mode, level), Ok(()), "{mode:?} {level:?}");
    }
    for mode in [PsciHotplug, AcpiHotplug] {
        assert!(refusal(check(2, mode, FullAgent)).contains("offline"), "{mode:?}");
        assert_eq!(check(1, mode, FullAgent), Ok(()), "the same processors take it");
    }

    assert!(refusal(check(2, OriginMaxVcpusCpuset, BlackBox)).contains("no agent"));

    // The choice of a host goes by the same rule.
    let ask = request(1, RealTimeInteractive, takes(1));
    let only_at_home = moving(PsciHotplug, FullAgent, AttestationProfile::SignedArtifactOnly);
    assert_eq!(sched.choose_host(&ask, &only_at_home, at(0)).map(|chosen| chosen.host_id), Ok(host(1)));
}

#[test]
fn a_guest_with_a_hardware_quote_never_changes_silicon() {
    let (sched, _) = two_kinds_of_silicon();
    let quote = AttestationProfile::HardwareTeeQuote { tee_kind: "cca".into() };
    for attestation in [quote, AttestationProfile::SignedWorkerQuote] {
        let scope = moving(VcpuElasticityMode::OriginMaxVcpusCpuset, GuestIntegrationLevel::FullAgent, attestation);
        assert!(refusal(sched.check(&guest(1, "t", 2), &scope, at(0))).contains("attestation"));
        assert_eq!(sched.check(&guest(1, "t", 1), &scope, at(0)), Ok(()));
    }
}

#[test]
fn a_host_that_does_not_tell_its_silicon_takes_no_running_guest() {
    let (mut sched, _) = two_kinds_of_silicon();
    give_silicon(&mut sched, 2, None);
    let scope = moving(VcpuElasticityMode::Fixed, GuestIntegrationLevel::BlackBox, AttestationProfile::SignedArtifactOnly);
    assert!(refusal(sched.check(&guest(1, "t", 2), &scope, at(0))).contains("does not say"));
}

#[test]
fn a_guest_changes_silicon_only_among_those_who_trust_each_other() {
    let scope = || {
        moving(VcpuElasticityMode::OriginMaxVcpusCpuset, GuestIntegrationLevel::FullAgent, AttestationProfile::SignedArtifactOnly)
    };
    // Another owner has host 3, which has the processors of host 2.
    let (mut sched, mut machines) = two_kinds_of_silicon();
    machines.quorum = ControlQuorum::new(
        host(OWNER),
        vec![host(OWNER)],
        [1, 2, 3].map(|byte| (host(byte), key(byte).verifying_key())).into_iter().collect(),
    );
    machines.enrol_for("stranger", STRANGER, 3).unwrap();
    give_silicon(&mut sched, 3, Some("b"));
    sched.follow_owners(&machines.registry);
    assert!(refusal(sched.check(&guest(1, "t", 3), &scope(), at(0))).contains("another owner"));

    // A host with a guest of another tenant does not take it.
    sched.admit(guest(2, "other", 2), &PlacementScope::default(), at(0)).unwrap();
    assert!(refusal(sched.admit(guest(1, "t", 2), &scope(), at(0))).contains("another tenant"));
    sched.finish(entity(2)).unwrap();

    // Once it is there, no other tenant follows, and its own may.
    sched.admit(guest(1, "t", 2), &scope(), at(0)).unwrap();
    let default = PlacementScope::default();
    assert!(refusal(sched.check(&guest(2, "other", 2), &default, at(0))).contains("another tenant"));
    assert_eq!(sched.check(&guest(3, "t", 2), &default, at(0)), Ok(()));
    sched.finish(entity(1)).unwrap();
    assert_eq!(sched.check(&guest(2, "other", 2), &default, at(0)), Ok(()));
}
