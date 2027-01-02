//! Capacity of a gang is locked on every host of the gang or on none, for one arbiter epoch and a limited time.

mod support;

use std::collections::BTreeSet;

use fabric_sched::admission::PlacementScope;
use fabric_sched::gang_lock::gang_arbiter;
use fabric_sched::{
    ArbiterClaim, FabricScheduler, GangPlacementSpec, GangReservation, StorageUse,
    SynchronicityClass, WorkloadPlacementRequest,
};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use support::{HOST_CPU, SITE, add_hosts, at, entity, host, runtime, scheduler};

const TTL_MS: u64 = 1_000;

/// A gang whose member takes the whole of a host.
fn gang(id: u8, gang_size: usize) -> GangPlacementSpec {
    GangPlacementSpec {
        gang_id: [id; 16],
        site_id: SITE.into(),
        runtime_id: runtime(),
        per_member_cpu: HOST_CPU,
        per_member_mem: 1,
        gang_size,
        residency_allow: vec![],
    }
}

fn claim(arbiter_epoch: u64, hosts: impl IntoIterator<Item = u8>) -> ArbiterClaim {
    ArbiterClaim {
        arbiter: gang_arbiter(SITE, arbiter_epoch, hosts.into_iter().map(host)).unwrap(),
        arbiter_epoch,
        reservation_ttl_ms: TTL_MS,
    }
}

fn reserve(
    sched: &mut FabricScheduler,
    spec: &GangPlacementSpec,
    claim: &ArbiterClaim,
    now: BootTime,
) -> FabricResult<GangReservation> {
    sched.reserve_gang(spec, claim, &PlacementScope::default(), now)
}

/// Place a workload of `cpu_millis` that is not a gang member.
fn place(
    sched: &mut FabricScheduler,
    id: u8,
    cpu_millis: u64,
    now: BootTime,
) -> FabricResult<HostId> {
    let request = WorkloadPlacementRequest {
        entity_id: entity(id),
        tenant_id: "tenant".into(),
        runtime_id: runtime(),
        synchronicity: SynchronicityClass::SynchronousRpc,
        required_arch: "x86_64".into(),
        required_abi: "x86_64-v3".into(),
        cpu_millis,
        mem_bytes: 1,
        storage_bytes: 0,
        storage_use: StorageUse::ColdChunks,
        residency_allow: vec![],
        anti_affinity_sites: vec![],
        preferred_peer: None,
        queued_since_boot: now,
    };
    sched
        .place_workload(&request, now)
        .map(|decision| decision.host_id)
}

#[test]
fn a_gang_takes_each_of_its_hosts_once() {
    let mut sched = scheduler([1, 2, 3]);
    let reservation = reserve(&mut sched, &gang(1, 3), &claim(1, [1, 2, 3]), at(0)).unwrap();
    let members = [entity(1), entity(2), entity(3)];
    let hosts = sched
        .commit_gang(&reservation, "tenant", &members, at(1))
        .unwrap();

    assert_eq!(hosts, reservation.hosts);
    assert_eq!(
        BTreeSet::from_iter(hosts),
        BTreeSet::from([host(1), host(2), host(3)])
    );
    // The room is gone for good, not only until the reservation would have expired.
    assert!(matches!(
        place(&mut sched, 9, 1, at(TTL_MS + 1)),
        Err(FabricError::Denied(_))
    ));
}

#[test]
fn a_gang_that_does_not_fit_locks_nothing() {
    let mut sched = scheduler([1, 2]);
    assert!(matches!(
        reserve(&mut sched, &gang(1, 3), &claim(1, [1, 2]), at(0)),
        Err(FabricError::Denied(_))
    ));
    place(&mut sched, 8, HOST_CPU, at(0)).unwrap();
    place(&mut sched, 9, HOST_CPU, at(0)).unwrap();
}

#[test]
fn locked_capacity_is_not_given_away_until_the_reservation_expires() {
    let mut sched = scheduler([1, 2]);
    let claim = claim(1, [1, 2]);
    let reservation = reserve(&mut sched, &gang(1, 2), &claim, at(0)).unwrap();

    let last = at(TTL_MS - 1);
    assert!(matches!(
        place(&mut sched, 9, 1, last),
        Err(FabricError::Denied(_))
    ));
    assert!(matches!(
        reserve(&mut sched, &gang(2, 1), &claim, last),
        Err(FabricError::Denied(_))
    ));

    let expired = at(TTL_MS);
    let taken = place(&mut sched, 9, HOST_CPU, expired).unwrap();
    assert!(matches!(
        sched.commit_gang(&reservation, "tenant", &[entity(1), entity(2)], expired),
        Err(FabricError::NotFound(_))
    ));
    // The failed commit placed no member on the other host.
    assert_ne!(place(&mut sched, 10, HOST_CPU, expired).unwrap(), taken);
}

#[test]
fn only_the_arbiter_of_the_epoch_can_reserve() {
    let mut sched = scheduler([1, 2]);
    let mut wrong = claim(1, [1, 2]);
    wrong.arbiter = if wrong.arbiter == host(1) {
        host(2)
    } else {
        host(1)
    };
    assert!(matches!(
        reserve(&mut sched, &gang(1, 2), &wrong, at(0)),
        Err(FabricError::Denied(_))
    ));
    place(&mut sched, 9, HOST_CPU, at(0)).unwrap();
}

#[test]
fn a_later_arbiter_fences_the_earlier_one() {
    let mut sched = scheduler([1, 2]);
    let (first, second) = (claim(1, [1, 2]), claim(2, [1, 2]));
    let members = [entity(1), entity(2)];
    let deposed = reserve(&mut sched, &gang(1, 2), &first, at(0)).unwrap();
    // The locks of the first arbiter no longer count, so another gang fits.
    let current = reserve(&mut sched, &gang(2, 2), &second, at(1)).unwrap();

    let stale = |result: FabricResult<()>| matches!(result, Err(FabricError::StaleFence { .. }));
    assert!(stale(
        reserve(&mut sched, &gang(3, 1), &first, at(2)).map(drop)
    ));
    assert!(stale(
        sched
            .commit_gang(&deposed, "tenant", &members, at(2))
            .map(drop)
    ));
    assert!(stale(sched.release_gang(&deposed)));
    assert_eq!(
        sched
            .commit_gang(&current, "tenant", &members, at(2))
            .unwrap(),
        current.hosts
    );
}

#[test]
fn a_repeated_reservation_replaces_the_earlier_one() {
    let mut sched = scheduler([1, 2]);
    let claim = claim(1, [1, 2]);
    reserve(&mut sched, &gang(1, 2), &claim, at(0)).unwrap();
    let smaller = reserve(&mut sched, &gang(1, 1), &claim, at(1)).unwrap();

    let free = place(&mut sched, 9, HOST_CPU, at(1)).unwrap();
    assert_ne!(smaller.hosts, [free]);
    sched
        .commit_gang(&smaller, "tenant", &[entity(1)], at(1))
        .unwrap();
}

#[test]
fn a_released_reservation_frees_its_hosts() {
    let mut sched = scheduler([1]);
    let reservation = reserve(&mut sched, &gang(1, 1), &claim(1, [1]), at(0)).unwrap();
    sched.release_gang(&reservation).unwrap();
    assert!(matches!(
        sched.commit_gang(&reservation, "tenant", &[entity(1)], at(0)),
        Err(FabricError::NotFound(_))
    ));
    place(&mut sched, 9, HOST_CPU, at(0)).unwrap();
}

#[test]
fn a_gang_is_committed_once_and_with_all_of_its_members() {
    let mut sched = scheduler([1, 2, 3, 4]);
    let claim = claim(1, [1, 2, 3, 4]);
    let reservation = reserve(&mut sched, &gang(1, 2), &claim, at(0)).unwrap();
    assert!(matches!(
        sched.commit_gang(&reservation, "tenant", &[entity(1)], at(0)),
        Err(FabricError::InvalidState(_))
    ));
    let members = [entity(1), entity(2)];
    sched
        .commit_gang(&reservation, "tenant", &members, at(0))
        .unwrap();
    assert!(matches!(
        sched.commit_gang(&reservation, "tenant", &members, at(0)),
        Err(FabricError::NotFound(_))
    ));
    assert!(matches!(
        reserve(&mut sched, &gang(1, 2), &claim, at(0)),
        Err(FabricError::AlreadyExists(_))
    ));
}

#[test]
fn a_gang_stays_within_its_site() {
    let mut sched = scheduler([1, 2]);
    add_hosts(&mut sched, "site-b", [3]);
    assert!(matches!(
        reserve(&mut sched, &gang(1, 3), &claim(1, [1, 2]), at(0)),
        Err(FabricError::Denied(_))
    ));
    let reservation = reserve(&mut sched, &gang(1, 2), &claim(1, [1, 2]), at(0)).unwrap();
    assert_eq!(BTreeSet::from_iter(reservation.hosts), BTreeSet::from([host(1), host(2)]));
}

/// A host that records only itself, as each member of a gang does.
fn lock_member(sched: &mut FabricScheduler, spec: &GangPlacementSpec, arbiter_epoch: u64, now: BootTime) -> FabricResult<()> {
    let claim = ArbiterClaim { arbiter: host(9), arbiter_epoch, reservation_ttl_ms: TTL_MS };
    sched.lock_gang_member(host(1), spec, &claim, &PlacementScope::default(), now)
}

fn reserved_here(id: u8, arbiter_epoch: u64) -> GangReservation {
    GangReservation { gang_id: [id; 16], runtime_id: runtime(), arbiter_epoch, hosts: vec![host(1)] }
}

#[test]
fn a_member_locks_its_own_host_and_commits_it() {
    let mut sched = scheduler([1]);
    lock_member(&mut sched, &gang(1, 2), 5, at(0)).unwrap();
    assert!(matches!(place(&mut sched, 9, 1, at(0)), Err(FabricError::Denied(_))));
    assert!(matches!(lock_member(&mut sched, &gang(2, 2), 5, at(0)), Err(FabricError::Denied(_))));

    sched.commit_gang(&reserved_here(1, 5), "tenant", &[entity(1)], at(1)).unwrap();
    assert!(sched.is_gang_member(&entity(1)));
    assert!(matches!(lock_member(&mut sched, &gang(1, 2), 6, at(1)), Err(FabricError::AlreadyExists(_))));
    sched.finish(entity(1)).unwrap();
    assert!(!sched.is_gang_member(&entity(1)));
}

#[test]
fn a_scheduler_forgets_a_gang_that_has_ended() {
    let mut sched = scheduler([1]);
    let mut sizes = BTreeSet::new();
    // All of these ids are printed with the same number of digits, so only something that is kept makes the text longer.
    for id in 100..200 {
        add_hosts(&mut sched, SITE, [1]);
        lock_member(&mut sched, &gang(id, 1), 5, at(0)).unwrap();
        sched.commit_gang(&reserved_here(id, 5), "tenant", &[entity(id)], at(0)).unwrap();
        assert!(matches!(lock_member(&mut sched, &gang(id, 1), 5, at(0)), Err(FabricError::AlreadyExists(_))));
        sched.finish(entity(id)).unwrap();
        let late = sched.commit_gang(&reserved_here(id, 5), "tenant", &[entity(id)], at(0));
        assert!(matches!(late, Err(FabricError::NotFound(_))));
        sizes.insert(format!("{sched:?}").len());
    }
    assert_eq!(sizes.len(), 1, "{sizes:?}");
}

#[test]
fn a_gang_is_placed_until_its_last_member_has_finished() {
    let mut sched = scheduler([1, 2]);
    let claim = claim(1, [1, 2]);
    let reservation = reserve(&mut sched, &gang(1, 2), &claim, at(0)).unwrap();
    sched.commit_gang(&reservation, "tenant", &[entity(1), entity(2)], at(0)).unwrap();
    sched.finish(entity(1)).unwrap();
    assert!(matches!(reserve(&mut sched, &gang(1, 2), &claim, at(0)), Err(FabricError::AlreadyExists(_))));
}

#[test]
fn a_member_refuses_an_earlier_arbiter_and_drops_its_lock() {
    let mut sched = scheduler([1]);
    lock_member(&mut sched, &gang(1, 1), 5, at(0)).unwrap();
    lock_member(&mut sched, &gang(2, 1), 6, at(0)).unwrap();
    assert!(matches!(lock_member(&mut sched, &gang(3, 1), 5, at(0)), Err(FabricError::StaleFence { .. })));
    let deposed = sched.commit_gang(&reserved_here(1, 5), "tenant", &[entity(1)], at(0));
    assert!(matches!(deposed, Err(FabricError::StaleFence { .. })));
    sched.commit_gang(&reserved_here(2, 6), "tenant", &[entity(1)], at(0)).unwrap();
}

#[test]
fn a_host_that_does_not_qualify_locks_nothing() {
    let mut sched = scheduler([1]);
    let elsewhere = GangPlacementSpec { site_id: "elsewhere".into(), ..gang(1, 1) };
    let too_large = GangPlacementSpec { per_member_cpu: HOST_CPU + 1, ..gang(1, 1) };
    for spec in [elsewhere, too_large] {
        assert!(matches!(lock_member(&mut sched, &spec, 5, at(0)), Err(FabricError::Denied(_))));
    }
    place(&mut sched, 9, HOST_CPU, at(0)).unwrap();
}
