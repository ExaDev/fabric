//! Enrolment, transfer and revocation of a machine, as far as the scheduler.

use fabric_sched::SynchronicityClass::ElasticBatch;
use fabric_sched::admission::{Ceiling, ClassPolicy, PlacementScope, PoolPolicy, PoolSchedule};
use fabric_schema::identity::{MachineOwnership, PoolPath};

use crate::support::{ALICE, BOB, MACHINE_CPU, Records, START, chosen, machine, principal, proof_of, refused, scheduler, workload};

const LAB: &str = "pool/org/lab";

/// Any time of the quorum, for schedules without windows.
fn now() -> PlacementScope {
    PlacementScope { quorum_time_ms: Some(0), ..PlacementScope::default() }
}

/// Batch work takes at most `cpu_millis` of each machine in `pool`.
fn batch_cap(pool: &str, cpu_millis: u64) -> PoolSchedule {
    let batch = ClassPolicy { ceiling: Ceiling { cpu_millis: Some(cpu_millis), mem_bytes: None }, ..ClassPolicy::default() };
    PoolSchedule {
        pool: PoolPath(pool.into()),
        period_ms: 1,
        windows: vec![],
        otherwise: PoolPolicy::from([(ElasticBatch, batch)]),
    }
}

#[test]
fn only_the_machine_itself_can_answer_for_its_enrolment() {
    let mut records = Records::new(&[1, 2]);
    let challenge = records.challenge(1);

    // The owner alone has no proof that the key of the machine is there: another machine cannot answer for it, neither with its own challenge nor with that of the first.
    let other = records.challenge(2);
    refused(records.enrol_with(1, ALICE, 2, other));
    refused(records.enrol_with(1, ALICE, 2, challenge));
    // An answer to a challenge that nobody posed is no answer either.
    refused(records.enrol_with(1, ALICE, 1, [7; 32]));
    // The machine answered for Alice and for this challenge, so neither Bob nor an earlier certificate of Alice has it.
    let proof = proof_of(1, ALICE, challenge);
    let earlier = proof_of(1, ALICE, [7; 32]);
    refused(records.enrol_after(1, BOB, &proof, &proof));
    refused(records.enrol_after(1, ALICE, &proof, &earlier));
    assert_eq!(records.registry.owners().count(), 0);

    let owned = records.enrol_with(1, ALICE, 1, challenge).unwrap();
    assert_eq!((owned.owner_principal, owned.ownership_epoch), (principal(ALICE), MachineOwnership::DAY0_EPOCH));
    // The challenge is used up, and the machine is not to be had by enrolling it again.
    refused(records.enrol_with(1, ALICE, 1, challenge));
    refused(records.enrol(1, BOB));

    records.restart();
    refused(records.enrol(1, BOB));
    assert_eq!(records.registry.owners().map(|owned| &owned.owner_principal).collect::<Vec<_>>(), [&principal(ALICE)]);
}

#[test]
fn what_the_last_owner_set_ends_with_a_transfer_and_only_the_new_one_sets_more() {
    let any = now();
    let mut records = Records::owned_by_alice(&[1]);
    let mut sched = scheduler(&[1]);
    sched.set_pool_schedule(batch_cap(LAB, 1_000)).unwrap();
    records.set_budget(1, ALICE, Some(3_000), None).unwrap();
    records.set_pools(1, ALICE, &[LAB]).unwrap();
    records.publish(&mut sched);
    assert_eq!(chosen(&sched, 1_000, &any), Some(machine(1)));
    assert_eq!(chosen(&sched, 1_001, &any), None, "the group limits batch work");

    // Nobody but the owner gives the machine away.
    refused(records.transfer(1, BOB, BOB));
    let moved = records.transfer(1, BOB, ALICE).unwrap();
    assert_eq!((moved.owner_principal, moved.ownership_epoch), (principal(BOB), MachineOwnership::DAY0_EPOCH + 1));
    records.publish(&mut sched);
    assert_eq!(chosen(&sched, MACHINE_CPU, &any), Some(machine(1)), "neither the group nor the budget of Alice is left");

    // Alice signs for a machine that is no longer hers, also after a restart.
    refused(records.set_budget(1, ALICE, Some(1), None));
    refused(records.set_pools(1, ALICE, &[LAB]));
    refused(records.transfer(1, ALICE, ALICE));
    refused(records.revoke(1, ALICE));
    records.publish(&mut sched);
    assert_eq!(chosen(&sched, MACHINE_CPU, &any), Some(machine(1)));

    records.set_budget(1, BOB, Some(2_000), None).unwrap();
    records.publish(&mut sched);
    assert_eq!(chosen(&sched, 2_000, &any), Some(machine(1)));
    assert_eq!(chosen(&sched, 2_001, &any), None);
}

#[test]
fn a_revoked_machine_takes_no_work_and_no_owner_gets_it_back() {
    let any = PlacementScope::default();
    let mut records = Records::owned_by_alice(&[1, 2]);
    let mut sched = scheduler(&[1, 2]);
    records.publish(&mut sched);
    sched.admit(workload(1, 1, ElasticBatch, 1, 1), &any, START).unwrap();

    refused(records.revoke(1, BOB));
    assert_eq!(records.revoke(1, ALICE), Ok(machine(1)));
    records.publish(&mut sched);
    assert!(sched.is_closed(&machine(1)));
    refused(sched.admit(workload(2, 1, ElasticBatch, 1, 1), &any, START));
    assert_eq!(chosen(&sched, MACHINE_CPU, &any), Some(machine(2)), "the other machine of the owner goes on");

    for owner in [ALICE, BOB] {
        refused(records.enrol(1, owner));
    }
    records.publish(&mut sched);
    assert!(sched.is_closed(&machine(1)));
}
