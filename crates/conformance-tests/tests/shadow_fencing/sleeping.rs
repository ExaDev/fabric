//! Who runs a persistent VM after its host slept. The host sets the lease of the VM free before the sleep and claims it back after, and any other host may have taken it in between.

use fabric_node::failover::{ClusterVmLease, DEFAULT_VM_LEASE_TTL_MS, should_take_over_expired_lease};
use fabric_schema::identity::HostId;
use tempfile::tempdir;

use crate::wire::{Host, Voter, start};

/// An architecture that the daemon does not have, so that it takes no VM over itself.
const ELSEWHERE: &str = "elsewhere";

/// The lease of the VM `vm_name`, which runs on `owner`.
fn held(vm_name: &str, owner: HostId) -> ClusterVmLease {
    ClusterVmLease {
        vm_name: vm_name.into(),
        wg_vip: "fd00::42".into(),
        owner_host_id: owner,
        owner_node: "sleeper".into(),
        owner_arch: ELSEWHERE.into(),
        epoch: 3,
        fencing_token: 7,
        lease_ttl_ms: DEFAULT_VM_LEASE_TTL_MS,
        standby_shadow_node: None,
        latest_disk_root: None,
        workspace_id: None,
        persistent: true,
        unmodified: false,
        enable_gpu: false,
        vcpus: 2,
        memory_bytes: 1 << 30,
        active_vm_id_hex: Some("a0".into()),
        workspace_manifest_cbor: Vec::new(),
        phase: None,
        authorities: Vec::new(),
    }
}

/// The lease with which `host` says that it runs the VM of `lease` from now on.
fn taken(lease: &ClusterVmLease, host: HostId) -> ClusterVmLease {
    ClusterVmLease {
        owner_host_id: host,
        owner_node: "taker".into(),
        epoch: lease.epoch + 1,
        fencing_token: 1,
        lease_ttl_ms: DEFAULT_VM_LEASE_TTL_MS,
        active_vm_id_hex: Some("b0".into()),
        ..lease.clone()
    }
}

/// Every order of the numbers below `count`.
fn orders(count: usize) -> Vec<Vec<usize>> {
    let Some(last) = count.checked_sub(1) else { return vec![Vec::new()] };
    let with_last = |shorter: Vec<usize>| {
        (0..count).map(move |place| {
            let mut order = shorter.clone();
            order.insert(place, last);
            order
        })
    };
    orders(last).into_iter().flat_map(with_last).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vm_stays_with_the_host_that_took_it_however_the_news_arrives() {
    let dir = tempdir().unwrap();
    let (sleeper, taker) = (Host::new(1), Host::new(2));
    let daemon = start(dir.path(), &[&sleeper, &taker]).await;
    let voter = Voter::of(&daemon);

    let orders = orders(4);
    assert_eq!(orders.len(), 24);
    for order in orders {
        let vm_name = format!("{order:?}");
        let before = held(&vm_name, sleeper.id());
        let freed = before.clone().freed();
        let back = freed.clone().claimed("a0".into());
        // Each replaces those before it.
        let story = [before, freed.clone(), back.clone(), taken(&freed, taker.id())];
        let mut newest = 0;
        for (nth, news) in order.into_iter().enumerate() {
            newest = newest.max(news);
            // Each host passes on what it knows, also of the leases of others.
            let teller = [&sleeper, &taker][nth % 2];
            assert_eq!(teller.tell_lease(&voter, &story[news]), story[newest], "{vm_name}: news {news}");
        }
        // The first host may sleep and wake as often as it likes, and still does not get the VM.
        let mut again = back;
        for _ in 0..3 {
            again = again.freed().claimed("a0".into());
            assert_eq!(sleeper.tell_lease(&voter, &again), story[3], "{vm_name}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_that_wakes_gets_a_vm_back_that_nobody_took() {
    let dir = tempdir().unwrap();
    let sleeper = Host::new(1);
    let daemon = start(dir.path(), &[&sleeper]).await;
    let voter = Voter::of(&daemon);

    let mut lease = held("app", sleeper.id());
    for _ in 0..3 {
        assert_eq!(sleeper.tell_lease(&voter, &lease), lease);
        let freed = lease.clone().freed();
        assert_eq!(sleeper.tell_lease(&voter, &freed), freed);
        lease = freed.claimed("a0".into());
        assert_eq!(sleeper.tell_lease(&voter, &lease), lease);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_host_of_the_fabric_says_who_has_a_vm() {
    let dir = tempdir().unwrap();
    let (owner, stranger) = (Host::new(1), Host::new(2));
    let daemon = start(dir.path(), &[&owner]).await;
    let voter = Voter::of(&daemon);
    let lease = held("app", owner.id());
    assert_eq!(owner.tell_lease(&voter, &lease), lease);

    assert!(stranger.try_tell_lease(&voter, &taken(&lease, stranger.id())).is_none());
    assert_eq!(owner.tell_lease(&voter, &lease), lease);
}

#[test]
fn one_host_takes_a_free_vm_at_once_and_none_takes_another() {
    let hosts: Vec<(HostId, String, String)> =
        (1..=6).map(|n| (HostId([n; 32]), format!("host-{n}"), ELSEWHERE.into())).collect();
    let (sleeper, others) = hosts.split_first().unwrap();
    // How many of the other hosts take the VM of `lease` when they have not heard from its owner for `silence`, each with the rest of them in another order.
    let takers = |lease: &ClusterVmLease, silence: u64| {
        let takes = |nth: usize| {
            let (id, name, arch) = &others[nth];
            let mut rest = others.to_vec();
            rest.rotate_left(nth);
            should_take_over_expired_lease(lease, *id, name, arch, &rest[1..], silence)
        };
        (0..others.len()).filter(|nth| takes(*nth)).count()
    };

    // The rendezvous falls on another host for another address, so many of them are tried.
    for n in 0..32 {
        let before = ClusterVmLease { wg_vip: format!("fd00::{n}"), ..held("app", sleeper.0) };
        assert_eq!(takers(&before, DEFAULT_VM_LEASE_TTL_MS - 1), 0);
        let freed = before.freed();
        assert_eq!(takers(&freed, 0), 1);
        assert!(!should_take_over_expired_lease(&freed, sleeper.0, &sleeper.1, &sleeper.2, others, 0));
        assert_eq!(takers(&freed.clone().claimed("a0".into()), DEFAULT_VM_LEASE_TTL_MS - 1), 0);
        assert_eq!(takers(&freed.revoked(), u64::MAX), 0, "its owner stopped it for good");
    }
}
