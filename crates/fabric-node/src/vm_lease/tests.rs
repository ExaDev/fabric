use std::collections::BTreeSet;

use super::*;
use fabric_schema::identity::FabricId;

use crate::daemon::tests::{enrolled_pair, enrolled_witness, pair_of_two_fabrics, track_fake_vm};
use crate::daemon_m16::ClusterLeaseSyncPayload;
use crate::host_sleep::tests::{Told, serve_worker};

const VM: &str = "app";

/// A fabric that no host of a test starts in.
const ELSEWHERE: FabricId = FabricId([9; 5]);

/// How long a test waits for what has to happen. A lease runs out within this several times.
const LIMIT: Duration = Duration::from_secs(60);

/// Three hosts, each of which is an authority of every lease and connected to the others.
pub(crate) async fn three_hosts(dir: &Path) -> [FabricDaemon; 3] {
    let pair = enrolled_pair(dir).await;
    let c = enrolled_witness(dir, &pair).await;
    let [a, b] = pair;
    let hosts = [a, b, c];
    until("everybody is connected", async || {
        for host in &hosts {
            if host.peers.lock().await.len() < 2 {
                return false;
            }
        }
        true
    })
    .await;
    hosts
}

pub(crate) async fn until(what: &str, holds: impl AsyncFn() -> bool) {
    let waited = timeout(LIMIT, async {
        while !holds().await {
            sleep(Duration::from_millis(20)).await;
        }
    });
    waited.await.unwrap_or_else(|_| panic!("not in time: {what}"));
}

/// Have `host` run the persistent microVM [`VM`] with its lease. What its processors are told is noted in what this returns.
async fn runs_vm(host: &FabricDaemon, dir: &Path, stuck: bool) -> (String, Told) {
    let told = Told::default();
    let worker = dir.join("worker.sock");
    serve_worker(&worker, told.clone(), stuck);
    let _lease = host.take_vm_lease(VM).await.unwrap();
    let id = track_fake_vm(host, [0xa1; 16], Some(VM), dir.join("agent.sock")).await;
    let mut vms = host.vms.lock().await;
    let vm = vms.get_mut(&id).unwrap();
    vm.info.persistent = Some(true);
    vm.live_core_vmm_sock = Some(worker);
    drop(vms);
    (id, told)
}

/// Split the network between `one` and `others`, or join it again.
pub(crate) fn split(one: &FabricDaemon, others: &[&FabricDaemon], is_split: bool) {
    let set = |host: &FabricDaemon, peers: BTreeSet<HostId>| *host.cut_off.lock().unwrap() = peers;
    let far = if is_split { others.iter().map(|host| host.identity.host_id).collect() } else { BTreeSet::new() };
    set(one, far);
    for other in others {
        set(other, if is_split { [one.identity.host_id].into() } else { BTreeSet::new() });
    }
}

async fn has_vm(host: &FabricDaemon, id: &str) -> bool {
    host.vms.lock().await.contains_key(id)
}

#[tokio::test]
async fn a_minority_stops_its_vm_before_the_majority_may_start_it_and_never_starts_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, c] = &three_hosts(dir.path()).await;
    let (id, told) = runs_vm(a, dir.path(), false).await;
    assert!(b.take_vm_lease(VM).await.is_err(), "the owner has it");
    split(a, &[b, c], true);

    let taken = timeout(LIMIT, async {
        loop {
            if let Ok(taken) = b.take_vm_lease(VM).await {
                return taken;
            }
            sleep(Duration::from_millis(20)).await;
        }
    });
    let taken = taken.await.expect("the majority takes the microVM over");
    assert_eq!(told.take(), ["pause"], "nothing runs on the minority side by now");
    a.vm_leases.check(VM).unwrap_err();
    assert!(a.take_vm_lease(VM).await.is_err(), "a minority takes nothing back");
    let vm_id = a.vms.lock().await[&id].vm_id;
    assert!(matches!(a.order_processors(vm_id, true).await, Err(FabricError::Denied(_))));
    a.check_has_lease(VM).await.unwrap_err();

    split(a, &[b, c], false);
    until("the old owner ends its microVM", async || !has_vm(a, &id).await).await;
    assert!(told.take().is_empty(), "it was never started again");
    assert!(a.take_vm_lease(VM).await.is_err());
    b.vm_leases.check(VM).unwrap();
    drop(taken);
}

#[tokio::test]
async fn a_vm_whose_processors_do_not_stop_ends_with_its_lease() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, c] = &three_hosts(dir.path()).await;
    let (id, _) = runs_vm(a, dir.path(), true).await;
    split(a, &[b, c], true);
    until("the microVM ends", async || !has_vm(a, &id).await).await;
    assert!(b.take_vm_lease(VM).await.is_err(), "it ended while nobody else could have it");
}

#[tokio::test]
async fn a_vm_runs_again_after_a_split_in_which_nobody_took_it() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, c] = &three_hosts(dir.path()).await;
    let (id, told) = runs_vm(a, dir.path(), false).await;
    split(a, &[b, c], true);
    until("the lease is lost", async || a.vm_leases.held(VM).unwrap().is_stopped).await;
    split(a, &[b, c], false);
    until("the microVM runs again", async || !a.vm_leases.held(VM).unwrap().is_stopped).await;
    assert_eq!(told.take(), ["pause", "resume"]);
    assert!(has_vm(a, &id).await);
}

#[tokio::test]
async fn a_minority_starts_no_persistent_vm() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, c] = &three_hosts(dir.path()).await;
    split(a, &[b, c], true);
    // The disk and the kernel are only looked at with the lease.
    let boot = a.vm_boot_interactive(
        "/no-kernel".into(),
        None,
        String::new(),
        1,
        1 << 30,
        None,
        None,
        None,
        false,
        Some(VM.into()),
        None,
        true,
        false,
        false,
        None,
    );
    assert!(matches!(boot.await, Err(FabricError::Denied(_))));
    assert!(a.vm_leases.waits(), "it is tried again");
    b.take_vm_lease(VM).await.unwrap();
}

#[tokio::test]
async fn a_host_that_does_not_get_the_lease_of_a_vm_leaves_its_disk_alone() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, _c] = &three_hosts(dir.path()).await;
    runs_vm(a, dir.path(), false).await;
    a.refresh_local_persistent_leases().await;
    let lease = a.cluster_leases.lock().await[VM].0.clone();
    let started = b.boot_from_lease(&lease).await;
    assert!(matches!(started, Err(FabricError::Denied(_))), "{started:?}");
}

#[tokio::test]
async fn a_lease_that_no_vm_came_of_is_given_back() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, _c] = &three_hosts(dir.path()).await;
    let lease = a.take_vm_lease(VM).await.unwrap();
    assert!(b.take_vm_lease(VM).await.is_err());
    drop(lease);
    until("another host gets it", async || b.take_vm_lease(VM).await.is_ok()).await;
}

#[tokio::test]
async fn a_vm_moves_only_to_the_host_that_its_owner_named() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, c] = &three_hosts(dir.path()).await;
    let (id, _) = runs_vm(a, dir.path(), false).await;
    a.pass_vm_lease_on(VM, b.identity.host_id).await.unwrap();
    assert!(c.take_vm_lease(VM).await.is_err());
    a.vm_leases.check(VM).unwrap_err();

    // It did not start at the target, which says so.
    let taken = b.take_vm_lease(VM).await.unwrap();
    b.hand_vm_lease_back(VM, a.identity.host_id).await;
    drop(taken);
    assert!(a.regain_vm_lease(VM).await);
    a.vm_leases.runs(VM);
    assert!(b.take_vm_lease(VM).await.is_err(), "the offer to the target is over");

    // This time it did, and only the answer of the target was lost.
    a.pass_vm_lease_on(VM, b.identity.host_id).await.unwrap();
    let taken = b.take_vm_lease(VM).await.unwrap();
    assert!(!a.regain_vm_lease(VM).await);
    until("the source ends what is left of it", async || !has_vm(a, &id).await).await;
    b.vm_leases.check(VM).unwrap();
    drop(taken);
}

#[tokio::test]
async fn a_source_does_not_run_on_after_the_target_ran_and_stopped_the_vm() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, _c] = &three_hosts(dir.path()).await;
    runs_vm(a, dir.path(), false).await;
    a.pass_vm_lease_on(VM, b.identity.host_id).await.unwrap();
    let taken = b.take_vm_lease(VM).await.unwrap();
    b.give_up_vm_lease(VM).await;
    drop(taken);
    assert!(!a.regain_vm_lease(VM).await, "its memory is older than its disk");
}

#[tokio::test]
async fn neither_of_two_hosts_takes_a_vm_from_the_other() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = &enrolled_pair(dir.path()).await;
    let (_, told) = runs_vm(a, dir.path(), false).await;
    split(a, &[b], true);
    // As old as a renewal gets that nobody answered for longer than any lease lasts.
    a.vm_leases.change(VM, |held| held.granted_at = Some(BootTime::from_millis(0)));
    a.apply_vm_leases_once().await;
    a.vm_leases.check(VM).unwrap();
    assert!(b.take_vm_lease(VM).await.is_err());
    assert!(told.take().is_empty());
}

#[tokio::test]
async fn what_a_host_knows_of_its_leases_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let load = || VmLeases::load(dir.path(), BootTime::now()).unwrap();
    let leases = load();
    let decided = |ids: [u8; 3], seq| Decided { authorities: ids.map(|id| HostId([id; 32])).to_vec().into(), token: FencingToken::new(0, seq) };
    for heard in [decided([1, 2, 3], 2), decided([4, 5, 6], 1), decided([7, 8, 9], 3)] {
        leases.learn(vec![(vm_key(VM), heard)]).await;
    }
    let other = LeaseKey { kind: TargetKind::Volume, name: VM.to_owned() };
    leases.learn(vec![(other.clone(), decided([4, 5, 6], 9))]).await;
    leases.set_held(VM, true).await.unwrap();
    let restarted = load();
    assert_eq!(restarted.decided(&vm_key(VM)), Some(decided([7, 8, 9], 3)), "the newest counts");
    assert!(lock(&restarted.known)[&vm_key(VM)].is_held);
    assert_eq!(restarted.decided(&other), Some(decided([4, 5, 6], 9)), "a lease of another kind has the same name");
    assert!(!lock(&restarted.known)[&other].is_held);
}

#[tokio::test]
async fn hosts_that_join_later_decide_on_a_vm_that_two_hosts_started() {
    let dir = tempfile::tempdir().unwrap();
    let pair = enrolled_pair(dir.path()).await;
    let (_, told) = runs_vm(&pair[0], dir.path(), false).await;
    let c = enrolled_witness(dir.path(), &pair).await;
    let [a, b] = &pair;
    // Until the others have recorded that the three decide alone, the owner may still count on the two that never take the microVM from each other.
    until("the three hosts decide", async || {
        [b, &c].iter().all(|host| {
            let recorded = lock(&host.vm_leases.ledger).recorded(&vm_key(VM)).cloned();
            recorded.is_some_and(|lease| lease.authorities.current.len() == AUTHORITIES && lease.authorities.next.is_none())
        })
    })
    .await;
    split(a, &[b, &c], true);
    until("the majority takes the microVM over", async || b.take_vm_lease(VM).await.is_ok()).await;
    assert_eq!(told.take(), ["pause"]);
}

#[tokio::test]
async fn a_move_goes_on_to_others_when_a_host_that_was_to_decide_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let pair = enrolled_pair(dir.path()).await;
    let _vm = runs_vm(&pair[0], dir.path(), false).await;
    let [a, b] = &pair;
    let authorities = |host: &FabricDaemon| host.vm_leases.decided(&vm_key(VM)).unwrap().authorities;
    // It is connected, but no request reaches it.
    let gone = HostId([0xee; 32]);
    let mut peer = a.peers.lock().await[&b.identity.host_id].clone();
    peer.meta.host_id = gone;
    a.cut_off.lock().unwrap().insert(gone);
    a.peers.lock().await.insert(gone, peer);
    a.enroll_peer(gone).await.unwrap();
    until("the move has begun", async || authorities(a).next.is_some()).await;

    a.revoke_peer(gone).await.unwrap();
    until("the move has ended", async || authorities(a).next.is_none()).await;
    assert_eq!(authorities(a).current.len(), 2, "two hosts are left");
    let _c = enrolled_witness(dir.path(), &pair).await;
    until("three others decide", async || {
        let Authorities { current, next, .. } = authorities(a);
        next.is_none() && current.len() == AUTHORITIES && !current.contains(&gone)
    })
    .await;
}

#[tokio::test]
async fn the_authorities_record_which_host_keeps_the_disk_warm() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, c] = &three_hosts(dir.path()).await;
    let _vm = runs_vm(a, dir.path(), false).await;
    let recorded = |host: &FabricDaemon| lock(&host.vm_leases.ledger).recorded(&vm_key(VM)).and_then(|lease| lease.standby);
    until("a standby is on record", async || {
        a.refresh_local_persistent_leases().await;
        let named = a.cluster_leases.lock().await.get(VM).and_then(|(lease, _)| lease.standby_shadow_node.clone());
        let standby = [b, c].into_iter().find(|host| Some(&host.identity.node_name) == named.as_ref());
        standby.is_some_and(|standby| [b, c].iter().all(|host| recorded(host) == Some(standby.identity.host_id)))
    })
    .await;
}

#[tokio::test]
async fn an_address_goes_only_to_the_host_that_has_the_lease() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, c] = &three_hosts(dir.path()).await;
    let _vm = runs_vm(a, dir.path(), false).await;
    b.vm_leases.learn(a.vm_leases.all_decided()).await;
    let host = |daemon: &FabricDaemon| daemon.identity.host_id;
    let has_address = async |epoch: u64| {
        a.refresh_local_persistent_leases().await;
        b.merge_vips(host(a), a.vips.records().await).await;
        let admitted = b.vips.admitted(VM).await;
        assert_ne!(admitted, Some(host(c)), "it does not have the lease");
        admitted == Some(host(a)) && b.vips.owner(VM).await.is_some_and(|owner| owner.owner_host_id == host(a) && owner.epoch > epoch)
    };
    until("the owner has the address", async || has_address(0).await).await;

    // A later epoch than that of the owner, as after a split in which this host went on alone.
    let claim = c.vips.take_over(VM, &c.identity.node_name, 40).await;
    for host in [a, b] {
        host.merge_vips(c.identity.host_id, vec![claim.clone()]).await;
    }
    assert!(!b.is_home_of(VM, host(c)).await);
    until("requests go to the owner again", async || has_address(claim.epoch).await).await;

    split(b, &[a, c], true);
    assert!(!b.is_home_of(VM, host(a)).await, "one of three authorities cannot tell");
}

/// What `to` answers when `of` sends it `op` without a payload, and what comes of it when `of` itself is to send that.
async fn cross(op: PeerFrameOp, of: &FabricDaemon, to: &FabricDaemon) -> [FabricResult<()>; 2] {
    let frame = crate::daemon::sign_peer_frame(of.identity(), 1, op, Vec::new());
    let peer = of.peers.lock().await[&to.identity.host_id].clone();
    [to.handle_peer_envelope(frame).await.map(drop), of.call_peer_entry(&peer, op, Vec::new()).await.map(drop)]
}

#[tokio::test]
async fn two_fabrics_each_have_a_vm_of_one_name() {
    let dir = tempfile::tempdir().unwrap();
    let pair = pair_of_two_fabrics(dir.path()).await;
    let mut told = Vec::new();
    for host in &pair {
        let of_host = dir.path().join(format!("guest-{}", host.identity.node_name));
        std::fs::create_dir(&of_host).unwrap();
        let (id, orders) = runs_vm(host, &of_host, false).await;
        let decided = host.vm_leases.decided(&vm_key(VM)).unwrap();
        assert_eq!(decided.authorities.all(), [host.identity.host_id].into(), "no host of the other fabric decides");
        told.push((id, orders));
    }
    for _ in 0..2 {
        for host in &pair {
            host.gossip_and_check_failover_once().await;
        }
    }
    let site = |host: &FabricDaemon| BTreeSet::from([host.identity.host_id]);
    for (host, (id, orders)) in pair.iter().zip(&told) {
        let leases = host.cluster_leases.lock().await.clone();
        assert_eq!(leases.keys().collect::<Vec<_>>(), [VM]);
        assert_eq!(leases[VM].0.owner_host_id, host.identity.host_id);
        assert_eq!(leases[VM].0.standby_shadow_node, None);
        assert_eq!(host.vips.owner(VM).await.unwrap().owner_host_id, host.identity.host_id);
        host.vm_leases.check(VM).unwrap();
        assert!(has_vm(host, id).await && orders.take().is_empty());
        host.take_arbiter("site", &site(host)).await.map(drop).unwrap();
    }

    let [a, _] = &pair;
    let moved = a.vm_migrate(VM, "b").await;
    assert!(matches!(moved, Err(FabricError::Denied(_))), "{moved:?}");
    assert!(has_vm(a, &told[0].0).await);
}

#[tokio::test]
async fn what_a_fabric_keeps_by_name_does_not_cross_into_another() {
    let ops = [
        PeerFrameOp::DurableDiskCommitRoot,
        PeerFrameOp::DurableDiskGetRoot,
        PeerFrameOp::DurableDiskPutShard,
        PeerFrameOp::RootfsBlockHashes,
        PeerFrameOp::RootfsWriteBlocks,
        PeerFrameOp::RootfsReadBlocks,
        PeerFrameOp::WorkspaceLatest,
        PeerFrameOp::WorkspaceSyncPush,
        PeerFrameOp::SessionWake,
        PeerFrameOp::GangMember,
        PeerFrameOp::LiveMigBegin,
        PeerFrameOp::CoreVmmMigBegin,
        PeerFrameOp::CoreVmmTestPaging,
        PeerFrameOp::ListenerSync,
        PeerFrameOp::UdpExchangeRemote,
        PeerFrameOp::UnixConnectRemote,
    ];
    let dir = tempfile::tempdir().unwrap();
    let [one, two] = ["one", "two"].map(|name| dir.path().join(name));
    for dir in [&one, &two] {
        std::fs::create_dir(dir).unwrap();
    }
    let ([a, b], [c, d]) = (&enrolled_pair(&one).await, &pair_of_two_fabrics(&two).await);
    for op in ops {
        for (of, to, crosses) in [(a, b, true), (c, d, false)] {
            for outcome in cross(op, of, to).await {
                // The payload is none, so a request that is let through fails for that.
                let is_refused = outcome.as_ref().is_err_and(|e| e.to_string().contains("only for hosts of one fabric"));
                assert_eq!(is_refused, !crosses, "{op:?}: {outcome:?}");
            }
        }
    }
}

#[tokio::test]
async fn the_processors_and_gpus_of_another_fabric_are_used_only_under_a_grant() {
    let ops = [
        PeerFrameOp::VmBootRemote,
        PeerFrameOp::ExecRun,
        PeerFrameOp::ExecRunProcess,
        PeerFrameOp::ExecRunProcessInput,
        PeerFrameOp::ExecBinaryRemote,
        PeerFrameOp::ExecBinaryProcessRemote,
        PeerFrameOp::PipeCutThrough,
        PeerFrameOp::GpuDispatchRemote,
        PeerFrameOp::GpuSession,
        PeerFrameOp::DeviceAttach,
    ];
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = &pair_of_two_fabrics(dir.path()).await;
    for is_granted in [false, true] {
        if is_granted {
            crate::peering::tests::grant(a, b).await;
        }
        for op in ops {
            for (of, to) in [(a, b), (b, a)] {
                for outcome in cross(op, of, to).await {
                    // The payload is none, so a request that is let through fails for that.
                    let is_refused = outcome.as_ref().is_err_and(|e| e.to_string().contains("no peering grant is in force"));
                    assert_eq!(is_refused, !is_granted, "{op:?}: {outcome:?}");
                }
            }
        }
    }
}

#[tokio::test]
async fn a_command_of_another_fabric_gets_no_root_filesystem_by_the_name_of_its_microvm() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = &pair_of_two_fabrics(dir.path()).await;
    crate::peering::tests::grant(a, b).await;
    let request = crate::daemon::ExecRunPayload {
        command: vec!["/bin/true".into()],
        timeout_secs: 1,
        workspace_manifest: None,
        source_vm_name: Some(VM.into()),
        rootfs_digest: None,
        rootfs_epoch: None,
        env: None,
        cwd: None,
        gpu_native: None,
        exec_id: None,
        process: None,
        stdin: None,
        attestation: None,
    };
    let payload = minicbor::to_vec(request).unwrap();
    let frame = crate::daemon::sign_peer_frame(a.identity(), 1, PeerFrameOp::ExecRun, payload);
    let why = b.handle_peer_envelope(frame).await.unwrap_err().to_string();
    assert!(why.contains("the root filesystem of 'app' is only for hosts of one fabric"), "{why}");
}

#[tokio::test]
async fn a_host_takes_nothing_over_that_a_member_tells_of_another_fabric() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b, c] = &three_hosts(dir.path()).await;
    let _vm = runs_vm(c, dir.path(), false).await;
    c.refresh_local_persistent_leases().await;
    let news = || async {
        let lease = c.cluster_leases.lock().await[VM].0.clone();
        ClusterLeaseSyncPayload { leases: vec![lease], vips: c.vips.records().await, ..ClusterLeaseSyncPayload::default() }
    };
    let host = |daemon: &FabricDaemon| daemon.identity.host_id;
    a.merge_cluster_lease_sync(host(b), news().await).await;
    assert!(a.cluster_leases.lock().await.contains_key(VM));

    // It says so when it connects again.
    let mut peer = a.peers.lock().await[&host(c)].clone();
    peer.meta.fabric_id = Some(ELSEWHERE);
    a.add_peer(peer).await;
    assert!(a.cluster_leases.lock().await.is_empty());
    for sender in [b, c] {
        let answer = a.merge_cluster_lease_sync(host(sender), news().await).await;
        assert!(a.cluster_leases.lock().await.is_empty(), "from {}", sender.identity.node_name);
        assert!(answer.leases.is_empty());
    }
}

#[tokio::test]
async fn a_vm_runs_on_when_its_authorities_turn_out_to_be_of_other_fabrics() {
    let dir = tempfile::tempdir().unwrap();
    let hosts = three_hosts(dir.path()).await;
    let [a, b, c] = &hosts;
    let (id, told) = runs_vm(a, dir.path(), false).await;
    for (one, other) in [(a, b), (a, c), (b, a), (c, a)] {
        one.authorized_peers.hear_fabric(other.identity.host_id, ELSEWHERE).await.unwrap();
    }
    until("the host decides alone", async || {
        a.vm_leases.decided(&vm_key(VM)).unwrap().authorities.all() == [a.identity.host_id].into()
    })
    .await;
    split(a, &[b, c], true);
    a.apply_vm_leases_once().await;
    a.vm_leases.check(VM).unwrap();
    assert!(has_vm(a, &id).await);
    assert!(told.take().is_empty(), "its processors never stopped");
}

#[tokio::test]
async fn a_host_that_waited_for_one_of_another_fabric_decides_alone_once_it_knows() {
    let dir = tempfile::tempdir().unwrap();
    let [a, b] = &pair_of_two_fabrics(dir.path()).await;
    let never_heard = HostId([0xee; 32]);
    a.enroll_peer(never_heard).await.unwrap();
    assert!(a.take_vm_lease(VM).await.is_err(), "that host may be of this fabric");
    assert!(lock(&a.vm_leases.ledger).recorded(&vm_key(VM)).is_some(), "this host voted for itself");
    a.authorized_peers.hear_fabric(never_heard, b.identity.fabric_id).await.unwrap();
    a.take_vm_lease(VM).await.unwrap();
}
