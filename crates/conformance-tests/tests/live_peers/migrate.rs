//! A session that moves from one node to another while it runs. Both nodes are on this host, and stand for two hosts.

use std::fs;
use std::time::Duration;

use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};

use crate::support::{Fleet, Node, eventually, until_every};

const SESSION: &str = "mover";
/// How long a move and the death of its target take at most.
const ENDS_WITHIN: Duration = Duration::from_secs(300);
/// How often to look for the moment that the target has begun to receive the session, which is short before the move ends.
const LOOK: Duration = Duration::from_millis(2);

/// A program in the background that counts in the memory of the session, once for each second.
const COUNTER: &str = "sh -c 'i=0; while :; do i=$((i+1)); echo $i > /run/count.new; mv /run/count.new /run/count; sleep 1; done' > /dev/null 2>&1 < /dev/null &";

/// The session that moves, and what it shows of its own start.
struct Session {
    id: String,
    boot_id: String,
    count: u64,
    /// The workspace, which has to last as long as the session.
    _workspace: tempfile::TempDir,
}

/// Where the count of the session has got to.
async fn count(node: &Node, vm: &str) -> Option<u64> {
    let output = node.exec(vm, "/", &["/bin/cat", "/run/count"], None, None).await;
    output.stdout.trim().parse().ok()
}

async fn boot_id(node: &Node, vm: &str) -> String {
    node.sh(vm, "cat /proc/sys/kernel/random/boot_id").await
}

/// Start the session on the first node, and wait until it has counted.
async fn start(fleet: &Fleet) -> Session {
    let (id, workspace) = fleet.session(SESSION).await;
    fleet.app.sh(&id, COUNTER).await;
    eventually("the count of the session to start", || async { count(&fleet.app, &id).await.is_some_and(|count| count >= 3) }).await;
    let count = count(&fleet.app, &id).await.unwrap();
    Session { boot_id: boot_id(&fleet.app, &id).await, id, count, _workspace: workspace }
}

fn migrate(session: &Session, target: &Node) -> DaemonControlReq {
    DaemonControlReq::VmMigrate { vm_id_hex: session.id.clone(), target_peer: target.name.clone() }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn a_running_session_moves_to_another_node_and_goes_on_there() {
    let fleet = Fleet::start().await;
    let session = start(&fleet).await;

    let moved = fleet.app.ask(migrate(&session, &fleet.peer)).await;
    let DaemonControlResp::VmMigrated { old_vm_id_hex, new_vm_id_hex, target_node, live_precopy, .. } = moved else {
        panic!("{moved:?}");
    };
    assert_eq!((old_vm_id_hex.as_str(), target_node.as_str(), live_precopy), (session.id.as_str(), "node-b", Some(true)));

    // It is at the target, and no longer at the source.
    assert_eq!(fleet.peer.vm_named(SESSION).await, Some(new_vm_id_hex.clone()));
    assert_ne!(fleet.app.vm_named(SESSION).await, Some(old_vm_id_hex));

    // It is the same boot of the same guest, whose program counts on from where it was: a session that restarted would be at another boot and count from one.
    assert_eq!(boot_id(&fleet.peer, &new_vm_id_hex).await, session.boot_id);
    eventually("the count to go on at the target", || async { count(&fleet.peer, &new_vm_id_hex).await.is_some_and(|count| count > session.count) }).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn a_session_goes_on_at_its_node_when_the_target_of_a_move_goes_down() {
    let fleet = Fleet::start().await;
    let session = start(&fleet).await;

    // The target goes down as soon as it has the directory in which it receives the session, and so before the move can end.
    let receives = || {
        let mut machines = fs::read_dir(fleet.peer.state().join("ch-vms")).into_iter().flatten().flatten();
        machines.any(|machine| machine.path().join("mig-snap").exists())
    };
    let goes_down = async {
        until_every(LOOK, "the target to begin to receive the session", receives).await;
        fleet.peer.stop();
    };
    let both = tokio::time::timeout(ENDS_WITHIN, async { tokio::join!(fleet.app.ask(migrate(&session, &fleet.peer)), goes_down) });
    let (answer, ()) = both.await.expect("the move did not end");
    assert!(matches!(answer, DaemonControlResp::Error { .. }), "the move did not fail: {answer:?}");

    // The session is where it was, and the guest has not started again.
    assert_eq!(fleet.app.vm_named(SESSION).await, Some(session.id.clone()));
    assert_eq!(boot_id(&fleet.app, &session.id).await, session.boot_id);
    eventually("the count to go on at the source", || async { count(&fleet.app, &session.id).await.is_some_and(|count| count > session.count) }).await;
}
