//! A session that moves from one node to another while it runs. Both nodes are on this host, and stand for two hosts.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use fabric_checkpoint::{CHECKPOINT_ABI, CheckpointDag, CheckpointNode};
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};

use crate::support::{Fleet, Node, eventually, until, until_every};

pub const SESSION: &str = "mover";
/// How long a move and the death of its target take at most.
const ENDS_WITHIN: Duration = Duration::from_secs(300);
/// How often to look for the moment that the target has begun to receive the session, which is short before the move ends.
const LOOK: Duration = Duration::from_millis(2);

/// A program in the background that counts in the memory of the session, once for each second.
const COUNTER: &str = "sh -c 'i=0; while :; do i=$((i+1)); echo $i > /run/count.new; mv /run/count.new /run/count; sleep 1; done' > /dev/null 2>&1 < /dev/null &";

/// Copies a file until it is told to stop, without its first bytes, of which each copy lacks one more. So no page of a copy is like that page of another.
const COPIER: &str = "head -c 1048576 /dev/urandom > /run/source; mkdir /run/copies; sh -c 'i=1; while [ ! -e /run/stop ]; do tail -c +$i /run/source > /run/copy && mv /run/copy /run/copies/$i; rm -f /run/copies/$((i-32)); i=$((i+1)); sleep 0.1; done; touch /run/stopped' > /dev/null 2>&1 < /dev/null &";
/// Prints how many copies there are, and which of them are wrong.
const CHECK: &str = "touch /run/stop; until [ -e /run/stopped ]; do sleep 0.1; done; cd /run/copies; ls | wc -l; for i in $(ls); do [ \"$(tail -c +$i /run/source | sha256sum)\" = \"$(sha256sum < $i)\" ] || echo $i is wrong; done";

/// The session that moves, and what it shows of its own start.
pub struct Session {
    pub id: String,
    pub boot_id: String,
    pub count: u64,
    /// The workspace on the host, which has to last as long as the session.
    pub workspace: tempfile::TempDir,
}

/// Where the count of the session has got to.
pub async fn count(node: &Node, vm: &str) -> Option<u64> {
    let output = node.exec(vm, "/", &["/bin/cat", "/run/count"], None, None).await;
    output.stdout.trim().parse().ok()
}

pub async fn boot_id(node: &Node, vm: &str) -> String {
    node.sh(vm, "cat /proc/sys/kernel/random/boot_id").await
}

/// Start the session on the first node, and wait until it has counted.
pub async fn start(fleet: &Fleet) -> Session {
    let (id, workspace) = fleet.session(SESSION).await;
    fleet.app.sh(&id, COUNTER).await;
    eventually("the count of the session to start", || async { count(&fleet.app, &id).await.is_some_and(|count| count >= 3) }).await;
    let count = count(&fleet.app, &id).await.unwrap();
    Session { boot_id: boot_id(&fleet.app, &id).await, id, count, workspace }
}

/// The last checkpoint of the session that `node` has.
fn checkpoint(node: &Node) -> Option<CheckpointNode> {
    let dag = CheckpointDag::open(node.state(), CheckpointDag::DEFAULT_RING_CAP).unwrap();
    dag.latest_for_session(SESSION).cloned()
}

fn migrate(session: &Session, target: &Node) -> DaemonControlReq {
    DaemonControlReq::VmMigrate { vm_id_hex: session.id.clone(), target_peer: target.name.clone() }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn a_running_session_moves_to_another_node_and_goes_on_there() {
    let fleet = Fleet::start().await;
    let session = start(&fleet).await;
    fleet.app.sh(&session.id, COPIER).await;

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

    // Nothing that it wrote on the way is lost.
    let copies = fleet.peer.sh(&new_vm_id_hex, CHECK).await;
    assert!(copies.trim().parse::<u32>().is_ok_and(|count| count > 1), "{copies}");

    // What it went on from is a checkpoint at the target.
    until("the checkpoint of the move", || checkpoint(&fleet.peer).is_some()).await;
    let checkpoint = checkpoint(&fleet.peer).unwrap();
    assert_eq!(checkpoint.metadata[CHECKPOINT_ABI], "KvmDirtyRam");
    let tree: String = checkpoint.cas_root.0.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(fleet.peer.state().join("checkpoints/snapshots/trees").join(tree + ".cbor").exists());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn a_session_that_returns_to_a_node_is_sent_less_than_half_as_much_as_at_first() {
    /// `docs/architecture.md`, Section 3, estimates that digests spare a move at least one page in this many.
    const SPARED: u64 = 2;

    /// Move the session from `from` to `to`, and return its id there and how many pages went whole.
    async fn go(from: &Node, to: &Node, vm: String) -> (String, u64) {
        let moved = from.ask(DaemonControlReq::VmMigrate { vm_id_hex: vm, target_peer: to.name.clone() }).await;
        let DaemonControlResp::VmMigrated { new_vm_id_hex, dirty_pages_transferred, known_page_bytes, .. } = moved else {
            panic!("{moved:?}");
        };
        println!("{} pages went whole, and the digests of {} bytes", dirty_pages_transferred.unwrap(), known_page_bytes.unwrap());
        (new_vm_id_hex, dirty_pages_transferred.unwrap())
    }

    let fleet = Fleet::start().await;
    let session = start(&fleet).await;
    let (at_peer, first) = go(&fleet.app, &fleet.peer, session.id.clone()).await;
    // The peer puts the memory in its store after it has started the session.
    until("the checkpoint of the move", || checkpoint(&fleet.peer).is_some()).await;
    let (at_home, _) = go(&fleet.peer, &fleet.app, at_peer).await;
    let (at_peer, again) = go(&fleet.app, &fleet.peer, at_home).await;
    assert!(again * SPARED < first, "{first} pages at first, and {again} on the return");

    // What it was not sent is what it had.
    assert_eq!(boot_id(&fleet.peer, &at_peer).await, session.boot_id);
    eventually("the count to go on", || async { count(&fleet.peer, &at_peer).await.is_some_and(|count| count > session.count) }).await;
}

/// Move the session, do `disturb` to the directory in which the target receives it as soon as that is there, and so before the move can end, and see that the session goes on at its node.
async fn goes_on_after_a_failed_move(fleet: &Fleet, disturb: impl FnOnce(&Path)) -> Session {
    let session = start(fleet).await;
    let receives = || {
        let machines = fs::read_dir(fleet.peer.state().join("ch-vms")).into_iter().flatten().flatten();
        machines.map(|machine| machine.path().join("mig-snap")).find(|snapshot| snapshot.exists())
    };
    let disturbed = async {
        until_every(LOOK, "the target to begin to receive the session", || receives().is_some()).await;
        disturb(&receives().unwrap());
    };
    let both = tokio::time::timeout(ENDS_WITHIN, async { tokio::join!(fleet.app.ask(migrate(&session, &fleet.peer)), disturbed) });
    let (answer, ()) = both.await.expect("the move did not end");
    assert!(matches!(answer, DaemonControlResp::Error { .. }), "the move did not fail: {answer:?}");

    // The session is where it was, and the guest has not started again.
    assert_eq!(fleet.app.vm_named(SESSION).await, Some(session.id.clone()));
    assert_eq!(boot_id(&fleet.app, &session.id).await, session.boot_id);
    eventually("the count to go on at the source", || async { count(&fleet.app, &session.id).await.is_some_and(|count| count > session.count) }).await;
    session
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn a_session_goes_on_at_its_node_when_the_target_of_a_move_goes_down() {
    let fleet = Fleet::start().await;
    goes_on_after_a_failed_move(&fleet, |_| fleet.peer.stop()).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn a_session_goes_on_at_its_node_when_the_target_has_all_of_it_and_cannot_run_it() {
    let fleet = Fleet::start().await;
    // The target writes the configuration to this place last, and starts the session from it.
    let session = goes_on_after_a_failed_move(&fleet, |snapshot| fs::create_dir(snapshot.join("config.json")).unwrap()).await;
    assert!(fleet.peer.vm_named(SESSION).await.is_none_or(|vm| vm == session.id), "the target has the session too");
}

/// Delays everything that the nodes say to each other until it is dropped.
struct SlowLink;

impl SlowLink {
    /// Each direction takes half of a round trip of 50 ms. The queue has room for all that is on its way.
    fn new() -> Self {
        let added = Command::new("tc").args("qdisc add dev lo root netem delay 25ms limit 100000".split(' ')).status().unwrap();
        assert!(added.success(), "tc: {added}");
        Self
    }
}

impl Drop for SlowLink {
    fn drop(&mut self) {
        let removed = Command::new("tc").args("qdisc del dev lo root".split(' ')).status();
        if !removed.as_ref().is_ok_and(std::process::ExitStatus::success) {
            eprintln!("the link stays slow: {removed:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn i6_a_session_moves_over_a_link_that_is_too_slow_for_a_shadow() {
    let _link = SlowLink::new();
    let fleet = Fleet::start().await;
    let session = start(&fleet).await;
    fleet.app.sh(&session.id, COPIER).await;

    let enable = DaemonControlReq::VmShadowEnable {
        vm_name: SESSION.into(),
        shadow_peer: fleet.peer.name.clone(),
        epoch_ms: 100,
        writable_layer2: false,
        bmc_pdu_fence: false,
    };
    let refused = fleet.app.ask(enable).await;
    let DaemonControlResp::Error { message } = &refused else { panic!("{refused:?}") };
    assert!(message.contains("direct LAN") || message.contains("RTT < 2 ms"), "{message}");

    let moved = fleet.app.ask(migrate(&session, &fleet.peer)).await;
    let DaemonControlResp::VmMigrated { new_vm_id_hex, live_precopy, precopy_rounds, dirty_pages_transferred, pause_ms, .. } = moved else {
        panic!("{moved:?}");
    };
    println!("{dirty_pages_transferred:?} pages in {precopy_rounds:?} rounds, and a pause of {pause_ms:?} ms on this host");
    assert_eq!(live_precopy, Some(true));
    assert_eq!(boot_id(&fleet.peer, &new_vm_id_hex).await, session.boot_id);
    eventually("the count to go on at the target", || async { count(&fleet.peer, &new_vm_id_hex).await.is_some_and(|count| count > session.count) }).await;
    let copies = fleet.peer.sh(&new_vm_id_hex, CHECK).await;
    assert!(copies.trim().parse::<u32>().is_ok_and(|count| count > 1), "{copies}");
}
