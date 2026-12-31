//! A session whose node keeps a shadow of it at a second node, which goes on with the session when the first goes down. A third node is the witness.

use std::fs;
use std::path::Path;

use conformance_tests::workspace_mounts::workspace_mounts;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};
use fabric_node::shadow_live::ShadowLiveStatus;

use crate::migrate::{SESSION, boot_id, count, start};
use crate::support::{Fleet, Node, eventually, until};

/// The shortest pause between two epochs that the first node is asked for, in milliseconds.
const EPOCH_MS: u64 = 50;
/// How many steps of [`STEPPER`] the shadow has to go on for.
const STEPS: u64 = 20;
/// Writes over the same data a few times, so that later epochs have to carry pages that earlier ones had, and leaves a digest of the last.
const REWRITE: &str = "for i in 1 2 3 4; do dd if=/dev/urandom of=/run/data bs=1M count=8 conv=notrunc 2> /dev/null; sleep 0.2; done; sha256sum /run/data";

/// What the workspace has before there is a shadow.
const WORKSPACE: &str = "cd /workspace; mkdir -p dir/sub; echo kept > dir/kept; echo gone > dir/gone; echo one > linked; ln linked dir/name; ln -s dir/kept link; dd if=/dev/urandom of=large bs=1M count=8 2> /dev/null; chown 1234:1235 dir/kept; chmod 640 dir/kept";
/// Changes of every kind that a guest can make there, while the epochs go on.
const CHANGE: &str = "cd /workspace; mv dir/sub moved; mkdir -p new/deep; rm dir/gone; echo two >> dir/name; ln linked new/third; chmod 600 linked; ln -sf new link; printf patched | dd of=large bs=1 seek=5000000 conv=notrunc 2> /dev/null; chown 77:78 moved; mv dir/kept new/deep/kept";
/// Prints all of the workspace but the file that [`STEPPER`] writes.
const SHOW: &str = "cd /workspace; find . ! -name step | sort | while read -r path; do if [ -h \"$path\" ]; then echo \"$path -> $(readlink \"$path\")\"; elif [ -d \"$path\" ]; then stat -c '%n %F %a %u:%g' \"$path\"; else stat -c '%n %F %a %u:%g %h %s' \"$path\"; sha256sum < \"$path\"; fi; done";
/// Writes a number to a file of the workspace and reads it back before it writes the next, and notes when it is another. The number is in the memory of the program too, so memory and workspace of two moments do not agree.
const STEPPER: &str = "echo 0 > /workspace/step; sh -c 'i=0; while :; do read=$(cat /workspace/step); [ \"$read\" = $i ] || echo \"$read in place of $i\" >> /run/wrong; i=$((i+1)); echo $i > /workspace/step; echo $i > /run/step.new; mv /run/step.new /run/step; sleep 0.02; done' > /dev/null 2>&1 < /dev/null &";

/// Whether a directory in `workspaces` has the file `name`.
fn is_below(workspaces: &Path, name: &str) -> bool {
    fs::read_dir(workspaces).into_iter().flatten().flatten().any(|workspace| workspace.path().join(name).exists())
}

/// How far [`STEPPER`] has got in the microVM `vm`, and what it found wrong.
async fn steps(node: &Node, vm: &str) -> (u64, String) {
    let shown = node.sh(vm, "cat /run/step; if [ -e /run/wrong ]; then cat /run/wrong; fi").await;
    let (step, wrong) = shown.split_once('\n').unwrap();
    (step.parse().unwrap(), wrong.to_owned())
}

pub async fn shadow_of_session(node: &Node) -> Option<ShadowLiveStatus> {
    match node.ask(DaemonControlReq::VmShadowStatus { vm_name: Some(SESSION.into()) }).await {
        DaemonControlResp::VmShadowStatus(sessions) => sessions.into_iter().next(),
        other => panic!("{}: {other:?}", node.name),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn a_shadow_goes_on_with_all_that_its_session_has_shown() {
    let fleet = Fleet::start().await;
    let witness = Node::start("node-c", &[]).await;
    fleet.app.join(&witness).await;
    fleet.peer.join(&witness).await;
    let session = start(&fleet).await;
    fleet.app.sh(&session.id, WORKSPACE).await;
    fleet.app.sh(&session.id, STEPPER).await;
    // The guest has a mount, which takes its requests from a ring.
    assert!(!workspace_mounts(&fleet.app.state()).is_empty());
    let threads = fs::read_dir(format!("/proc/{}/task", fleet.app.process())).unwrap();
    let names: Vec<_> = threads.map(|thread| fs::read_to_string(thread.unwrap().path().join("comm")).unwrap_or_default()).collect();
    assert!(names.iter().any(|name| name.trim() == "fuse-ring"), "{names:?}");

    let enable = DaemonControlReq::VmShadowEnable {
        vm_name: SESSION.into(),
        shadow_peer: fleet.peer.name.clone(),
        epoch_ms: EPOCH_MS,
        writable_layer2: false,
        bmc_pdu_fence: false,
    };
    let enabled = fleet.app.ask(enable).await;
    assert!(matches!(enabled, DaemonControlResp::VmShadowStatus(_)), "{enabled:?}");
    eventually("the epochs to go on", || async { shadow_of_session(&fleet.app).await.is_some_and(|status| status.committed_epoch >= 5) }).await;

    // What a command prints leaves the first node only once the shadow has the epoch that covers it.
    let digest = fleet.app.sh(&session.id, REWRITE).await;
    fleet.app.sh(&session.id, CHANGE).await;
    // The owner of the host changes something too, which the guest has no part in.
    fs::write(session.workspace.path().join("of the host"), "edited").unwrap();
    until("the shadow to have the file of the host", || is_below(&fleet.peer.state().join("workspaces"), "of the host")).await;
    let workspace = fleet.app.sh(&session.id, SHOW).await;
    let (step, wrong) = steps(&fleet.app, &session.id).await;
    assert_eq!(wrong, "");
    let shown = count(&fleet.app, &session.id).await.expect("the session shows its count");
    fleet.app.stop();

    eventually("the shadow to take over", || async { fleet.peer.vm_named(SESSION).await.is_some() }).await;
    let shadow = fleet.peer.vm_named(SESSION).await.unwrap();
    eventually("the session to answer at the shadow", || async { count(&fleet.peer, &shadow).await.is_some() }).await;
    let resumed = count(&fleet.peer, &shadow).await.unwrap();
    assert!(resumed >= shown, "the session has shown {shown}, and its shadow is at {resumed}");
    assert_eq!(boot_id(&fleet.peer, &shadow).await, session.boot_id);
    assert_eq!(fleet.peer.sh(&shadow, "sha256sum /run/data").await, digest);
    assert_eq!(fleet.peer.sh(&shadow, SHOW).await, workspace);
    let mut went_on = 0;
    while went_on <= step + STEPS {
        let wrong;
        (went_on, wrong) = steps(&fleet.peer, &shadow).await;
        assert_eq!(wrong, "", "the workspace of the shadow is not the one of its memory");
    }
    eventually("the count to go on", || async { count(&fleet.peer, &shadow).await.is_some_and(|count| count > resumed) }).await;
}
