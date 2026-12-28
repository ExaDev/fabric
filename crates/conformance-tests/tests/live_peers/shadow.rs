//! A session whose node keeps a shadow of it at a second node, which goes on with the session when the first goes down. A third node is the witness.

use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};
use fabric_node::shadow_live::ShadowLiveStatus;

use crate::migrate::{SESSION, boot_id, count, start};
use crate::support::{Fleet, Node, eventually};

/// The shortest pause between two epochs that the first node is asked for, in milliseconds.
const EPOCH_MS: u64 = 50;
/// Writes over the same data a few times, so that later epochs have to carry pages that earlier ones had, and leaves a digest of the last.
const REWRITE: &str = "for i in 1 2 3 4; do dd if=/dev/urandom of=/run/data bs=1M count=8 conv=notrunc 2> /dev/null; sleep 0.2; done; sha256sum /run/data";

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
    let shown = count(&fleet.app, &session.id).await.expect("the session shows its count");
    fleet.app.stop();

    eventually("the shadow to take over", || async { fleet.peer.vm_named(SESSION).await.is_some() }).await;
    let shadow = fleet.peer.vm_named(SESSION).await.unwrap();
    eventually("the session to answer at the shadow", || async { count(&fleet.peer, &shadow).await.is_some() }).await;
    let resumed = count(&fleet.peer, &shadow).await.unwrap();
    assert!(resumed >= shown, "the session has shown {shown}, and its shadow is at {resumed}");
    assert_eq!(boot_id(&fleet.peer, &shadow).await, session.boot_id);
    assert_eq!(fleet.peer.sh(&shadow, "sha256sum /run/data").await, digest);
    eventually("the count to go on", || async { count(&fleet.peer, &shadow).await.is_some_and(|count| count > resumed) }).await;
}
