//! What the node of a session does with it when it has no majority of its voters. The other two nodes, its shadow and its witness, are stopped and not ended, as hosts are that the network has cut off: they can decide anything, and the first node hears nothing of it.

use std::path::Path;
use std::time::Duration;

use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};
use fabric_vmm::cloud_hypervisor::ChApiClient;

use crate::migrate::{SESSION, start};
use crate::shadow::shadow_of_session;
use crate::support::{Fleet, Node, eventually};

/// How often to look at the processors of the microVM, and how many times in a row they have to be stopped. An epoch stops them too, but for far less than all of these.
const LOOK: Duration = Duration::from_millis(100);
const LOOKS: u32 = 30;

/// The VMM of the microVM `vm` of `node`.
fn vmm(node: &Node, vm: &str) -> ChApiClient {
    ChApiClient::new(node.state().join("ch-vms").join(vm).join("ch-api.sock"))
}

async fn is_paused(vmm: &ChApiClient) -> bool {
    match vmm.vm_info().await.unwrap()["state"].as_str() {
        Some("Paused") => true,
        Some("Running") => false,
        other => panic!("unexpected state {other:?}"),
    }
}

/// Whether the processors stay stopped for longer than an epoch stops them.
async fn stays_paused(vmm: &ChApiClient) -> bool {
    for _ in 0..LOOKS {
        if !is_paused(vmm).await {
            return false;
        }
        tokio::time::sleep(LOOK).await;
    }
    true
}

/// The shadow may go on without asking a node that it cannot reach. So that node stops the session by itself, and only then: one voter less does not stop it. A host of another fabric, linked to both as the witness is, neither keeps the session from its shadow nor counts as a voter.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn a_session_stops_with_the_majority_of_its_voters_and_goes_on_with_it() {
    let fleet = Fleet::start().await;
    let witness = Node::start("node-c", &[]).await;
    fleet.app.join(&witness).await;
    fleet.peer.join(&witness).await;
    let foreign = Node::start("node-d", &[("FABRIC_ID", Path::new("5a5a5a5a5a"))]).await;
    fleet.app.join(&foreign).await;
    fleet.peer.join(&foreign).await;
    let session = start(&fleet).await;
    let vmm = vmm(&fleet.app, &session.id);

    let enable = DaemonControlReq::VmShadowEnable {
        vm_name: SESSION.into(),
        shadow_peer: fleet.peer.name.clone(),
        epoch_ms: 50,
        writable_layer2: false,
        bmc_pdu_fence: false,
    };
    let enabled = fleet.app.ask(enable).await;
    assert!(matches!(enabled, DaemonControlResp::VmShadowStatus(_)), "{enabled:?}");
    let epoch = || async { shadow_of_session(&fleet.app).await.map_or(0, |status| status.committed_epoch) };
    eventually("the epochs to go on", || async { epoch().await >= 5 }).await;

    witness.signal("STOP");
    let before = epoch().await;
    assert!(!stays_paused(&vmm).await, "the shadow alone renews the lease");
    eventually("the epochs to go on without the witness", || async { epoch().await > before + 5 }).await;

    fleet.peer.signal("STOP");
    // The host of the other fabric still answers.
    eventually("the session to stop without a majority", || stays_paused(&vmm)).await;

    witness.signal("CONT");
    eventually("the session to go on with a majority", || async { !is_paused(&vmm).await }).await;
}
