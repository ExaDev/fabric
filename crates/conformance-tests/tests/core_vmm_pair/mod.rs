//! Two nodes that move microVMs of `core.vmm` between them.

use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, DaemonStatusReport};

use crate::core_vmm_guest::Node;

async fn status(node: &Node) -> DaemonStatusReport {
    match node.ask(DaemonControlReq::Status).await {
        DaemonControlResp::Status(status) => status,
        other => panic!("{other:?}"),
    }
}

/// Start the nodes `source` and `target`, which are enrolled with each other and connected.
pub async fn start_pair() -> (Node, Node) {
    let (source, target) = (Node::start("source").await, Node::start("target").await);
    for (node, peer) in [(&source, &target), (&target, &source)] {
        let host_id_hex = status(peer).await.host_id_hex;
        let request = DaemonControlReq::EnrollPeer { host_id_hex, owner: None, signed: None, fabric: None };
        let answer = node.ask(request).await;
        assert!(matches!(answer, DaemonControlResp::EnrolledPeers(_)), "{answer:?}");
    }
    let joined = source.ask(DaemonControlReq::JoinPeer { addr: status(&target).await.listen_addr }).await;
    assert!(matches!(joined, DaemonControlResp::Joined(_)), "{joined:?}");
    (source, target)
}
