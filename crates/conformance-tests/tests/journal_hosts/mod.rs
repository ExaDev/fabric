//! Hosts for the tests of the journal of small CAS objects.

use std::path::Path;

use fabric_node::daemon::{DaemonConfig, FabricDaemon};

/// `count` daemons that are all enrolled with each other, with their state in `dir` and their sockets in `sockets`, which has to have a short path.
pub async fn enrolled(count: usize, dir: &Path, sockets: &Path) -> Vec<FabricDaemon> {
    let mut daemons: Vec<FabricDaemon> = Vec::new();
    for name in (0..count).map(|number| number.to_string()) {
        let config = DaemonConfig {
            state_dir: dir.join(&name),
            socket_path: sockets.join(&name),
            node_name: name,
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            bootstrap_peers: Vec::new(),
        };
        let daemon = FabricDaemon::start(config).await.unwrap();
        for other in &daemons {
            other.enroll_peer(daemon.identity().host_id).await.unwrap();
            daemon.enroll_peer(other.identity().host_id).await.unwrap();
            daemon.join_peer(&other.listen_addr().to_string()).await.unwrap();
        }
        daemons.push(daemon);
    }
    daemons
}
