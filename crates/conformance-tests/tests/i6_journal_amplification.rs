//! What a small object costs the disks of the three hosts that journal it, by the count of the kernel. That count is of the whole process, which runs the three daemons, so this file has one test.
#![cfg(target_os = "linux")]

use std::fs;

use fabric_node::daemon::{DaemonConfig, FabricDaemon};

const OBJECT: usize = 4096;
const OBJECTS: u64 = 128;
const GROUP: u64 = 16;
/// The hosts that can be lost without the loss of a journalled object, as in `1 + m`.
const M: u64 = 2;

/// Bytes that this process has caused to be sent to a disk.
fn written() -> u64 {
    let io = fs::read_to_string("/proc/self/io").unwrap();
    let count = io.lines().find_map(|line| line.strip_prefix("write_bytes: ")).unwrap();
    count.parse().unwrap()
}

/// The bytes for each byte of a group of objects, of which `costs` has the bytes for each.
fn amplification(costs: &[u64]) -> u64 {
    costs.iter().sum::<u64>() / (GROUP * OBJECT as u64)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_small_object_costs_the_same_however_many_came_before_it() {
    // Not the directory for temporary files, which may be in memory.
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    // The path of a socket is short.
    let sockets = tempfile::tempdir().unwrap();
    let mut daemons: Vec<FabricDaemon> = Vec::new();
    for name in ["a", "b", "c"] {
        let config = DaemonConfig {
            state_dir: dir.path().join(name),
            node_name: name.into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: sockets.path().join(name),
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

    let mut costs = Vec::new();
    for object in 0..OBJECTS {
        let object = object.to_le_bytes().repeat(OBJECT / 8);
        let before = written();
        let (_, _, copies) = daemons[0].cas_put(&object).await.unwrap();
        costs.push(written() - before);
        assert_eq!(u64::from(copies), M);
    }
    let group = GROUP as usize;
    let (first, last) = (amplification(&costs[..group]), amplification(&costs[costs.len() - group..]));
    println!("{first} bytes for each byte at first, {last} at last");
    // The kernel counts nothing for a file system in memory.
    assert!(first > M, "{costs:?}");
    // One byte for what the daemons write besides.
    assert!(last <= first + 1, "{costs:?}");
    for daemon in &daemons {
        daemon.shutdown();
    }
}
