//! `fabricd` reserves a gang across hosts through its control socket, and only while a majority of the authorities of the lease answers.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use fabric_node::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, send_daemon_request,
};
use fabric_node::gang::{GangPlacement, GangRequest};

const NAMES: [&str; 3] = ["alpha", "beta", "gamma"];

fn socket(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.sock"))
}

/// Three daemons that know each other, each of them an authority of every lease.
async fn three_daemons(dir: &Path) -> Vec<FabricDaemon> {
    conformance_tests::found_one_fabric(NAMES.map(|name| dir.join(name)));
    let mut daemons = Vec::new();
    for name in NAMES {
        let config = DaemonConfig {
            state_dir: dir.join(name),
            node_name: name.into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: socket(dir, name),
            bootstrap_peers: Vec::new(),
        };
        daemons.push(FabricDaemon::start(config).await.unwrap());
    }
    for one in &daemons {
        for other in &daemons {
            if one.identity().host_id != other.identity().host_id {
                one.enroll_peer(other.identity().host_id).await.unwrap();
            }
        }
    }
    for one in &daemons {
        for other in &daemons {
            if one.identity().host_id != other.identity().host_id {
                one.join_peer(&other.listen_addr().to_string()).await.unwrap();
            }
        }
    }
    daemons
}

async fn reserve(dir: &Path, at: &str, request: GangRequest) -> Result<GangPlacement, String> {
    match send_daemon_request(&socket(dir, at), &DaemonControlReq::GangReserve(request)).await.unwrap() {
        DaemonControlResp::GangReserved(placed) => Ok(placed),
        DaemonControlResp::Error { message } => Err(message),
        other => panic!("{other:?}"),
    }
}

/// The names of the daemons that hold room for a microVM.
fn with_room(daemons: &[FabricDaemon]) -> BTreeSet<String> {
    let metas = daemons.iter().map(FabricDaemon::local_meta);
    metas.filter(|meta| meta.guests.unwrap().cpu_used_millis > 0).map(|meta| meta.node_name).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gang_spans_two_hosts_and_needs_a_majority() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let daemons = three_daemons(dir).await;
    let gang = |members: &[&str]| GangRequest {
        members: members.iter().map(ToString::to_string).collect(),
        vcpus: 1,
        memory_bytes: 256 << 20,
        runtime_id: daemons[0].local_meta().runtimes.unwrap().swap_remove(0),
        hold_ms: 10 * 60 * 1_000,
    };

    let placed = reserve(dir, "alpha", gang(&["one", "two"])).await.unwrap();
    let nodes: BTreeSet<String> = placed.nodes.iter().cloned().collect();
    assert_eq!(nodes.len(), 2, "{placed:?}");
    assert_eq!(with_room(&daemons), nodes);
    let release = DaemonControlReq::GangRelease { gang_id: placed.gang_id };
    assert_eq!(send_daemon_request(&socket(dir, "alpha"), &release).await.unwrap(), DaemonControlResp::Ack);
    assert!(with_room(&daemons).is_empty());

    let next = reserve(dir, "beta", gang(&["one", "two"])).await.unwrap();
    assert!(next.arbiter_epoch > placed.arbiter_epoch);
    let release = DaemonControlReq::GangRelease { gang_id: next.gang_id };
    assert_eq!(send_daemon_request(&socket(dir, "beta"), &release).await.unwrap(), DaemonControlResp::Ack);

    // One of three authorities is left, on a host that has all the room that the gang needs.
    daemons[1].shutdown();
    daemons[2].shutdown();
    let refused = reserve(dir, "alpha", gang(&["alone"])).await.unwrap_err();
    assert!(refused.contains("lease"), "{refused}");
    assert!(with_room(&daemons[..1]).is_empty());
}
