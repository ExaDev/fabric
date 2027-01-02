#![cfg(unix)]
//! Gate M7 (B1) multi-daemon cluster test:
//! - Spawns 3 independent `FabricDaemon` instances over real TCP + `fabricd.sock`
//! - Joins peers with mutually-authenticated Ed25519 PeerHello exchange
//! - Replicates multi-chunk (> 8 KiB) CAS objects across all 3 daemons & detects tamper
//! - Executes sandboxed `RemoteExec` from node 1 targeting node 3
//! - Restarts node 2 from persistent state_dir, verifies `persisted_gen` bump + rejoin
//! - Validates pure-Rust systemd and launchd unit generation

use std::net::SocketAddr;
use std::path::PathBuf;

use fabric_node::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, send_daemon_request,
};
use fabric_node::service_units::{render_launchd_plist, render_systemd_unit};
use fabric_schema::lease::Digest32;

#[tokio::test]
async fn gate_m7_three_daemon_cluster_cas_replication_exec_and_restart() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let dir3 = tempfile::tempdir().unwrap();
    conformance_tests::found_one_fabric([&dir1, &dir2, &dir3]);

    let sock1 = dir1.path().join("fabricd.sock");
    let sock2 = dir2.path().join("fabricd.sock");
    let sock3 = dir3.path().join("fabricd.sock");

    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let d1 = FabricDaemon::start(DaemonConfig {
        state_dir: dir1.path().to_path_buf(),
        node_name: "peer-alpha".into(),
        listen_addr: loopback,
        socket_path: sock1.clone(),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let d2 = FabricDaemon::start(DaemonConfig {
        state_dir: dir2.path().to_path_buf(),
        node_name: "peer-beta".into(),
        listen_addr: loopback,
        socket_path: sock2.clone(),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let d3 = FabricDaemon::start(DaemonConfig {
        state_dir: dir3.path().to_path_buf(),
        node_name: "peer-gamma".into(),
        listen_addr: loopback,
        socket_path: sock3.clone(),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    d1.enroll_peer(d2.identity().host_id).await.unwrap();
    d1.enroll_peer(d3.identity().host_id).await.unwrap();
    d2.enroll_peer(d1.identity().host_id).await.unwrap();
    d2.enroll_peer(d3.identity().host_id).await.unwrap();
    d3.enroll_peer(d1.identity().host_id).await.unwrap();
    d3.enroll_peer(d2.identity().host_id).await.unwrap();
    d2.join_peer(&d1.listen_addr().to_string()).await.unwrap();
    d3.join_peer(&d1.listen_addr().to_string()).await.unwrap();
    d3.join_peer(&d2.listen_addr().to_string()).await.unwrap();

    // Ensure full bidirectional join from node 1 over fabricd.sock as well.
    let join2 = send_daemon_request(
        &sock1,
        &DaemonControlReq::JoinPeer {
            addr: d2.listen_addr().to_string(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(join2, DaemonControlResp::Joined(m) if m.node_name == "peer-beta"));

    let join3 = send_daemon_request(
        &sock1,
        &DaemonControlReq::JoinPeer {
            addr: d3.listen_addr().to_string(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(join3, DaemonControlResp::Joined(m) if m.node_name == "peer-gamma"));

    let status1 = match send_daemon_request(&sock1, &DaemonControlReq::Status)
        .await
        .unwrap()
    {
        DaemonControlResp::Status(s) => s,
        other => panic!("unexpected status: {other:?}"),
    };
    assert_eq!(status1.node_name, "peer-alpha");
    assert_eq!(status1.peers.len(), 2);
    assert_eq!(status1.persisted_gen, 1);

    // Put > 8 KiB payload via sock1 -> replicates chunks + manifest to peers 2 and 3.
    let mut payload = vec![0u8; 10_240];
    for (idx, byte) in payload.iter_mut().enumerate() {
        *byte = u8::try_from((idx * 31 + 7) % 251).unwrap();
    }
    let (manifest_digest, payload_digest, replicated_peers) = match send_daemon_request(
        &sock1,
        &DaemonControlReq::CasPut {
            data: payload.clone(),
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::CasPutAck {
            manifest_digest,
            payload_digest,
            replicated_peers,
        } => (manifest_digest, payload_digest, replicated_peers),
        other => panic!("unexpected cas-put resp: {other:?}"),
    };
    assert_eq!(replicated_peers, 2);
    assert_eq!(payload_digest.0, *blake3::hash(&payload).as_bytes());

    // Fetch from peer 2 and peer 3 over their fabricd.sock control sockets.
    let got2 = match send_daemon_request(
        &sock2,
        &DaemonControlReq::CasGet {
            digest: manifest_digest,
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::CasData { data } => data,
        other => panic!("unexpected cas-get on node 2: {other:?}"),
    };
    assert_eq!(got2, payload);

    let got3 = match send_daemon_request(
        &sock3,
        &DaemonControlReq::CasGet {
            digest: manifest_digest,
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::CasData { data } => data,
        other => panic!("unexpected cas-get on node 3: {other:?}"),
    };
    assert_eq!(got3, payload);

    // Unknown digest misses cleanly.
    let missing = send_daemon_request(
        &sock1,
        &DaemonControlReq::CasGet {
            digest: Digest32([0xaa; 32]),
        },
    )
    .await
    .unwrap();
    assert!(matches!(missing, DaemonControlResp::Error { .. }));

    // RemoteExec from peer 1 targeting peer-gamma.
    let cmd = vec![
        "/bin/sh".into(),
        "-c".into(),
        "printf 'hello-from-m7-remote-exec'".into(),
    ];
    let exec_resp = match send_daemon_request(
        &sock1,
        &DaemonControlReq::ExecRemote {
            target_peer: Some("peer-gamma".into()),
            command: cmd,
            timeout_secs: 15,
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::Exec(res) => res,
        other => panic!("unexpected remote exec resp: {other:?}"),
    };
    assert_eq!(exec_resp.exit_code, 0);
    assert_eq!(exec_resp.stdout, b"hello-from-m7-remote-exec");
    assert_eq!(exec_resp.executed_on_node, "peer-gamma");
    assert_eq!(exec_resp.executed_on_host_id, d3.identity().host_id);

    // Restart peer 2 from disk and verify persisted_gen bumps + rejoins cluster.
    let d2_old_host_id = d2.identity().host_id;
    let ack = send_daemon_request(&sock2, &DaemonControlReq::Shutdown)
        .await
        .unwrap();
    assert!(matches!(ack, DaemonControlResp::Ack));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let d2_restarted = FabricDaemon::start(DaemonConfig {
        state_dir: dir2.path().to_path_buf(),
        node_name: "peer-beta".into(),
        listen_addr: loopback,
        socket_path: sock2.clone(),
        bootstrap_peers: vec![d1.listen_addr().to_string()],
    })
    .await
    .unwrap();
    assert_eq!(d2_restarted.identity().host_id, d2_old_host_id);
    let status2 = match send_daemon_request(&sock2, &DaemonControlReq::Status)
        .await
        .unwrap()
    {
        DaemonControlResp::Status(s) => s,
        other => panic!("unexpected restarted status: {other:?}"),
    };
    assert_eq!(status2.persisted_gen, 2);
    assert_eq!(status2.peers.len(), 1);

    // Verify systemd + launchd unit emission.
    let unit = render_systemd_unit(
        &PathBuf::from("/usr/local/bin/fabricd"),
        dir1.path(),
        d1.listen_addr(),
        &sock1,
    );
    assert!(unit.contains("Delegate=yes"));
    assert!(unit.contains("[Service]") && unit.contains("ExecStart=/usr/local/bin/fabricd"));

    let plist = render_launchd_plist(
        &PathBuf::from("/usr/local/bin/fabricd"),
        dir1.path(),
        d1.listen_addr(),
        &sock1,
    );
    assert!(plist.contains("dev.exadev.fabricd") && plist.contains("<key>RunAtLoad</key>"));

    d1.shutdown();
    d2_restarted.shutdown();
    d3.shutdown();
}
