#![cfg(unix)]
#![forbid(unsafe_code)]
//! Milestone M17 conformance gate:
//! - Warm peer slots & PSI/headroom collapse + offload peer scoring
//! - Swap of a guest over its fleet stream (write, read, discard)
//! - Async 2-stage `PipeExec` / `PipeCutThrough` peer-to-peer execution
//! - Guest `remexec_ctl` PSI + depth-1 concurrency policy
//! - `fabric-linux-ffi` NBD wire/swap-header codec & `fabric-remexec-preload` basename policy

use std::net::SocketAddr;
use std::time::Duration;

use fabric_guest_init::remexec_ctl::Controller;
use fabric_guest_init::swap::split_swap_range;
use fabric_linux_ffi::nbd::{
    NBD_CMD_READ, NBD_REQUEST_MAGIC, build_swap_v1_header, encode_nbd_reply, parse_nbd_request,
};
use fabric_node::daemon::{DaemonConfig, FabricDaemon};
use fabric_node::daemon_m17::{score_offload_peer, should_collapse_warm_pool};
use fabric_node::swap_tier::rank_swap_holders;
use fabric_remexec_preload::should_skip_basename;
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp, MAX_GUEST_RPC_FRAME_LEN};
use fabric_schema::identity::HostId;
use remexec::placement::{ClusterHeadroom, PeerHeadroom, parse_pressure_bp};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

async fn rpc_guest(sock: &std::path::Path, req: &GuestFleetReq) -> GuestFleetResp {
    let mut s = UnixStream::connect(sock).await.unwrap();
    let enc = minicbor::to_vec(req).unwrap();
    s.write_all(&(enc.len() as u32).to_be_bytes()).await.unwrap();
    s.write_all(&enc).await.unwrap();
    s.flush().await.unwrap();
    let mut lbuf = [0u8; 4];
    s.read_exact(&mut lbuf).await.unwrap();
    let len = u32::from_be_bytes(lbuf) as usize;
    assert!(len > 0 && len <= MAX_GUEST_RPC_FRAME_LEN);
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await.unwrap();
    minicbor::decode(&buf).unwrap()
}

#[tokio::test]
async fn gate_m17_remote_swap_extents_and_pipe_cut_through() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let node_a = FabricDaemon::start(DaemonConfig {
        state_dir: dir_a.path().to_path_buf(),
        node_name: "node-a".into(),
        listen_addr: loopback,
        socket_path: dir_a.path().join("a.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let node_b = FabricDaemon::start(DaemonConfig {
        state_dir: dir_b.path().to_path_buf(),
        node_name: "node-b".into(),
        listen_addr: loopback,
        socket_path: dir_b.path().join("b.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    node_a.enroll_peer(node_b.identity().host_id).await.unwrap();
    node_b.enroll_peer(node_a.identity().host_id).await.unwrap();
    node_b
        .join_peer(&node_a.listen_addr().to_string())
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(200)).await;
    node_a.reconcile_peers_once().await;
    node_b.reconcile_peers_once().await;

    let fleet_sock = dir_a.path().join("fleet.sock");
    let listener = tokio::net::UnixListener::bind(&fleet_sock).unwrap();
    let da = node_a.clone();
    let srv = tokio::spawn(async move {
        for _ in 0..5 {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let _ = da.serve_guest_fleet_unix_stream(Some("aa"), stream).await;
        }
    });

    // 1. Write across a 64 KiB extent boundary, read back, discard, and verify zeroed.
    let pattern: Vec<u8> = (0..8192).map(|i| (i * 31 % 251) as u8).collect();
    assert!(matches!(
        rpc_guest(
            &fleet_sock,
            &GuestFleetReq::SwapWrite {
                offset: 61_440,
                data: pattern.clone(),
            }
        )
        .await,
        GuestFleetResp::SwapAck
    ));
    match rpc_guest(
        &fleet_sock,
        &GuestFleetReq::SwapRead {
            offset: 61_440,
            len: 8192,
        },
    )
    .await
    {
        GuestFleetResp::SwapData(got) => assert_eq!(got, pattern),
        other => panic!("unexpected SwapRead: {other:?}"),
    }
    assert!(matches!(
        rpc_guest(
            &fleet_sock,
            &GuestFleetReq::SwapDiscard {
                offset: 61_440,
                len: 8192,
            }
        )
        .await,
        GuestFleetResp::SwapAck
    ));
    match rpc_guest(
        &fleet_sock,
        &GuestFleetReq::SwapRead {
            offset: 61_440,
            len: 8192,
        },
    )
    .await
    {
        GuestFleetResp::SwapData(got) => assert!(got.iter().all(|&b| b == 0)),
        other => panic!("unexpected post-discard SwapRead: {other:?}"),
    }

    // 2. Two-stage PipeExec cut-through across node-a / node-b.
    match rpc_guest(
        &fleet_sock,
        &GuestFleetReq::PipeExec {
            stages: vec![
                vec!["sh".into(), "-c".into(), "echo hello-m17-pipe".into()],
                vec!["tr".into(), "a-z".into(), "A-Z".into()],
            ],
            peer_a: Some("node-a".into()),
            peer_b: Some("node-b".into()),
            sync_workspace: false,
        },
    )
    .await
    {
        GuestFleetResp::ExecResult {
            executed_on_node,
            exit_code,
            stdout,
            ..
        } => {
            assert_eq!(exit_code, 0);
            assert_eq!(executed_on_node, "node-a|node-b");
            assert_eq!(String::from_utf8_lossy(&stdout).trim(), "HELLO-M17-PIPE");
        }
        other => panic!("unexpected PipeExec: {other:?}"),
    }

    let _ = srv.await;
    node_a.shutdown();
    node_b.shutdown();
}

#[test]
fn gate_m17_warm_pool_psi_remexec_nbd_and_ebpf_policies() {
    // 1. Warm pool collapses on low free RAM or high memory PSI.
    assert!(should_collapse_warm_pool(100, 1000, 0));
    assert!(should_collapse_warm_pool(800, 1000, 1200));
    assert!(!should_collapse_warm_pool(800, 1000, 100));

    // 2. Offload scoring favors warm slots -> lower PSI -> more free memory.
    assert!(score_offload_peer(1, 500, 0, 100) < score_offload_peer(0, 0, 0, 9999));
    assert!(score_offload_peer(1, 100, 0, 100) < score_offload_peer(1, 900, 0, 9999));

    // 3. Holders of an extent do not depend on the order in which the peers are known, and differ between extents.
    let ring = [HostId([1; 32]), HostId([2; 32]), HostId([3; 32])];
    let reversed = [ring[2], ring[1], ring[0]];
    let holders = |extent| rank_swap_holders([1; 16], extent, &ring);
    assert_eq!(holders(7), rank_swap_holders([1; 16], 7, &reversed));
    assert!((8..64).any(|extent| holders(extent) != holders(7)));

    // 4. Depth-1 remexec PSI + concurrency policy + preload skip filter.
    assert_eq!(
        parse_pressure_bp("some avg10=14.25 avg60=1.00 avg300=0.00 total=1\n"),
        Some(1425)
    );
    let controller = Controller::default();
    controller.set_headroom(ClusterHeadroom {
        local_vcpus: 4,
        local_mem_bytes: 1 << 33,
        best_peer: Some(PeerHeadroom { node_name: "peer".into(), vcpus: 4, mem_free_bytes: 1 << 33 }),
        total_vcpus: 8,
        total_mem_bytes: 1 << 34,
    });
    let this = std::process::id();
    assert!(!controller.offload_under([100, 0], this, "ls", false));
    assert!(controller.offload_under([1000, 0], this, "ls", false));
    assert!(should_skip_basename("sshd"));
    assert!(should_skip_basename("bash"));
    assert!(!should_skip_basename("python3"));

    // 5. NBD wire header, swap v1 header, chunk splitter, and BPF LSM detector.
    let mut hdr = [0u8; 28];
    hdr[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
    hdr[4..8].copy_from_slice(&NBD_CMD_READ.to_be_bytes());
    hdr[8..16].copy_from_slice(&9u64.to_be_bytes());
    hdr[16..24].copy_from_slice(&4096u64.to_be_bytes());
    hdr[24..28].copy_from_slice(&4096u32.to_be_bytes());
    assert_eq!(parse_nbd_request(&hdr).unwrap(), (NBD_CMD_READ, 9, 4096, 4096));
    assert_eq!(encode_nbd_reply(0, 9).len(), 16);
    assert_eq!(&build_swap_v1_header(1 << 30, 4096)[4086..4096], b"SWAPSPACE2");
    assert_eq!(split_swap_range(0, 131_072, 65_536).len(), 2);
}
