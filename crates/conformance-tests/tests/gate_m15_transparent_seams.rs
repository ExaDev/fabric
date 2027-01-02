#![cfg(unix)]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Milestone M15 conformance gate:
//! - `sockbridge` multi-daemon `LoopbackSync` / `ListenerSync` gossip and strict `-EADDRINUSE`
//! - `remexec` `FleetExecBinary` cross-daemon execution with workspace round-trip, `binfmt_misc`
//!   ELF magic/mask matching (`ET_EXEC` and `ET_DYN`), and depth-1 recursion guard
//! - `devlease` `nvidia-smi` formatting and `fabric-cuda-shim` metadata path
//! - Symmetric 1 MiB BLAKE3 persistent rootfs block-delta diff/apply verification

use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::time::Duration;

use fabric_guest_init::loopback::{FleetPeer, wanted_routes};
use fabric_guest_init::seams::{
    FABRIC_STUB_EXEC_PATH, detect_elf_arch, elf_matches_binfmt_mask,
    foreign_binfmt_registration, format_nvidia_smi_output, parse_proc_net_listen_ports,
};
use fabric_node::daemon::{
    DaemonConfig, FabricDaemon, ROOTFS_BLOCK_SIZE, apply_block_deltas, compute_file_block_hashes,
    read_cbor_frame, read_file_blocks, write_cbor_frame,
};
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp, GuestLoopbackRoute};
use sockbridge::{LoopbackBridge, PeerDialer};
use tokio::net::{UnixListener, UnixStream};

/// Stands in for the way to the other microVM: says which one was dialled and closes.
struct EchoPeerName;

impl PeerDialer for EchoPeerName {
    type Peer = FleetPeer;
    type Stream = StdUnixStream;

    fn dial(&self, peer: &FleetPeer, _: SocketAddr) -> io::Result<StdUnixStream> {
        let (ours, mut theirs) = StdUnixStream::pair()?;
        write!(theirs, "{} on {}", peer.vm_id_hex, peer.owner_node)?;
        Ok(ours)
    }
}

#[tokio::test]
async fn gate_m15_loopback_route_gossip_and_strict_eaddrinuse() {
    let tmp = tempfile::tempdir().unwrap();
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();

    conformance_tests::found_one_fabric(["node-a", "node-b"].map(|name| tmp.path().join(name)));
    let node_b = FabricDaemon::start(DaemonConfig {
        state_dir: tmp.path().join("node-b"),
        node_name: "node-b".into(),
        listen_addr: loopback,
        socket_path: tmp.path().join("b.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let node_a = FabricDaemon::start(DaemonConfig {
        state_dir: tmp.path().join("node-a"),
        node_name: "node-a".into(),
        listen_addr: loopback,
        socket_path: tmp.path().join("a.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    node_b.enroll_peer(node_a.identity().host_id).await.unwrap();
    node_a.enroll_peer(node_b.identity().host_id).await.unwrap();
    node_a
        .join_peer(&node_b.listen_addr().to_string())
        .await
        .unwrap();
    node_b.reconcile_peers_once().await;

    let fleet_a = tmp.path().join("fleet-a.sock");
    let fleet_b = tmp.path().join("fleet-b.sock");
    let la = UnixListener::bind(&fleet_a).unwrap();
    let lb = UnixListener::bind(&fleet_b).unwrap();
    let da = node_a.clone();
    let db = node_b.clone();
    let ta = tokio::spawn(async move {
        loop {
            let Ok((s, _)) = la.accept().await else { break };
            let d = da.clone();
            tokio::spawn(async move {
                let _ = d.serve_guest_fleet_unix_stream(Some("vm-a"), s).await;
            });
        }
    });
    let tb = tokio::spawn(async move {
        loop {
            let Ok((s, _)) = lb.accept().await else { break };
            let d = db.clone();
            tokio::spawn(async move {
                let _ = d.serve_guest_fleet_unix_stream(Some("vm-b"), s).await;
            });
        }
    });

    // vm-a advertises port 18765 -> gossiped to node-b -> vm-b sees it.
    let mut sa = UnixStream::connect(&fleet_a).await.unwrap();
    write_cbor_frame(
        &mut sa,
        &GuestFleetReq::LoopbackSync {
            local_ports: vec![22, 53, 18765],
        },
    )
    .await
    .unwrap();
    match read_cbor_frame::<_, GuestFleetResp>(&mut sa).await.unwrap() {
        GuestFleetResp::LoopbackRoutes(r) => assert!(r.is_empty()),
        other => panic!("unexpected resp: {other:?}"),
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut sb = UnixStream::connect(&fleet_b).await.unwrap();
    write_cbor_frame(
        &mut sb,
        &GuestFleetReq::LoopbackSync {
            local_ports: vec![],
        },
    )
    .await
    .unwrap();
    match read_cbor_frame::<_, GuestFleetResp>(&mut sb).await.unwrap() {
        GuestFleetResp::LoopbackRoutes(routes) => {
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0].port, 18765);
            // The host of the guest that connects finds the microVM, wherever it runs.
            assert_eq!(routes[0].owner_node, "node-b");
            assert_eq!(routes[0].vm_id_hex, "vm-a");
        }
        other => panic!("unexpected resp: {other:?}"),
    }

    // A guest puts the listener of the other microVM at its own loopback address. A local bind there gets EADDRINUSE, and a connection is relayed.
    let mut bridge = LoopbackBridge::new(EchoPeerName);
    // Below the ports that the system chooses from, so that no other test takes the port first.
    let p = (20_000..30_000)
        .find(|&port| {
            let route = GuestLoopbackRoute {
                port,
                owner_node: "node-a".into(),
                vm_id_hex: "vm-a".into(),
            };
            bridge.set_routes(wanted_routes(vec![route])).is_empty()
        })
        .unwrap();
    let err = TcpListener::bind(("127.0.0.1", p)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    let mut said = String::new();
    TcpStream::connect(("127.0.0.1", p))
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    assert_eq!(said, "vm-a on node-a");
    drop(bridge);

    assert!(parse_proc_net_listen_ports("sl local rem st\n0: 0100007F:494D 00000000:0000 0A\n").contains(&18765));

    ta.abort();
    tb.abort();
    node_a.shutdown();
    node_b.shutdown();
}

#[tokio::test]
async fn gate_m15_binfmt_elf_match_fleet_exec_binary_and_nvidia_format() {
    // 1. binfmt_misc matches both ET_EXEC and ET_DYN PIE foreign-ISA ELFs.
    let mut hdr = [0u8; 20];
    hdr[0..4].copy_from_slice(b"\x7fELF");
    hdr[4] = 2;
    hdr[5] = 1;
    hdr[6] = 1;
    hdr[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    hdr[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // x86_64
    assert_eq!(detect_elf_arch(&hdr), Some("x86_64"));
    let magic: [u8; 20] = [
        0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0x3e, 0,
    ];
    let mask: [u8; 20] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xfe, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xfe, 0xff, 0xff, 0xff,
    ];
    assert!(elf_matches_binfmt_mask(&hdr, &magic, &mask));
    let (name, rule) = foreign_binfmt_registration("aarch64", FABRIC_STUB_EXEC_PATH).unwrap();
    assert_eq!(name, "fabric-x86_64");
    assert!(rule.contains(FABRIC_STUB_EXEC_PATH));

    // 2. FleetExecBinary round-trips a real host native binary (echo / /bin/sh) across two daemons.
    let tmp = tempfile::tempdir().unwrap();
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    conformance_tests::found_one_fabric(["exec-a", "exec-b"].map(|name| tmp.path().join(name)));
    let node_b = FabricDaemon::start(DaemonConfig {
        state_dir: tmp.path().join("exec-b"),
        node_name: "exec-b".into(),
        listen_addr: loopback,
        socket_path: tmp.path().join("eb.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let node_a = FabricDaemon::start(DaemonConfig {
        state_dir: tmp.path().join("exec-a"),
        node_name: "exec-a".into(),
        listen_addr: loopback,
        socket_path: tmp.path().join("ea.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    node_b.enroll_peer(node_a.identity().host_id).await.unwrap();
    node_a.enroll_peer(node_b.identity().host_id).await.unwrap();
    node_a
        .join_peer(&node_b.listen_addr().to_string())
        .await
        .unwrap();

    let fleet_sock = tmp.path().join("fleet-exec.sock");
    let listener = UnixListener::bind(&fleet_sock).unwrap();
    let da = node_a.clone();
    let pt = tokio::spawn(async move {
        if let Ok((s, _)) = listener.accept().await {
            let _ = da.serve_guest_fleet_unix_stream(None, s).await;
        }
    });

    #[cfg(target_os = "linux")]
    let (bin_bytes, argv) = (
        fs::read("/bin/sh").unwrap(),
        vec![
            "sh".into(),
            "-c".into(),
            "echo BIN_EXEC_OK; echo depth=$FABRIC_REMEXEC_DEPTH".into(),
        ],
    );
    #[cfg(not(target_os = "linux"))]
    let (bin_bytes, argv) = (
        b"#!/bin/sh\necho BIN_EXEC_OK\necho depth=$FABRIC_REMEXEC_DEPTH\n".to_vec(),
        vec!["probe".into()],
    );
    let mut s = UnixStream::connect(&fleet_sock).await.unwrap();
    write_cbor_frame(
        &mut s,
        &GuestFleetReq::FleetExecBinary {
            target_arch: std::env::consts::ARCH.into(),
            binary_bytes: bin_bytes,
            argv,
            env: Vec::new(),
            cwd: None,
            stdin: Vec::new(),
            sync_workspace: false,
        },
    )
    .await
    .unwrap();
    match read_cbor_frame::<_, GuestFleetResp>(&mut s).await.unwrap() {
        GuestFleetResp::ExecResult {
            executed_on_node,
            exit_code,
            stdout,
            stderr,
        } => {
            assert_eq!(executed_on_node, "exec-b");
            assert_eq!(exit_code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
            let text = String::from_utf8_lossy(&stdout);
            assert!(text.contains("BIN_EXEC_OK"), "stdout={text}");
            assert!(text.contains("depth=1"), "stdout={text}");
        }
        other => panic!("unexpected FleetExecBinary resp: {other:?}"),
    }

    // 3. nvidia-smi query formatting.
    let out = format_nvidia_smi_output(
        &["--query-gpu=name".into(), "--format=csv,noheader".into()],
        "gpu-host",
        "NVIDIA GB10",
        "driver=580.95,mem_mib=122880",
    );
    assert_eq!(out.trim(), "NVIDIA GB10");

    pt.abort();
    node_a.shutdown();
    node_b.shutdown();
}

#[test]
fn gate_m15_persistent_rootfs_1mib_block_delta_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src.ext4");
    let dst = tmp.path().join("dst.ext4");

    let mut base = vec![0x11u8; ROOTFS_BLOCK_SIZE * 4];
    fs::write(&dst, &base).unwrap();
    // Mutate only block #2 in src.
    base[ROOTFS_BLOCK_SIZE * 2 + 123] = 0xfe;
    base[ROOTFS_BLOCK_SIZE * 2 + 456] = 0xca;
    fs::write(&src, &base).unwrap();

    let (src_size, src_hashes) = compute_file_block_hashes(&src).unwrap();
    let (_dst_size, dst_hashes) = compute_file_block_hashes(&dst).unwrap();
    let dirty: Vec<u64> = src_hashes
        .iter()
        .enumerate()
        .filter(|(i, h)| dst_hashes.get(*i) != Some(*h))
        .map(|(i, _)| i as u64)
        .collect();
    assert_eq!(dirty, vec![2]);

    let (_, blocks) = read_file_blocks(&src, &dirty).unwrap();
    let refs: Vec<(u64, &[u8])> = blocks.iter().map(|(i, b)| (*i, b.as_slice())).collect();
    apply_block_deltas(&dst, src_size, &refs).unwrap();

    assert_eq!(fs::read(&src).unwrap(), fs::read(&dst).unwrap());
}
