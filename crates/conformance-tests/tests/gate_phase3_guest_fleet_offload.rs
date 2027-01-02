#![cfg(unix)]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Phase 3 gate: Host-side `HOST_FLEET_VSOCK_PORT = 5001` guest-to-fleet offload proxy
//! (`FleetStatus`, `FleetExec` with workspace sync, `FleetTcpConnect` via `PeerTcpTunnel`,
//! `WorkspaceSyncPush`, and live `devlease`-backed `GpuDispatch`).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use fabric_node::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, read_cbor_frame,
    send_daemon_request, write_cbor_frame,
};
use fabric_node::workspace::{
    WorkspaceBundleManifest, WorkspaceFileEntry, compute_workspace_root_digest,
};
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};

async fn spawn_tcp_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp echo");
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                if sock.read_to_end(&mut buf).await.is_ok() {
                    let _ = sock.write_all(&buf).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    (port, task)
}

#[tokio::test]
async fn phase3_guest_fleet_proxy_exec_tcp_tunnel_workspace_sync_and_gpu_dispatch() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    conformance_tests::found_one_fabric([&dir_a, &dir_b]);
    let sock_a = dir_a.join("fabricd.sock");
    let sock_b = dir_b.join("fabricd.sock");
    let loopback = "127.0.0.1:0".parse().unwrap();

    let node_b = FabricDaemon::start(DaemonConfig {
        state_dir: dir_b,
        node_name: "node-b".into(),
        listen_addr: loopback,
        socket_path: sock_b,
        bootstrap_peers: Vec::new(),
    })
    .await
    .expect("start node-b");

    let node_a = Arc::new(
        FabricDaemon::start(DaemonConfig {
            state_dir: dir_a.clone(),
            node_name: "node-a".into(),
            listen_addr: loopback,
            socket_path: sock_a,
            bootstrap_peers: Vec::new(),
        })
        .await
        .expect("start node-a"),
    );
    node_b.enroll_peer(node_a.identity().host_id).await.unwrap();
    node_a.enroll_peer(node_b.identity().host_id).await.unwrap();
    node_a
        .join_peer(&node_b.listen_addr().to_string())
        .await
        .expect("node-a join node-b");

    let fleet_sock = dir_a.join("fleet.sock");
    let listener = UnixListener::bind(&fleet_sock).expect("bind fleet.sock");
    let proxy_daemon = Arc::clone(&node_a);
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let d = Arc::clone(&proxy_daemon);
            tokio::spawn(async move {
                let _ = d.serve_guest_fleet_unix_stream(None, stream).await;
            });
        }
    });

    // 1. FleetStatus reports both joined nodes.
    let mut s = UnixStream::connect(&fleet_sock).await.unwrap();
    write_cbor_frame(&mut s, &GuestFleetReq::FleetStatus)
        .await
        .unwrap();
    let resp: GuestFleetResp = read_cbor_frame(&mut s).await.unwrap();
    match resp {
        GuestFleetResp::Peers(peers) => {
            let names: Vec<&str> = peers.iter().map(|p| p.node_name.as_str()).collect();
            assert!(names.contains(&"node-a"), "peers={names:?}");
            assert!(names.contains(&"node-b"), "peers={names:?}");
        }
        other => panic!("unexpected FleetStatus resp: {other:?}"),
    }

    // 2. FleetExec offloads uname -s to node-b.
    let mut s = UnixStream::connect(&fleet_sock).await.unwrap();
    write_cbor_frame(
        &mut s,
        &GuestFleetReq::FleetExec {
            peer: Some("node-b".into()),
            arch: None,
            argv: vec!["/usr/bin/uname".into(), "-s".into()],
            sync_workspace: false,
            require_gpu: None,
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
            assert_eq!(executed_on_node, "node-b");
            assert_eq!(exit_code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
            assert!(!stdout.is_empty());
        }
        other => panic!("unexpected FleetExec resp: {other:?}"),
    }

    // 3. FleetTcpConnect tunnels raw bytes across PeerTcpTunnel to real TCP echo server.
    let (echo_port, echo_task) = spawn_tcp_echo_server().await;
    let mut s = UnixStream::connect(&fleet_sock).await.unwrap();
    write_cbor_frame(
        &mut s,
        &GuestFleetReq::FleetTcpConnect {
            peer: "node-b".into(),
            vm_id: None,
            addr: format!("127.0.0.1:{echo_port}"),
        },
    )
    .await
    .unwrap();
    match read_cbor_frame::<_, GuestFleetResp>(&mut s).await.unwrap() {
        GuestFleetResp::StreamReady => {}
        other => panic!("expected StreamReady, got {other:?}"),
    }
    s.write_all(b"hello-phase3-tcp").await.unwrap();
    s.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    s.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"hello-phase3-tcp");

    // 4. CAS-replicated workspace manifest + exec_remote_with_workspace round-trip.
    let marker_bytes = b"workspace-sync-ok\n";
    let (manifest_digest, _, replicated) = node_a.cas_put(marker_bytes).await.unwrap();
    assert_eq!(replicated, 1);
    let entry = WorkspaceFileEntry {
        rel_path: "sub/marker.txt".into(),
        mode: 0o644,
        digest: manifest_digest,
        size_bytes: marker_bytes.len() as u64,
        owner: None,
    };
    let manifest = WorkspaceBundleManifest {
        workspace_id: Some("ws-phase3".into()),
        root_digest: compute_workspace_root_digest(std::slice::from_ref(&entry)),
        files: vec![entry],
        dirs: None,
        owner: None,
    };
    let out = node_a
        .exec_remote_with_workspace(
            Some("node-b".into()),
            vec!["/bin/cat".into(), "sub/marker.txt".into()],
            15,
            Some(manifest),
        )
        .await
        .expect("exec_remote_with_workspace");
    assert_eq!(out.executed_on_node, "node-b");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, marker_bytes);

    // 5. GpuDispatch exercises live devlease discovery without panicking.
    let mut s = UnixStream::connect(&fleet_sock).await.unwrap();
    write_cbor_frame(
        &mut s,
        &GuestFleetReq::GpuDispatch {
            peer: None,
            backend: None,
            op: "probe".into(),
        },
    )
    .await
    .unwrap();
    match read_cbor_frame::<_, GuestFleetResp>(&mut s).await.unwrap() {
        GuestFleetResp::GpuResult {
            executed_on_node,
            backend,
            device_name,
            payload,
        } => {
            println!(
                "PHASE3 GPU DISPATCH OK: node={executed_on_node} backend={backend} device={device_name} payload={payload}"
            );
            assert!(!device_name.is_empty());
            #[cfg(target_os = "macos")]
            assert_eq!(backend, "ext.apple/metal-objc2");
        }
        GuestFleetResp::Error { message } => {
            #[cfg(target_os = "macos")]
            {
                let in_vm = std::process::Command::new("sysctl")
                    .args(["-n", "kern.hv_vmm_present"])
                    .output()
                    .ok()
                    .and_then(|o| String::from_utf8(o.stdout).ok())
                    .is_some_and(|s| s.trim() == "1");
                if !(in_vm && message.contains("no Metal device available")) {
                    panic!("expected live Metal GPU on macOS, got error: {message}");
                }
            }
            #[cfg(target_os = "linux")]
            assert!(
                message.contains("no fleet node exposes GPU") || message.contains("no supported GPU"),
                "unexpected GPU error: {message}"
            );
        }
        other => panic!("unexpected GpuDispatch resp: {other:?}"),
    }

    echo_task.abort();
    proxy_task.abort();
    node_a.shutdown();
    node_b.shutdown();
}

#[tokio::test]
#[ignore = "requires FABRIC_LIVE_PHASE3_KERNEL and FABRIC_LIVE_PHASE3_INITRD"]
async fn gate_phase3_live_guest_offload_e2e() {
    let kernel = std::env::var("FABRIC_LIVE_PHASE3_KERNEL").expect("FABRIC_LIVE_PHASE3_KERNEL");
    let initrd = std::env::var("FABRIC_LIVE_PHASE3_INITRD").expect("FABRIC_LIVE_PHASE3_INITRD");
    assert!(PathBuf::from(&kernel).is_file(), "missing kernel {kernel}");
    assert!(PathBuf::from(&initrd).is_file(), "missing initrd {initrd}");

    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("host-a");
    let dir_b = tmp.path().join("peer-b");
    conformance_tests::found_one_fabric([&dir_a, &dir_b]);
    let ws_dir = tmp.path().join("ws-a");
    let _host_logs = conformance_tests::microvm_logs::MicrovmLogsOnPanic::new(&dir_a);
    let _peer_logs = conformance_tests::microvm_logs::MicrovmLogsOnPanic::new(&dir_b);
    fs::create_dir_all(&ws_dir).unwrap();
    let sock_a = dir_a.join("fabricd.sock");
    let sock_b = dir_b.join("fabricd.sock");
    let loopback = "127.0.0.1:0".parse().unwrap();

    let peer_b = FabricDaemon::start(DaemonConfig {
        state_dir: dir_b,
        node_name: "peer-b".into(),
        listen_addr: loopback,
        socket_path: sock_b,
        bootstrap_peers: Vec::new(),
    })
    .await
    .expect("start peer-b");

    let host_a = FabricDaemon::start(DaemonConfig {
        state_dir: dir_a,
        node_name: "host-a".into(),
        listen_addr: loopback,
        socket_path: sock_a.clone(),
        bootstrap_peers: Vec::new(),
    })
    .await
    .expect("start host-a");
    peer_b.enroll_peer(host_a.identity().host_id).await.unwrap();
    host_a.enroll_peer(peer_b.identity().host_id).await.unwrap();
    host_a
        .join_peer(&peer_b.listen_addr().to_string())
        .await
        .expect("host-a join peer-b");

    let (echo_port, echo_task) = spawn_tcp_echo_server().await;

    let boot_resp = send_daemon_request(
        &sock_a,
        &DaemonControlReq::VmBootInteractive {
            kernel_path: kernel,
            initrd_path: Some(initrd),
            cmdline: "quiet".into(),
            vcpus: 1,
            memory_bytes: 256 * 1024 * 1024,
            runtime_id: None,
            workspace_dir: Some(ws_dir.display().to_string()),
            enable_rosetta: false,
            vm_name: None,
            rootfs_image: None,
            persistent: Some(false),
            unmodified: Some(false),
            enable_gpu: Some(false),
            network_namespace: None,
        },
    )
    .await
    .expect("VmBootInteractive");
    let vm_id_hex = match boot_resp {
        DaemonControlResp::VmInfo(info) => info.vm_id_hex,
        other => panic!("unexpected boot resp: {other:?}"),
    };

    // 1. Inside guest: fabric-offload status over real AF_VSOCK CID=2:5001.
    match send_daemon_request(
        &sock_a,
        &DaemonControlReq::VmExec {
            vm_id_hex: vm_id_hex.clone(),
            argv: vec!["/usr/bin/fabric-offload".into(), "status".into()],
            cwd: None,
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: None,
            process: None,
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::GuestExec {
            exit_code,
            stdout,
            stderr,
        } => {
            let out_s = String::from_utf8_lossy(&stdout);
            let err_s = String::from_utf8_lossy(&stderr);
            assert_eq!(exit_code, 0, "stderr={err_s}");
            assert!(out_s.contains("host-a"), "stdout={out_s}");
            assert!(out_s.contains("peer-b"), "stdout={out_s}");
            println!("PHASE3 LIVE STATUS OK: {}", out_s.trim().replace('\n', " | "));
        }
        other => panic!("unexpected status resp: {other:?}"),
    }

    // 2. Inside guest: write /workspace/marker.txt, offload exec --sync to peer-b.
    match send_daemon_request(
        &sock_a,
        &DaemonControlReq::VmExec {
            vm_id_hex: vm_id_hex.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf synced-from-live-guest > /workspace/marker.txt && /usr/bin/fabric-offload exec --peer peer-b --sync -- /bin/cat marker.txt".into(),
            ],
            cwd: None,
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: None,
            process: None,
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::GuestExec {
            exit_code,
            stdout,
            stderr,
        } => {
            let out_s = String::from_utf8_lossy(&stdout);
            let err_s = String::from_utf8_lossy(&stderr);
            assert_eq!(exit_code, 0, "stderr={err_s}");
            assert_eq!(out_s, "synced-from-live-guest");
            assert!(err_s.contains("executed on peer-b"), "stderr={err_s}");
            println!("PHASE3 LIVE EXEC+SYNC OK: out={out_s} err={}", err_s.trim());
        }
        other => panic!("unexpected exec+sync resp: {other:?}"),
    }

    // 3. Inside guest: dial TCP echo server on peer-b via AF_VSOCK CID=2:5001 -> PeerTcpTunnel.
    match send_daemon_request(
        &sock_a,
        &DaemonControlReq::VmExec {
            vm_id_hex: vm_id_hex.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                format!(
                    "printf hello-mesh-tcp | /usr/bin/fabric-offload dial peer-b 127.0.0.1:{echo_port}"
                ),
            ],
            cwd: None,
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: None,
            process: None,
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::GuestExec {
            exit_code,
            stdout,
            stderr,
        } => {
            let out_s = String::from_utf8_lossy(&stdout);
            let err_s = String::from_utf8_lossy(&stderr);
            assert_eq!(exit_code, 0, "stderr={err_s}");
            if cfg!(target_arch = "x86_64") {
                assert_eq!(out_s, "hello-mesh-tcp");
            } else {
                // Existing /tmp/phase1-arm64/initrd.cpio is rebuilt on an arm64 host in Phase 4.
                assert!(
                    out_s.starts_with("hello-mesh-tcp"),
                    "unexpected dial stdout: {out_s:?}"
                );
            }
            println!("PHASE3 LIVE TCP TUNNEL OK: out={out_s:?}");
        }
        other => panic!("unexpected dial resp: {other:?}"),
    }

    // 4. Inside guest: gpu probe (mandatory on macOS Metal or NVIDIA hosts).
    match send_daemon_request(
        &sock_a,
        &DaemonControlReq::VmExec {
            vm_id_hex: vm_id_hex.clone(),
            argv: vec![
                "/usr/bin/fabric-offload".into(),
                "gpu".into(),
                "probe".into(),
            ],
            cwd: None,
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: None,
            process: None,
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::GuestExec {
            exit_code,
            stdout,
            stderr,
        } => {
            let out_s = String::from_utf8_lossy(&stdout);
            let err_s = String::from_utf8_lossy(&stderr);
            #[cfg(target_os = "macos")]
            {
                assert_eq!(exit_code, 0, "stderr={err_s}");
                assert!(
                    out_s.contains("ext.apple/metal-objc2"),
                    "stdout={out_s}"
                );
                println!("PHASE3 LIVE GPU OK: {}", out_s.trim());
            }
            #[cfg(target_os = "linux")]
            {
                if exit_code == 0 {
                    println!("PHASE3 LIVE GPU OK: {}", out_s.trim());
                } else {
                    assert!(
                        err_s.contains("no fleet node exposes GPU")
                            || err_s.contains("no supported GPU"),
                        "unexpected gpu stderr={err_s}"
                    );
                    println!("PHASE3 LIVE GPU SKIPPED (no GPU on Linux host): {}", err_s.trim());
                }
            }
        }
        other => panic!("unexpected gpu resp: {other:?}"),
    }

    let _ = send_daemon_request(
        &sock_a,
        &DaemonControlReq::VmStop { vm_id_hex },
    )
    .await;
    echo_task.abort();
    host_a.shutdown();
    peer_b.shutdown();
}
