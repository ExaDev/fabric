#![cfg(unix)]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Phase 2 gate tests:
//! - Transitive `PeerList` gossip convergence across 3 `FabricDaemon` nodes
//! - `FabricScheduler`-backed placement (explicit peer, arch, GPU)
//! - Workspace manifest packing, CAS replication, hydration, and traversal rejection
//! - Live cross-host `VmBootFleet` + remote `VmList`/`VmPing`/`VmExec`/`VmShell`/`VmMigrate` (`#[ignore]`)

use std::fs;
use std::net::SocketAddr;

use fabric_node::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, VmCommand, VmTerminal,
    open_daemon_vm_shell, read_cbor_frame, send_daemon_request, write_cbor_frame,
};
use fabric_node::workspace::{
    WorkspaceBundleManifest, WorkspaceFileEntry, collect_workspace_files,
    compute_workspace_root_digest, validate_safe_rel_path,
};
use fabric_schema::guest_rpc::ShellFrame;

#[tokio::test]
async fn phase2_peer_gossip_scheduler_and_workspace_manifest_roundtrip() {
    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let d3 = tempfile::tempdir().unwrap();
    conformance_tests::found_one_fabric([&d1, &d2, &d3]);
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let n1 = FabricDaemon::start(DaemonConfig {
        state_dir: d1.path().to_path_buf(),
        node_name: "node-a".into(),
        listen_addr: loopback,
        socket_path: d1.path().join("fabricd.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let n2 = FabricDaemon::start(DaemonConfig {
        state_dir: d2.path().to_path_buf(),
        node_name: "node-b".into(),
        listen_addr: loopback,
        socket_path: d2.path().join("fabricd.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let n3 = FabricDaemon::start(DaemonConfig {
        state_dir: d3.path().to_path_buf(),
        node_name: "node-c".into(),
        listen_addr: loopback,
        socket_path: d3.path().join("fabricd.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    n1.enroll_peer(n2.identity().host_id).await.unwrap();
    n1.enroll_peer(n3.identity().host_id).await.unwrap();
    n2.enroll_peer(n1.identity().host_id).await.unwrap();
    n2.enroll_peer(n3.identity().host_id).await.unwrap();
    n3.enroll_peer(n1.identity().host_id).await.unwrap();
    n3.enroll_peer(n2.identity().host_id).await.unwrap();
    n2.join_peer(&n1.listen_addr().to_string()).await.unwrap();
    n3.join_peer(&n2.listen_addr().to_string()).await.unwrap();

    // Transitive discovery: n3 only bootstrapped n2, n2 knows n1 -> n3 discovers n1 via PeerList!
    n2.reconcile_peers_once().await;
    n3.reconcile_peers_once().await;
    let peers3: Vec<String> = n3
        .status()
        .await
        .unwrap()
        .peers
        .into_iter()
        .map(|p| p.node_name)
        .collect();
    assert!(peers3.contains(&"node-b".to_string()), "peers3={peers3:?}");
    assert!(peers3.contains(&"node-a".to_string()), "peers3={peers3:?}");

    // Scheduler selection: explicit target, arch, and GPU match local capability profiles.
    let sel_b = n3
        .select_placement_peer(Some("node-b"), None, false, 1, 256 << 20)
        .await
        .unwrap()
        .expect("node-b should be remote");
    assert_eq!(sel_b.meta.node_name, "node-b");

    let sel_arch = n3
        .select_placement_peer(None, Some(std::env::consts::ARCH), false, 1, 256 << 20)
        .await;
    assert!(sel_arch.is_ok(), "expected matching arch host: {sel_arch:?}");
    assert!(
        n3.select_placement_peer(None, Some("riscv128-nope"), false, 1, 256 << 20)
            .await
            .is_err()
    );

    // Workspace traversal validation rejects absolute and `..` paths.
    assert!(validate_safe_rel_path("../etc/passwd").is_err());
    assert!(validate_safe_rel_path("/etc/passwd").is_err());
    assert!(validate_safe_rel_path("a\\b").is_err());
    assert!(validate_safe_rel_path("sub/file.txt").is_ok());

    // Pack + replicate + hydrate across nodes via CAS.
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("nested")).unwrap();
    fs::write(ws.path().join("top.txt"), b"top-payload").unwrap();
    fs::write(ws.path().join("nested/deep.txt"), b"deep-payload").unwrap();
    let collected = collect_workspace_files(ws.path()).unwrap();
    assert_eq!(collected.len(), 2);
    let mut entries = Vec::new();
    for (rel_path, mode, data) in collected {
        let (dig, _, rep) = n1.cas_put(&data).await.unwrap();
        assert!(rep >= 1);
        entries.push(WorkspaceFileEntry {
            rel_path,
            mode,
            digest: dig,
            size_bytes: data.len() as u64,
            owner: None,
        });
    }
    let root = compute_workspace_root_digest(&entries);
    let manifest = WorkspaceBundleManifest {
        workspace_id: Some("ws-1".into()),
        root_digest: root,
        files: entries,
        dirs: None,
        owner: None,
    };
    let enc = minicbor::to_vec(&manifest).unwrap();
    let dec: WorkspaceBundleManifest = minicbor::decode(&enc).unwrap();
    assert_eq!(dec, manifest);
    let fetched = n3.cas_get(dec.files[0].digest).await.unwrap();
    assert_eq!(fetched, b"deep-payload");

    n1.shutdown();
    n2.shutdown();
    n3.shutdown();
}

#[tokio::test]
#[ignore = "requires FABRIC_LIVE_PHASE2_PEER_ADDR=<remote_fabricd_addr>"]
async fn gate_phase2_live_cross_host_boot_exec_shell_and_migrate() {
    let peer_addr = std::env::var("FABRIC_LIVE_PHASE2_PEER_ADDR").expect("FABRIC_LIVE_PHASE2_PEER_ADDR");
    let target_peer = std::env::var("FABRIC_LIVE_PHASE2_PEER_NAME").ok();

    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("node");
    let sock = state.join("fabricd.sock");
    let local = FabricDaemon::start(DaemonConfig {
        state_dir: state,
        node_name: "phase2-controller".into(),
        listen_addr: "0.0.0.0:0".parse().unwrap(),
        socket_path: sock.clone(),
        bootstrap_peers: Vec::new(),
    })
    .await
    .expect("start local fabricd");

    let joined = local.join_peer(&peer_addr).await.expect("join remote peer");
    let remote_name = target_peer.unwrap_or_else(|| joined.node_name.clone());
    println!("PHASE2 JOINED: {} ({}/{})", remote_name, joined.os, joined.arch);

    // 1. Boot interactive VM remotely via VmBootFleet.
    let boot = send_daemon_request(
        &sock,
        &DaemonControlReq::VmBootFleet {
            target_peer: Some(remote_name.clone()),
            required_arch: None,
            required_gpu: false,
            kernel_path: None,
            initrd_path: None,
            cmdline: "quiet".into(),
            vcpus: 1,
            memory_bytes: 256 * 1024 * 1024,
            workspace_dir: None,
            workspace_id: Some("ws-migrate-test".into()),
            enable_rosetta: false,
            vm_name: None,
            rootfs_image: None,
            persistent: Some(false),
            unmodified: Some(false),
            enable_gpu: Some(false),
            runtime_id: None,
        },
    )
    .await
    .unwrap();
    let vm_id = match boot {
        DaemonControlResp::VmInfo(info) => {
            assert_eq!(info.owner_node.as_deref(), Some(remote_name.as_str()));
            println!("PHASE2 REMOTE BOOT OK: id={} owner={}", info.vm_id_hex, remote_name);
            info.vm_id_hex
        }
        other => panic!("unexpected remote boot resp: {other:?}"),
    };

    // 2. Remote list, ping, exec, shell.
    match send_daemon_request(&sock, &DaemonControlReq::VmList).await.unwrap() {
        DaemonControlResp::VmList(list) => assert!(list.iter().any(|v| v.vm_id_hex == vm_id)),
        other => panic!("unexpected list resp: {other:?}"),
    }
    match send_daemon_request(&sock, &DaemonControlReq::VmPing { vm_id_hex: vm_id.clone() })
        .await
        .unwrap()
    {
        DaemonControlResp::VmPong {
            workspace_mounted,
            arch,
            ..
        } => {
            assert!(workspace_mounted);
            println!("PHASE2 REMOTE PING OK: arch={arch} workspace_mounted=true");
        }
        other => panic!("unexpected ping resp: {other:?}"),
    }
    match send_daemon_request(
        &sock,
        &DaemonControlReq::VmExec {
            vm_id_hex: vm_id.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo migrated-payload-123 > /workspace/migrate.txt && uname -sm".into(),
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
            exit_code, stdout, ..
        } => {
            assert_eq!(exit_code, 0);
            println!(
                "PHASE2 REMOTE EXEC OK: {}",
                String::from_utf8_lossy(&stdout).trim()
            );
        }
        other => panic!("unexpected exec resp: {other:?}"),
    }

    let sh = open_daemon_vm_shell(
        &sock,
        &vm_id,
        VmCommand { argv: vec!["/bin/sh".into()], ..Default::default() },
        VmTerminal { tty: Some(false), ..Default::default() },
    )
        .await
        .expect("remote shell");
    let (mut sr, mut sw) = sh.into_split();
    write_cbor_frame(&mut sw, &ShellFrame::Stdin(b"cat /workspace/migrate.txt\nexit 0\n".to_vec()))
        .await
        .unwrap();
    write_cbor_frame(&mut sw, &ShellFrame::Eof).await.unwrap();
    let mut sout = Vec::new();
    let scode = loop {
        match read_cbor_frame::<_, ShellFrame>(&mut sr).await.unwrap() {
            ShellFrame::Stdout(d) => sout.extend_from_slice(&d),
            ShellFrame::Stderr(_) => {}
            ShellFrame::Exit(c) => break c,
            ShellFrame::Stdin(_) | ShellFrame::Eof | ShellFrame::Resize { .. } => {}
        }
    };
    assert_eq!(scode, 0);
    assert!(String::from_utf8_lossy(&sout).contains("migrated-payload-123"));
    println!("PHASE2 REMOTE SHELL OK");

    // 3. Migrate VM back to local node if local default kernel/initrd exist, otherwise just stop.
    if local.local_meta().default_kernel.is_some() && local.local_meta().default_initrd.is_some() {
        let mig = send_daemon_request(
            &sock,
            &DaemonControlReq::VmMigrate {
                vm_id_hex: vm_id.clone(),
                target_peer: "phase2-controller".into(),
            },
        )
        .await
        .unwrap();
        let new_id = match mig {
            DaemonControlResp::VmMigrated {
                new_vm_id_hex,
                files_migrated,
                source_node,
                target_node,
                ..
            } => {
                assert!(files_migrated >= 1);
                println!("PHASE2 MIGRATE OK: {source_node} -> {target_node} files={files_migrated} new_id={new_vm_id_hex}");
                new_vm_id_hex
            }
            other => panic!("unexpected migrate resp: {other:?}"),
        };
        match send_daemon_request(
            &sock,
            &DaemonControlReq::VmExec {
                vm_id_hex: new_id.clone(),
                argv: vec!["cat".into(), "/workspace/migrate.txt".into()],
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
                exit_code, stdout, ..
            } => {
                assert_eq!(exit_code, 0);
                assert_eq!(String::from_utf8_lossy(&stdout).trim(), "migrated-payload-123");
                println!("PHASE2 POST-MIGRATE VERIFY OK");
            }
            other => panic!("unexpected post-migrate exec resp: {other:?}"),
        }
        let _ = send_daemon_request(&sock, &DaemonControlReq::VmStop { vm_id_hex: new_id }).await;
    } else {
        let _ = send_daemon_request(&sock, &DaemonControlReq::VmStop { vm_id_hex: vm_id }).await;
    }

    local.shutdown();
}
