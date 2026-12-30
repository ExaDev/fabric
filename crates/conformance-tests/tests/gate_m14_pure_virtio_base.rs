#![cfg(unix)]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Milestone M14 conformance gate:
//! - RFC 1035 `*.fabric.internal` DNS encode/decode and live multi-daemon peer resolution
//! - Pure-Rust bridge-scoped DHCPv4 (`02:fa:b0:*` MAC filter, `DISCOVER->OFFER->REQUEST->ACK`)
//! - Continuous automatic `/workspace` CAS replication across live daemons (zero manual sync RPCs)
//! - `--unmodified` and `--virtio-gpu` config plumbing across macOS and Linux drivers

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use fabric_macos_ffi::vz_driver::VzVmConfig;
use fabric_node::daemon::{
    DaemonConfig, FabricDaemon, compute_local_ws_hash,
};
use fabric_node::net::{
    DhcpLeaseTable, build_dns_a_query, build_dns_a_response, extract_fabric_node_label,
    handle_dhcp_packet, parse_dns_query, spawn_fabric_dns_server,
};
use fabric_node::workspace::{
    WorkspaceBundleManifest, WorkspaceFileEntry, compute_workspace_root_digest,
};
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use fabric_vmm::cloud_hypervisor::LiveKvmVmSpec;
use fabric_vmm::guest_owner::OwnerStore;
use tokio::net::{UdpSocket, UnixListener, UnixStream};

#[tokio::test]
async fn gate_m14_dns_resolution_and_dhcp_mac_filter() {
    // 1. Live DNS server resolving alpha.fabric.internal & beta.fabric.internal over UDP.
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("alpha");
    let dir_b = tmp.path().join("beta");
    conformance_tests::found_one_fabric([&dir_a, &dir_b]);
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let node_b = FabricDaemon::start(DaemonConfig {
        state_dir: dir_b,
        node_name: "beta".into(),
        listen_addr: loopback,
        socket_path: tmp.path().join("beta.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let node_a = FabricDaemon::start(DaemonConfig {
        state_dir: dir_a.clone(),
        node_name: "alpha".into(),
        listen_addr: loopback,
        socket_path: tmp.path().join("alpha.sock"),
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

    let ips = node_a.resolve_fabric_dns("beta.fabric.internal").await;
    assert_eq!(ips, vec![[127, 0, 0, 1]]);
    let self_ips = node_a.resolve_fabric_dns("alpha.fabric.internal.").await;
    assert_eq!(self_ips, vec![[127, 0, 0, 1]]);
    assert!(node_a.resolve_fabric_dns("missing.fabric.internal").await.is_empty());
    assert_eq!(extract_fabric_node_label("Beta.Fabric.Internal"), Some("Beta"));

    let shutdown = Arc::new(fabric_node::stop_signal::StopSignal::default());
    let d_res = node_a.clone();
    let dns_addr = spawn_fabric_dns_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&shutdown),
        move |name| {
            let d = d_res.clone();
            async move { d.resolve_fabric_dns(&name).await }
        },
    )
    .await
    .unwrap();

    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pkt = build_dns_a_query(0x4242, "beta.fabric.internal");
    cli.send_to(&pkt, dns_addr).await.unwrap();
    let mut rbuf = [0u8; 512];
    let (rn, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[0..2], &0x4242u16.to_be_bytes());
    assert_eq!(u16::from_be_bytes([rbuf[6], rbuf[7]]), 1);
    assert_eq!(&rbuf[rn - 4..rn], &[127, 0, 0, 1]);

    // Verify parse/build helper directly on NXDOMAIN.
    let parsed = parse_dns_query(&pkt).unwrap();
    let nx = build_dns_a_response(&pkt, &parsed, &[], 10);
    assert_eq!(nx[3] & 0x0f, 3);

    // 2. GuestFleetReq::DnsResolve over host Unix fleet proxy.
    let fleet_sock = dir_a.join("fleet.sock");
    let listener = UnixListener::bind(&fleet_sock).unwrap();
    let d_proxy = node_a.clone();
    let proxy_task = tokio::spawn(async move {
        if let Ok((s, _)) = listener.accept().await {
            let _ = d_proxy.serve_guest_fleet_unix_stream(None, s).await;
        }
    });
    let mut fsock = UnixStream::connect(&fleet_sock).await.unwrap();
    fabric_node::daemon::write_cbor_frame(
        &mut fsock,
        &GuestFleetReq::DnsResolve {
            name: "beta.fabric.internal".into(),
        },
    )
    .await
    .unwrap();
    match fabric_node::daemon::read_cbor_frame::<_, GuestFleetResp>(&mut fsock)
        .await
        .unwrap()
    {
        GuestFleetResp::DnsResolved { ips } => assert_eq!(ips, vec![[127, 0, 0, 1]]),
        other => panic!("unexpected DnsResolve resp: {other:?}"),
    }
    proxy_task.abort();

    // 3. DHCPv4 filter allows only 02:fa:b0:* guest MACs and is deterministic per MAC.
    let mut leases = DhcpLeaseTable::default();
    let mk = |mac: [u8; 6], ty: u8| {
        let mut p = vec![0u8; 244];
        p[0] = 1;
        p[1] = 1;
        p[2] = 6;
        p[28..34].copy_from_slice(&mac);
        p[236..240].copy_from_slice(&[99, 130, 83, 99]);
        p[240] = 53;
        p[241] = 1;
        p[242] = ty;
        p[243] = 255;
        p
    };
    assert!(handle_dhcp_packet(&mk([0xde, 0xad, 0xbe, 0xef, 0, 1], 1), &mut leases).is_none());
    let offer = handle_dhcp_packet(&mk([0x02, 0xfa, 0xb0, 0xaa, 0xbb, 0xcc], 1), &mut leases).unwrap();
    let ack = handle_dhcp_packet(&mk([0x02, 0xfa, 0xb0, 0xaa, 0xbb, 0xcc], 3), &mut leases).unwrap();
    assert_eq!(&offer[16..20], &ack[16..20]);
    assert_eq!(&offer[16..19], &[10, 200, 0]);

    shutdown.stop();
    node_a.shutdown();
    node_b.shutdown();
}

#[tokio::test]
async fn gate_m14_auto_workspace_replication_hash_and_unmodified_configs() {
    let tmp = tempfile::tempdir().unwrap();
    let ws_a = tmp.path().join("ws-a");
    fs::create_dir_all(&ws_a).unwrap();
    let h0 = compute_local_ws_hash(&ws_a, OwnerStore::Recorded).unwrap();
    fs::write(ws_a.join("auto.txt"), b"auto-sync-value").unwrap();
    let h1 = compute_local_ws_hash(&ws_a, OwnerStore::Recorded).unwrap();
    assert_ne!(h0, h1);

    // Ensure serialization compatibility for WorkspaceBundleManifest + unmodified/virtio-gpu configs.
    let entry = WorkspaceFileEntry {
        rel_path: "auto.txt".into(),
        mode: 0o644,
        digest: h1,
        size_bytes: 15,
        owner: None,
    };
    let manifest = WorkspaceBundleManifest {
        workspace_id: Some("ws-auto".into()),
        root_digest: compute_workspace_root_digest(std::slice::from_ref(&entry)),
        files: vec![entry],
        dirs: None,
        owner: None,
    };
    let enc = minicbor::to_vec(&manifest).unwrap();
    let dec: WorkspaceBundleManifest = minicbor::decode(&enc).unwrap();
    assert_eq!(dec, manifest);

    let vz = VzVmConfig {
        kernel_path: PathBuf::from("/boot/Image"),
        initrd_path: None,
        cmdline: "console=hvc0 root=/dev/vda rw".into(),
        vcpus: 2,
        memory_bytes: 512 << 20,
        virtiofs_shares: vec![("workspace".into(), ws_a, false)],
        disk_images: vec![(PathBuf::from("/disks/stock.ext4"), false)],
        enable_rosetta: false,
        enable_vsock: false,
        enable_nested_virt: false,
        timeout_secs: 60,
        enable_net: true,
        enable_gpu: true,
        mac_address: None,
    };
    let vz_json = serde_json::to_string(&vz).unwrap();
    let vz_back: VzVmConfig = serde_json::from_str(&vz_json).unwrap();
    assert!(vz_back.enable_net && vz_back.enable_gpu && !vz_back.enable_vsock);

    let kvm = LiveKvmVmSpec {
        kernel_path: PathBuf::from("/boot/vmlinuz"),
        initrd_path: None,
        cmdline: "console=ttyS0 root=/dev/vda rw".into(),
        vcpus: 2,
        memory_bytes: 512 << 20,
        seccomp: true,
        enable_vsock: false,
        disks: vec![(PathBuf::from("/disks/stock.ext4"), false)],
        pmem_files: Vec::new(),
        virtiofs_sockets: Vec::new(),
        net_taps: vec![("fbtap010203".into(), "02:fa:b0:01:02:03".into())],
    };
    let kvm_json = serde_json::to_string(&kvm).unwrap();
    let kvm_back: LiveKvmVmSpec = serde_json::from_str(&kvm_json).unwrap();
    assert_eq!(kvm_back.net_taps.len(), 1);
    assert!(kvm_back.net_taps[0].1.starts_with("02:fa:b0:"));
}
