#![forbid(unsafe_code)]
//! Milestone M16 conformance gate:
//! - Batched & deduplicated CAS chunk replication (`CasHasChunks` + `CasPutChunkBatch`)
//! - GF(256) Reed-Solomon `(k=2, m=2)` durable VM disk erasure coding & 2-shard-loss recovery
//! - Multi-path underlay tier preference (`direct-thunderbolt` -> `direct-lan` -> `wan`) & failover
//! - Layer 6 `fabric-proxy` `STREAM_RESUME` + macOS DHCP lease lookup
//! - `ClusterVmLease` `standby_shadow`, `T_max` automatic failover, & anti-split-brain guard

use std::net::SocketAddr;
use std::time::Duration;

use fabric_node::daemon::{DaemonConfig, FabricDaemon};
use fabric_node::durable_disk::{DurableDiskStore, rs_decode_block, rs_encode_block};
use fabric_node::failover::{
    ClusterVmLease, elect_standby_shadow, remote_lease_blocks_local_boot,
    should_take_over_expired_lease,
};
use fabric_node::multipath::{
    MultipathRouter, UnderlayAddr, UnderlayTier, VipMovedRecord, classify_ipv4_tier, derive_vm_vip,
};
use fabric_node::ssh_proxy::{SshSessionProxy, parse_macos_dhcpd_lease_ip};
use fabric_schema::identity::{FabricId, HostId};
use fabric_schema::lease::Digest32;
use tempfile::tempdir;

#[tokio::test]
async fn gate_m16_batched_dedup_cas_and_rs_2_2_disk_recovery() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let dir_c = tempdir().unwrap();

    let sock_a = dir_a.path().join("a.sock");
    let sock_b = dir_b.path().join("b.sock");
    let sock_c = dir_c.path().join("c.sock");
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let node_a = FabricDaemon::start(DaemonConfig {
        state_dir: dir_a.path().to_path_buf(),
        node_name: "node-a".into(),
        listen_addr: loopback,
        socket_path: sock_a,
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let node_b = FabricDaemon::start(DaemonConfig {
        state_dir: dir_b.path().to_path_buf(),
        node_name: "node-b".into(),
        listen_addr: loopback,
        socket_path: sock_b,
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let node_c = FabricDaemon::start(DaemonConfig {
        state_dir: dir_c.path().to_path_buf(),
        node_name: "node-c".into(),
        listen_addr: loopback,
        socket_path: sock_c,
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    node_a.enroll_peer(node_b.identity().host_id).await.unwrap();
    node_a.enroll_peer(node_c.identity().host_id).await.unwrap();
    node_b.enroll_peer(node_a.identity().host_id).await.unwrap();
    node_b.enroll_peer(node_c.identity().host_id).await.unwrap();
    node_c.enroll_peer(node_a.identity().host_id).await.unwrap();
    node_c.enroll_peer(node_b.identity().host_id).await.unwrap();
    node_b
        .join_peer(&node_a.listen_addr().to_string())
        .await
        .unwrap();
    node_c
        .join_peer(&node_a.listen_addr().to_string())
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;
    node_a.reconcile_peers_once().await;
    node_b.reconcile_peers_once().await;
    node_c.reconcile_peers_once().await;

    // 1. Batched + deduplicated CAS put (256 KiB = 64 chunks, with heavy repetition).
    let mut payload = vec![0u8; 256 * 1024];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i / 4096) & 0x03) as u8;
    }
    let (manifest_dig, payload_dig, replicated) = node_a.cas_put(&payload).await.unwrap();
    assert_eq!(replicated, 2);
    let fetched_b = node_b.cas_get(manifest_dig).await.unwrap();
    assert_eq!(*blake3::hash(&fetched_b).as_bytes(), payload_dig.0);
    // Re-putting identical data deduplicates cleanly against peers.
    let (manifest_dup, _, rep2) = node_a.cas_put(&payload).await.unwrap();
    assert_eq!(manifest_dup, manifest_dig);
    assert_eq!(rep2, 2);

    // 2. GF(256) RS(2, 2) durable disk sync & reconstruction after deleting node-a's disk!
    let disk_dir_a = dir_a.path().join("disks");
    std::fs::create_dir_all(&disk_dir_a).unwrap();
    let mut disk_bytes = vec![0u8; 2 * 1024 * 1024 + 512];
    for (i, b) in disk_bytes.iter_mut().enumerate() {
        *b = ((i * 17 + 7) & 0xff) as u8;
    }
    std::fs::write(disk_dir_a.join("persist-vm.ext4"), &disk_bytes).unwrap();
    let (disk_root, blocks_synced, epoch) = node_a.sync_durable_disk_once("persist-vm").await.unwrap();
    assert_eq!(blocks_synced, 3);
    assert!(epoch >= 1);
    assert_ne!(disk_root, Digest32([0u8; 32]));

    // Simulate total loss of node-a: reconstruct on node-b solely from surviving peers/shards.
    node_a.shutdown();
    let _ = std::fs::remove_dir_all(dir_a.path());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let repaired = node_b.reconstruct_durable_disk("persist-vm").await.unwrap();
    assert_eq!(repaired, 3);
    let recovered = std::fs::read(dir_b.path().join("disks/persist-vm.ext4")).unwrap();
    assert_eq!(recovered, disk_bytes);

    node_b.shutdown();
    node_c.shutdown();
}

#[test]
fn gate_m16_multipath_vip_proxy_and_failover_invariants() {
    // 1. Direct RS(2, 2) matrix recovery across all C(4,2) = 6 erasure pairs.
    let sample = b"fabric-durable-zero-spof-block-data-0123456789".repeat(64);
    let shards = rs_encode_block(&sample, 2, 2).unwrap();
    for i in 0..4usize {
        for j in (i + 1)..4usize {
            let rec = rs_decode_block(&[(i as u8, shards[i].clone()), (j as u8, shards[j].clone())], 2, sample.len()).unwrap();
            assert_eq!(rec, sample);
        }
    }
    let tmp = tempdir().unwrap();
    let store = DurableDiskStore::open(tmp.path()).unwrap();
    assert!(store.get_root("missing").unwrap().is_none());

    // 2. Multi-path underlay ranking + cooldown failover + VIP-Moved monotonicity.
    assert_eq!(classify_ipv4_tier("10.77.1.2".parse().unwrap(), "tb0"), UnderlayTier::DirectThunderbolt);
    assert_eq!(classify_ipv4_tier("10.0.1.5".parse().unwrap(), "eth0"), UnderlayTier::DirectLan);
    assert_eq!(classify_ipv4_tier("100.80.1.2".parse().unwrap(), "ts0"), UnderlayTier::Wan);
    let mut mp = MultipathRouter::default();
    let underlays = vec![
        UnderlayAddr { tier: UnderlayTier::Wan, addr: "100.80.1.2:19471".into(), iface: "ts0".into(), ula_v6: "fd00::3".into() },
        UnderlayAddr { tier: UnderlayTier::DirectLan, addr: "10.0.1.5:19471".into(), iface: "eth0".into(), ula_v6: "fd00::2".into() },
        UnderlayAddr { tier: UnderlayTier::DirectThunderbolt, addr: "10.77.1.2:19471".into(), iface: "tb0".into(), ula_v6: "fd00::1".into() },
    ];
    let ranked = mp.rank_candidates(&underlays, "100.80.1.2:19471");
    assert_eq!(ranked[0].0, UnderlayTier::DirectThunderbolt);
    mp.record_failure("10.77.1.2:19471");
    assert_eq!(mp.rank_candidates(&underlays, "100.80.1.2:19471")[0].0, UnderlayTier::DirectLan);
    mp.record_success("10.0.1.5:19471", 2_000);
    mp.record_failure("10.77.1.2:19471");
    assert_eq!(mp.rank_candidates(&underlays, "100.80.1.2:19471")[0].0, UnderlayTier::DirectLan);
    assert_eq!(mp.rank_candidates(&underlays, "100.80.1.2:19471")[2].0, UnderlayTier::DirectThunderbolt);

    let (vip, nat46) = derive_vm_vip(FabricId([0xfa, 0xb0, 1, 2, 3]), "default");
    assert!(mp.apply_vip_moved(VipMovedRecord {
        vm_name: "default".into(),
        wg_vip: vip.to_string(),
        nat46_v4: nat46.to_string(),
        owner_host_id: HostId([1; 32]),
        owner_node: "node-a".into(),
        epoch: 2,
    }));
    assert!(!mp.apply_vip_moved(VipMovedRecord {
        vm_name: "default".into(),
        wg_vip: vip.to_string(),
        nat46_v4: nat46.to_string(),
        owner_host_id: HostId([9; 32]),
        owner_node: "stale".into(),
        epoch: 1,
    }));

    // 3. Layer 6 SSH proxy STREAM_RESUME & macOS dhcpd_leases parser.
    let proxy = SshSessionProxy::new(HostId([1; 32]));
    proxy.register_vm_endpoint("default", vip, HostId([1; 32]));
    proxy.record_stream_frame([1; 16], [2; 32], 1, b"ssh-banner");
    assert!(proxy.resume_stream([1; 16], &[2; 32], 0));
    assert_eq!(
        parse_macos_dhcpd_lease_ip(
            "{\nip_address=192.168.64.99\nhw_address=1,02:fa:b0:ab:cd:ef\n}\n",
            "02:fa:b0:ab:cd:ef"
        ),
        Some("192.168.64.99".parse().unwrap())
    );

    // 4. Standby shadow election, T_max failover uniqueness, & anti-split-brain guard.
    let nodes = vec![
        (HostId([1; 32]), "node-a".into(), "aarch64".into()),
        (HostId([2; 32]), "node-b".into(), "aarch64".into()),
        (HostId([3; 32]), "node-c".into(), "aarch64".into()),
        (HostId([4; 32]), "node-x".into(), "x86_64".into()),
    ];
    let shadow = elect_standby_shadow(&vip.to_string(), 2, HostId([1; 32]), &nodes, "aarch64").unwrap();
    assert!(shadow == "node-b" || shadow == "node-c");

    let lease = ClusterVmLease {
        vm_name: "default".into(),
        wg_vip: vip.to_string(),
        owner_host_id: HostId([1; 32]),
        owner_node: "node-a".into(),
        owner_arch: "aarch64".into(),
        epoch: 2,
        fencing_token: 4,
        lease_ttl_ms: 10_000,
        standby_shadow_node: Some(shadow),
        latest_disk_root: None,
        workspace_id: Some("fleet-default".into()),
        persistent: true,
        unmodified: false,
        enable_gpu: false,
        vcpus: 2,
        memory_bytes: 1_073_741_824,
        active_vm_id_hex: None,
        workspace_manifest_cbor: Vec::new(),
    };
    let surviving = vec![
        (HostId([2; 32]), "node-b".into(), "aarch64".into()),
        (HostId([3; 32]), "node-c".into(), "aarch64".into()),
        (HostId([4; 32]), "node-x".into(), "x86_64".into()),
    ];
    let b_win = should_take_over_expired_lease(&lease, HostId([2; 32]), "node-b", "aarch64", &surviving, 12_000);
    let c_win = should_take_over_expired_lease(&lease, HostId([3; 32]), "node-c", "aarch64", &surviving, 12_000);
    assert_ne!(b_win, c_win);
    assert!(remote_lease_blocks_local_boot(HostId([2; 32]), 2, &lease));
    assert!(!remote_lease_blocks_local_boot(HostId([1; 32]), 2, &lease));
}
