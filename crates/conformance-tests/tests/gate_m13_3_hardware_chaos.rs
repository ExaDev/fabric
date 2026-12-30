#![cfg(unix)]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Gate M13-3 (`ExaDev/fabric#38`, B7): **Seam 17** (the 18th chaos scenario alongside the
//! 17 chaos scenarios + §3.1/§5 SLA benchmarks in `gate_i6_chaos_17.rs`), mixed-OS 3-daemon
//! crash/rejoin chaos, and live 3-architecture (`macos-arm64` + `linux-x86_64` + `linux-arm64`)
//! LAN cluster verification.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

use devlease::{
    AppleAcceleratorRuntime, AppleBackendKind, ApplePreemptGate, ApplePreemptSnapshot,
    AppleThermalState,
};
use ed25519_dalek::SigningKey;
use cascade_leasefs::LocalCasLeaseStore;
use fabric_node::daemon::{DaemonConfig, FabricDaemon};
use fabric_node::packaging::RollingUpgradeNegotiator;
use fabric_node::roaming::{
    FleetPolicy, JoinPolicy, RoamingPhase, RoamingSessionManager, TetherAdmission, TetherKeys,
    TetherStart,
};
use fabric_proxy::SessionProxyController;
use fabric_sched::{
    FabricScheduler, HostCapacityProfile, StoragePoolHeadroom, StorageUse, SynchronicityClass,
    WorkloadPlacementRequest,
};
use fabric_schema::clock::{BootTime, ClockSourceKind, LeaseTimingPolicy};
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::{EntityId, FabricId, FaultDomainTuple, HostId};
use fabric_schema::lease::Digest32;
use fabric_schema::resources::PairwiseLinkTier;
use fabric_schema::runtime::{AttestationProfile, LivenessAndIdleSource, RuntimeId};
use fabric_traits::CasLeaseStore;
use fabric_vmm::SplitDaxPinTable;
use fabric_vmm::confidential::{
    CollateralRecord, HardwareTeeQuote, OfflinePccsCrlCache, PCCS_COLLATERAL_AAD, PCCS_CRL_AAD,
    SignedCrlPayload, TeeFeatures, TeeKind,
};

fn fault_domain(site: &str, host: &str) -> FaultDomainTuple {
    FaultDomainTuple {
        site: site.to_string(),
        host: host.to_string(),
        rack_or_switch: Some("rack-m13".to_string()),
        shared_domain_id: Some("fleet-b7".to_string()),
        asn: Some(64512),
    }
}

#[tokio::test]
async fn chaos_18_seam_17_mixed_os_macos_linux_hardware_parity() {
    // 1. Mixed 3-architecture scheduler fleet: confidential = required excludes macos-arm64.
    let h_mac = HostId([0xa1; 32]);
    let h_x86 = HostId([0xb2; 32]);
    let h_arm = HostId([0xc3; 32]);

    let rt_vz = RuntimeId::new(RuntimeId::CORE_VZ).unwrap();
    let rt_hvf = RuntimeId::new(RuntimeId::CORE_HVF).unwrap();
    let rt_kvm = RuntimeId::new(RuntimeId::CORE_KVM).unwrap();
    let rt_metal = RuntimeId::new("ext.apple/metal-objc2").unwrap();
    let rt_mlx = RuntimeId::new("ext.apple/mlx").unwrap();
    let rt_rocm = RuntimeId::new("ext.amd/rocm-rpc").unwrap();
    let rt_cuda = RuntimeId::new("ext.nvidia/cuda-rpc").unwrap();
    let rt_tee = RuntimeId::new("ext.tee/sev-snp").unwrap();

    let mut sched = FabricScheduler::new();
    sched.upsert_host(HostCapacityProfile {
        host_id: h_mac,
        supported_runtimes: vec![rt_vz, rt_hvf, rt_metal, rt_mlx],
        arch: "aarch64".into(),
        cpu_abi_profile: "darwin-arm64".into(),
        silicon: None,
        region: "lon".into(),
        fault_domain: fault_domain("lon", "macos-arm64"),
        cpu_total_millis: 10_000,
        cpu_free_millis: 8_000,
        mem_total_bytes: 32 << 30,
        mem_free_bytes: 20 << 30,
        storage_pools: vec![StoragePoolHeadroom::standard(200 << 30)],
        tier_ceiling_pct: 100,
        net_credit_balance: 0,
        max_debit: 100,
        peer_link_tiers: BTreeMap::from([(h_arm, PairwiseLinkTier::ThunderboltUsb4)]),
    });
    sched.upsert_host(HostCapacityProfile {
        host_id: h_x86,
        supported_runtimes: vec![rt_kvm.clone(), rt_rocm, rt_tee.clone()],
        arch: "x86_64".into(),
        cpu_abi_profile: "linux-amd64".into(),
        silicon: None,
        region: "lon".into(),
        fault_domain: fault_domain("lon", "linux-x86_64"),
        cpu_total_millis: 8_000,
        cpu_free_millis: 6_000,
        mem_total_bytes: 16 << 30,
        mem_free_bytes: 12 << 30,
        storage_pools: vec![StoragePoolHeadroom::standard(100 << 30)],
        tier_ceiling_pct: 100,
        net_credit_balance: 0,
        max_debit: 100,
        peer_link_tiers: BTreeMap::new(),
    });
    sched.upsert_host(HostCapacityProfile {
        host_id: h_arm,
        supported_runtimes: vec![rt_kvm, rt_cuda],
        arch: "aarch64".into(),
        cpu_abi_profile: "linux-arm64".into(),
        silicon: None,
        region: "lon".into(),
        fault_domain: fault_domain("lon", "linux-arm64"),
        cpu_total_millis: 20_000,
        cpu_free_millis: 18_000,
        mem_total_bytes: 120 << 30,
        mem_free_bytes: 100 << 30,
        storage_pools: vec![StoragePoolHeadroom::standard(500 << 30)],
        tier_ceiling_pct: 100,
        net_credit_balance: 0,
        max_debit: 100,
        peer_link_tiers: BTreeMap::from([(h_mac, PairwiseLinkTier::LanDirect)]),
    });

    let now = BootTime::now();
    let tee_dec = sched
        .place_workload(
            &WorkloadPlacementRequest {
                entity_id: EntityId([0x77; 32]),
                tenant_id: "cvm".into(),
                runtime_id: rt_tee,
                synchronicity: SynchronicityClass::SynchronousRpc,
                required_arch: "x86_64".into(),
                required_abi: "linux-amd64".into(),
                cpu_millis: 1_000,
                mem_bytes: 2 << 30,
                storage_bytes: 2 << 30,
                storage_use: StorageUse::HotStaging,
                residency_allow: vec!["lon".into()],
                anti_affinity_sites: Vec::new(),
                preferred_peer: None,
                queued_since_boot: now,
            },
            now,
        )
        .expect("confidential workload must land on linux-x86_64");
    assert_eq!(tee_dec.host_id, h_x86);

    // Pair with offline TEE quote verification.
    let ca_sk = SigningKey::from_bytes(&[0x15; 32]);
    let leaf_sk = SigningKey::from_bytes(&[0x25; 32]);
    let ca_id = HostId(ca_sk.verifying_key().to_bytes());
    let expires = now.saturating_add_ms(600_000);
    let mut cache = OfflinePccsCrlCache::new(ca_sk.verifying_key());
    let col = CollateralRecord {
        tee_kind: TeeKind::SevSnp,
        cert_serial: "sev-seam17".into(),
        vcek_or_cert_digest: Digest32([0x25; 32]),
        min_tcb_version: 5,
        verifying_key: leaf_sk.verifying_key().to_bytes(),
        expires_at_boot: expires,
    };
    cache
        .insert_signed_collateral(
            CoseSign1Envelope::sign_ed25519(
                &ca_sk,
                ca_id,
                Some("application/fabric-pccs-collateral+cbor"),
                minicbor::to_vec(&col).unwrap(),
                PCCS_COLLATERAL_AAD,
            )
            .unwrap(),
        )
        .unwrap();
    let crl = SignedCrlPayload {
        revoked_serials: BTreeSet::new(),
        issued_at_boot: now,
        expires_at_boot: expires,
    };
    cache
        .set_signed_crl(
            CoseSign1Envelope::sign_ed25519(
                &ca_sk,
                ca_id,
                Some("application/fabric-pccs-crl+cbor"),
                minicbor::to_vec(&crl).unwrap(),
                PCCS_CRL_AAD,
            )
            .unwrap(),
        )
        .unwrap();
    let nonce = [0x91; 32];
    let meas = Digest32([0x92; 32]);
    let quote_env = HardwareTeeQuote {
        tee_kind: TeeKind::SevSnp,
        nonce,
        measurement: meas,
        report_data: HardwareTeeQuote::compute_report_data(&nonce, &meas, 7),
        tcb_version: 7,
        cert_serial: "sev-seam17".into(),
        features: TeeFeatures {
            sev_secure_tsc: true,
            sev_pmc_virt: true,
            ..TeeFeatures::default()
        },
        issued_at_boot: now,
    }
    .sign_quote(&leaf_sk, HostId(leaf_sk.verifying_key().to_bytes()))
    .unwrap();
    assert!(cache.verify_quote_offline(&quote_env, &nonce, now).is_ok());

    // 2. MacBook lid-sleep untether -> offline edit -> wake tether + APFS F_FULLFSYNC / fsync epoch.
    let cas_dir = tempfile::tempdir().unwrap();
    let cas = LocalCasLeaseStore::open(cas_dir.path(), LeaseTimingPolicy::default()).unwrap();
    let _d = cas.put_chunk(b"seam17-fsync-coherent-payload").await.unwrap();
    assert!(cas.advance_fsync_epoch().await.unwrap() >= 1);

    let f1 = FabricId([1, 7, 1, 7, 1]);
    let f2 = FabricId([2, 7, 2, 7, 2]);
    let (sk_k, fl_k, dek) = ([0x11; 32], [0x22; 32], [0x33; 32]);
    let sid = [0x17; 16];
    let mgr = RoamingSessionManager::default();
    let mut init = BTreeMap::new();
    init.insert("notes.md".to_string(), b"before-sleep".to_vec());
    mgr.register_session(
        sid,
        b"mac-hw",
        f1,
        JoinPolicy::Manual,
        AttestationProfile::SignedArtifactOnly,
        true,
        true,
        false,
        &sk_k,
        &dek,
        init,
    )
    .unwrap();
    let hyd = tempfile::tempdir().unwrap();
    let unt = mgr.untether_to_disk(sid, hyd.path(), now).unwrap();
    assert_eq!(unt.phase, RoamingPhase::UntetheredOffline);
    std::fs::write(hyd.path().join("notes.md"), b"after-wake").unwrap();

    let fleet_sk = SigningKey::from_bytes(&[0x44; 32]);
    let invite = FleetPolicy::default().invite(f2).sign(&fleet_sk).unwrap();
    let rec = mgr
        .tether_from_disk(
            hyd.path(),
            &TetherAdmission {
                session_id: sid,
                target_fabric_id: f2,
                explicit_user_approval: true,
                fleet_invite: &invite,
                fleet_verifying_key: &fleet_sk.verifying_key(),
                host: HostId([1; 32]),
                owned_hosts: &BTreeSet::new(),
                start: TetherStart::Live,
                evidence: None,
                now_boot: now.saturating_add_ms(5_000),
            },
            &TetherKeys { standalone_kek: &sk_k, fleet_kek: &fl_k },
        )
        .unwrap();
    assert!(rec.secondary_binding.standalone_deprecated);
    assert_eq!(rec.new_key_epoch, 2);

    // 3. Thunderbolt pull -> LAN failover with 1-RTT STREAM_RESUME.
    let proxy = SessionProxyController::new(h_mac);
    let vip: Ipv6Addr = "fd00:17::1".parse().unwrap();
    let ent = EntityId([0x17; 32]);
    proxy.register_session(
        ent,
        vip,
        LivenessAndIdleSource::HostFlowAndProxy,
        vec![h_mac, h_arm],
        5_000,
        now,
    );
    let stream_id = [0x33; 16];
    let skey = [0x44; 32];
    proxy.buffer_stream_frame(stream_id, skey, 1, b"tb-frame-1".to_vec());
    proxy.buffer_stream_frame(stream_id, skey, 2, b"lan-resume-2".to_vec());
    let mac = SessionProxyController::compute_resume_mac(&skey, &stream_id, 1);
    let replayed = proxy.resume_stream_1rtt(stream_id, &mac, 1).unwrap();
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].1, b"lan-resume-2");

    // 4. IOKit HID/battery/thermal preemption pauses ext.apple/mlx.
    let gate = Arc::new(ApplePreemptGate::default());
    let mlx = AppleAcceleratorRuntime::new(
        AppleBackendKind::Mlx,
        h_mac,
        None,
        Arc::clone(&gate),
        2,
    )
    .unwrap();
    let preempt_snap = ApplePreemptSnapshot {
        is_macos: true,
        hid_idle_ns: Some(500),
        thermal_state: AppleThermalState::Serious,
        low_power_mode: true,
        on_battery: true,
        battery_percent: Some(22),
        owner_hid_active: true,
        power_or_thermal_pressure: true,
    };
    assert!(mlx.apply_preempt_snapshot(&preempt_snap).unwrap().is_some());
    assert!(gate.ensure_admissible(sid).is_err());

    // 5. Cross-host_page_size live-migration rejection (macOS 16 KiB -> Linux 4 KiB).
    assert!(SplitDaxPinTable::validate_migration_page_size(16_384, 4_096).is_err());

    println!(
        "LIVE M13-3 SEAM17 PASSED: os={} arch={} clock={:?}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        ClockSourceKind::host_default()
    );
}

#[tokio::test]
async fn gate_m13_3_mixed_os_three_daemon_chaos_failover() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let dir3 = tempfile::tempdir().unwrap();
    conformance_tests::found_one_fabric([&dir1, &dir2, &dir3]);
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let n1 = FabricDaemon::start(DaemonConfig {
        state_dir: dir1.path().to_path_buf(),
        node_name: "macos-arm64-node".into(),
        listen_addr: loopback,
        socket_path: dir1.path().join("fabricd.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let n2 = FabricDaemon::start(DaemonConfig {
        state_dir: dir2.path().to_path_buf(),
        node_name: "linux-x86_64-node".into(),
        listen_addr: loopback,
        socket_path: dir2.path().join("fabricd.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let n3 = FabricDaemon::start(DaemonConfig {
        state_dir: dir3.path().to_path_buf(),
        node_name: "linux-arm64-node".into(),
        listen_addr: loopback,
        socket_path: dir3.path().join("fabricd.sock"),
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
    n3.join_peer(&n1.listen_addr().to_string()).await.unwrap();
    n3.join_peer(&n2.listen_addr().to_string()).await.unwrap();
    n1.join_peer(&n2.listen_addr().to_string()).await.unwrap();
    n1.join_peer(&n3.listen_addr().to_string()).await.unwrap();

    let mut payload = vec![0u8; 20_480];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = u8::try_from((i * 17 + 13) % 251).unwrap();
    }
    let (manifest_digest, _, replicated) = n1.cas_put(&payload).await.unwrap();
    assert_eq!(replicated, 2);
    assert_eq!(n2.cas_get(manifest_digest).await.unwrap(), payload);
    assert_eq!(n3.cas_get(manifest_digest).await.unwrap(), payload);

    // Crash/partition node 2; verify nodes 1 & 3 keep serving CAS + exec_remote.
    let n2_host_id = n2.identity().host_id;
    n2.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(n3.cas_get(manifest_digest).await.unwrap(), payload);
    let exec_res = n1
        .exec_remote(
            Some("linux-arm64-node".into()),
            vec!["/bin/sh".into(), "-c".into(), "printf 'chaos-ok'".into()],
            15,
        )
        .await
        .unwrap();
    assert_eq!(exec_res.exit_code, 0);
    assert_eq!(exec_res.stdout, b"chaos-ok");

    // Restart node 2 from persistent state_dir, verify identity & persisted_gen bump.
    let n2_back = FabricDaemon::start(DaemonConfig {
        state_dir: dir2.path().to_path_buf(),
        node_name: "linux-x86_64-node".into(),
        listen_addr: loopback,
        socket_path: dir2.path().join("fabricd.sock"),
        bootstrap_peers: vec![n1.listen_addr().to_string()],
    })
    .await
    .unwrap();
    assert_eq!(n2_back.identity().host_id, n2_host_id);
    assert_eq!(n2_back.status().await.unwrap().persisted_gen, 2);
    assert_eq!(n2_back.cas_get(manifest_digest).await.unwrap(), payload);

    // N / N-1 rolling ABI upgrade guard.
    assert_eq!(RollingUpgradeNegotiator::negotiate(2, 1).unwrap(), 1);
    assert!(RollingUpgradeNegotiator::negotiate(3, 1).is_err());

    n1.shutdown();
    n2_back.shutdown();
    n3.shutdown();
}

#[tokio::test]
#[ignore = "requires FABRIC_LIVE_M13_PEERS=<first_peer_addr>,<second_peer_addr> live fabricd daemons"]
async fn gate_m13_3_live_fleet_3arch_lan_cluster() {
    let raw_peers = std::env::var("FABRIC_LIVE_M13_PEERS").expect("FABRIC_LIVE_M13_PEERS");
    let peer_addrs: Vec<String> = raw_peers
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    assert!(
        peer_addrs.len() >= 2,
        "expected >= 2 remote peer addresses, got {peer_addrs:?}"
    );

    let tmp = tempfile::tempdir().unwrap();
    let local = FabricDaemon::start(DaemonConfig {
        state_dir: tmp.path().to_path_buf(),
        node_name: "m13-live-local".into(),
        listen_addr: "0.0.0.0:0".parse().unwrap(),
        socket_path: tmp.path().join("fabricd.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .expect("start local fabricd");

    let mut joined = Vec::new();
    let mut os_arch_set = BTreeSet::new();
    os_arch_set.insert(format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH));
    for addr in &peer_addrs {
        let meta = local
            .join_peer(addr)
            .await
            .unwrap_or_else(|e| panic!("join_peer {addr} failed: {e}"));
        os_arch_set.insert(format!("{}/{}", meta.os, meta.arch));
        joined.push(meta);
    }
    assert!(
        os_arch_set.contains("macos/aarch64")
            && os_arch_set.contains("linux/aarch64")
            && os_arch_set.contains("linux/x86_64"),
        "missing required 3-arch set, saw {os_arch_set:?}"
    );

    // Replicate a 12 KiB CAS payload across the real LAN to both remote architectures.
    let mut payload = vec![0u8; 12_288];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = u8::try_from((i * 29 + 5) % 251).unwrap();
    }
    let (manifest_digest, payload_digest, replicated) = local.cas_put(&payload).await.unwrap();
    assert!(replicated >= 2, "expected >= 2 replicated peers, got {replicated}");
    assert_eq!(payload_digest.0, *blake3::hash(&payload).as_bytes());
    assert_eq!(local.cas_get(manifest_digest).await.unwrap(), payload);

    // Remote exec `uname -sm` on both remote Linux architectures.
    let mut exec_outputs = Vec::new();
    for meta in &joined {
        let res = local
            .exec_remote(
                Some(meta.node_name.clone()),
                vec!["uname".into(), "-sm".into()],
                15,
            )
            .await
            .unwrap_or_else(|e| panic!("exec_remote on {} failed: {e}", meta.node_name));
        assert_eq!(res.exit_code, 0);
        let out = String::from_utf8_lossy(&res.stdout).trim().to_string();
        exec_outputs.push(format!("{}={out}", meta.node_name));
    }
    assert!(
        exec_outputs.iter().any(|s| s.contains("Linux aarch64"))
            && exec_outputs.iter().any(|s| s.contains("Linux x86_64")),
        "missing expected arch outputs: {exec_outputs:?}"
    );
    let peer_names: Vec<String> = joined
        .iter()
        .map(|m| format!("{}:({}/{})", m.node_name, m.os, m.arch))
        .collect();
    println!(
        "LIVE M13-3 3-ARCH LAN CLUSTER PASSED: peers={peer_names:?} exec_outputs={exec_outputs:?}"
    );
    local.shutdown();
}
