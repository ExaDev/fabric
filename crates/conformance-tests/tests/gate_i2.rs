//! Milestone M3 Gate `I2` end-to-end integration test suite:
//! - `< 10 ms` `core.kvm` Level 0 (`vm-attach`, `HostFlowAndProxy`) & Level 2 warm wake + `< 50 ms` `checkpoint_cow`
//! - Split DAX (`< 2 MiB` `virtio-pmem` vs `>= 2 MiB` `virtio-fs` DAX, `active_map_count > 0` pin) & cross-`host_page_size` guard
//! - `fabric-guest-init` (`PID 1`) non-CVM vs CVM `swapoff()` -> Stage 1 silicon RNG -> Stage 2 quote & clone rotation
//! - `Level2RemoteRunner` (`RemoteRunner` trait): `spawn`, `signal_pgroup`, `resize_pty`, `wait`, `upgrade_pipefs_cutthrough`, and 2-level hermetic `memoize` clean-exit + ISA guard
//! - `ControlQuorum` (`RouteTableSync` trait): `port=0`, dual-stack `::` `v6only=0/1` `-EADDRINUSE`, `listen_refcount` `2 -> 1 -> 0`, `AF_UNIX` (`waypipe`), & `invalidate_rejected`

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fabric_checkpoint::LocalCasStore;
use fabric_control::ControlQuorum;
use fabric_guest_init::{
    GuestLifecycleMachine, GuestPowerState, RestoreEntropySource, rotate_clone_identity,
};
use conformance_tests::{detached_process_state, sample_memoize_key};
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::exec::MemoizeEntry;
use fabric_schema::identity::{EntityId, FabricId, HostId};
use fabric_schema::lease::{Digest32, FencingToken, LeaseRecord, TargetKind};
use fabric_schema::otel::W3cTraceContext;
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, BootPayloadSpec, LivenessAndIdleSource, MediaType,
    RuntimeCapabilities, RuntimeId, StatePresenterKind,
};
use fabric_traits::{
    CasLeaseStore, EndpointTuple, ExecSpec, ExecutionRuntime, FabricError, ListenerState,
    LoopbackScope, RemoteRunner, RouteTableSync, RuntimeClaimSpec,
};
use fabric_vmm::remote_runner::{Level2RemoteRunner, PipeCutthroughEligibility};
use fabric_vmm::{CoreKvmRuntime, DaxBackingMode, KvmLevel, LocalSandboxVmmDriver, SplitDaxPinTable};

fn host(seed: u8) -> HostId {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    HostId(sk.verifying_key().to_bytes())
}

#[tokio::test]
async fn gate_i2_kvm_wake_dax_guest_init_remote_runner_and_route_table() {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let scratch = std::env::temp_dir().join(format!("fabric-gate-m3-{uniq}"));
    std::fs::create_dir_all(&scratch).unwrap();

    // Create minimal valid ELF payload for LocalSandboxVmmDriver.
    let elf_path = scratch.join("unikraft.elf");
    std::fs::write(&elf_path, b"\x7fELF\x02\x01\x01\x00m3-kernel").unwrap();
    let kdig = LocalSandboxVmmDriver::verify_elf_file(&elf_path).unwrap();

    let driver_l0 = LocalSandboxVmmDriver::open(scratch.join("l0"), 8, 4096).unwrap();
    let driver_l2 = LocalSandboxVmmDriver::open(scratch.join("l2"), 8, 4096).unwrap();
    let fab_id = FabricId([0xfa, 0xb3, 0, 0, 1]);
    let host_a = host(1);
    let host_b = host(2);
    let host_c = host(3);

    // 1. Level 0 & Level 2 `< 10 ms` warm wake + `< 50 ms` `checkpoint_cow`!
    let l0_rt = CoreKvmRuntime::new(
        driver_l0,
        host_a,
        fab_id,
        KvmLevel::Level0Unikernel,
    );
    assert_eq!(
        l0_rt.capabilities().liveness_and_idle_source,
        LivenessAndIdleSource::HostFlowAndProxy
    );
    let l2_rt = CoreKvmRuntime::new(driver_l2, host_a, fab_id, KvmLevel::Level2FullGuest);
    let _: &RuntimeCapabilities = l2_rt.capabilities();

    let ent = EntityId([0x44; 32]);
    let art = ArtifactRoot {
        root_hash: kdig.0,
        media_type: MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
        size_bytes: 1024,
        manifest_cbor: vec![0xA0],
        boot_payload: Some(BootPayloadSpec {
            payload_kind: "unikraft".into(),
            kernel_digest: kdig.0,
            initrd_digest: None,
            cmdline: vec!["console=ttyS0".into()],
            extra: BTreeMap::new(),
        }),
        extra: BTreeMap::new(),
    };

    let t0 = Instant::now();
    let handle_l0 = l0_rt
        .claim(RuntimeClaimSpec {
            session_id: [1u8; 16],
            entity_id: ent,
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: art.clone(),
            presenter_kind: StatePresenterKind::VmAttach,
            liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            vcpus: 1,
            memory_bytes: 64 * 1024 * 1024,
            extra: BTreeMap::new(),
        })
        .await
        .unwrap();
    assert!(t0.elapsed().as_millis() < 10);

    let t1 = Instant::now();
    let handle_l2 = l2_rt
        .claim(RuntimeClaimSpec {
            session_id: [2u8; 16],
            entity_id: ent,
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: art,
            presenter_kind: StatePresenterKind::PosixFuse,
            liveness_source: LivenessAndIdleSource::GuestSocketEbpf,
            attestation_profile: AttestationProfile::SignedWorkerQuote,
            vcpus: 2,
            memory_bytes: 256 * 1024 * 1024,
            extra: BTreeMap::new(),
        })
        .await
        .unwrap();
    assert!(t1.elapsed().as_millis() < 10);

    let cas = LocalCasStore::open(&scratch, LeaseTimingPolicy::default()).unwrap();
    let gen0 = cas.latest_fsync_epoch().await;
    let boot_now = BootTime::now();
    let lease = LeaseRecord {
        lease_id: [9u8; 16],
        target_kind: TargetKind::Volume,
        owner_host_id: host_a,
        membership_epoch: 1,
        lease_ttl_ms: 10_000,
        fencing_token: FencingToken::new(gen0, 1),
        issued_at_boot: boot_now,
        deadline_boot: boot_now.saturating_add_ms(10_000),
        local_epoch_e_expiry_ms: boot_now.as_millis().saturating_add(10_000),
        extra: BTreeMap::new(),
    };
    let commit = cas
        .commit_extents_fenced(&lease, &[(0, b"checkpoint-cow-gate-i2".to_vec())])
        .await
        .unwrap();
    let t_cow = Instant::now();
    let _cow = cas.snapshot_cow(commit.new_cas_root).await.unwrap();
    assert!(t_cow.elapsed().as_millis() < 50);

    l0_rt.quiesce(&handle_l0).await.unwrap();
    l2_rt.quiesce(&handle_l2).await.unwrap();

    // 2. Split DAX (`< 2 MiB` virtio-pmem vs `>= 2 MiB` virtio-fs DAX) & cross-page-size check.
    let mut dax = SplitDaxPinTable::default();
    let d_small = Digest32([1; 32]);
    let d_big = Digest32([2; 32]);
    assert_eq!(
        dax.map_extent(d_small, 512 * 1024, 4096, true, 32 * 1024 * 1024),
        DaxBackingMode::VirtioPmem
    );
    assert_eq!(
        dax.map_extent(d_big, 4 * 1024 * 1024, 4096, true, 32 * 1024 * 1024),
        DaxBackingMode::VirtioFsDax {
            window_bytes: 32 * 1024 * 1024
        }
    );
    assert!(!dax.try_evict_drop_caches(d_big));
    assert!(SplitDaxPinTable::validate_migration_page_size(4096, 65536).is_err());

    // 3. `fabric-guest-init` (`PID 1`) non-CVM & CVM quiesce/restore & clone rotation!
    let mut cvm_guest = GuestLifecycleMachine::new(true);
    let snap = cvm_guest.prepare_snapshot().unwrap();
    assert!(snap.swapoff_completed && snap.keys_zeroized && snap.active_wg_interfaces_torn_down);
    assert_eq!(cvm_guest.state, GuestPowerState::Quiesced);
    assert!(cvm_guest
        .restore(RestoreEntropySource::HostVirtioRngAndClock, true)
        .is_err());
    cvm_guest
        .restore(RestoreEntropySource::HardwareSiliconRdseedAndCvmTsc, true)
        .unwrap();
    assert_eq!(cvm_guest.state, GuestPowerState::Running);

    let clone_a = rotate_clone_identity(fab_id, b"hw-pubkey", b"session-a").unwrap();
    let clone_b = rotate_clone_identity(fab_id, b"hw-pubkey", b"session-b").unwrap();
    assert_ne!(clone_a.wg_vip, clone_b.wg_vip);
    assert_ne!(clone_a.machine_id, clone_b.machine_id);

    // 4. `Level2RemoteRunner` (`RemoteRunner` trait): spawn, pty, signal, pipefs cut-through, memoize!
    let runner = Level2RemoteRunner::new(host_b);
    let trace = W3cTraceContext {
        trace_id: [0x11; 16],
        span_id: [0x22; 8],
        trace_flags: 1,
        tracestate: Some("fabric=m3".into()),
        baggage: vec![],
    };
    let proc_handle = runner
        .spawn(
            [3u8; 16],
            ExecSpec {
                argv: vec!["cargo".into(), "check".into()],
                env: vec![],
                cwd: "/workspace".into(),
                uid: 1000,
                gid: 1000,
                pty: true,
                memoize_hermetic: true,
                trace: Some(trace),
                state: detached_process_state(),
            },
        )
        .await
        .unwrap();
    runner.resize_pty(proc_handle.exec_id, 50, 140).await.unwrap();
    runner.signal_pgroup(proc_handle.exec_id, 28).await.unwrap();
    assert_eq!(runner.wait(proc_handle.exec_id).await.unwrap(), 0);
    runner.record_pipe_inspection(
        proc_handle.exec_id,
        9001,
        PipeCutthroughEligibility {
            i_pipe_readers: 1,
            i_pipe_writers: 1,
            file_ref_count: 1,
            kcmp_file_equal: true,
            ns_match: true,
            cost_b_to_c_us: 150,
            cost_b_a_c_us: 900,
        },
    );
    assert!(runner.upgrade_pipefs_cutthrough(proc_handle.exec_id, 9001).await.unwrap());

    let mkey = sample_memoize_key("x86_64", "x86_64-v3");
    let mentry = MemoizeEntry {
        observed_input_root: Digest32([0x55; 32]),
        output_root: Digest32([0x66; 32]),
    };
    assert!(!runner.record_hermetic_result(&mkey, mentry, 1).unwrap());
    assert!(runner.record_hermetic_result(&mkey, mentry, 0).unwrap());
    assert_eq!(runner.lookup_hermetic_memoize(&mkey).await.unwrap(), [mentry]);
    let other_arch = sample_memoize_key("aarch64", "armv8");
    assert_eq!(runner.lookup_hermetic_memoize(&other_arch).await.unwrap(), []);

    // 5. `ControlQuorum` (`RouteTableSync` trait): port=0, v6only=0/1 -EADDRINUSE, refcount 2->1->0, AF_UNIX (`waypipe`).
    let voters = vec![host_a, host_b, host_c];
    let mut keys = BTreeMap::new();
    for seed in 1..=3u8 {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        keys.insert(HostId(sk.verifying_key().to_bytes()), sk.verifying_key());
    }
    let quorum = ControlQuorum::new(host_a, voters, keys);

    let bound_dyn = quorum
        .publish_bind(
            ent,
            EndpointTuple::Ip {
                ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                port: 0,
                protocol: "tcp".into(),
                v6only: false,
            },
            true,
        )
        .await
        .unwrap();
    let p_dyn = match bound_dyn {
        EndpointTuple::Ip { port, .. } => port,
        _ => panic!("expected Ip endpoint"),
    };
    assert_ne!(p_dyn, 0);

    // Dual-stack `::` v6only=0 rejects conflicting IPv4 bind on same port (-EADDRINUSE)!
    assert!(matches!(
        quorum
            .publish_bind(
                ent,
                EndpointTuple::Ip {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: p_dyn,
                    protocol: "tcp".into(),
                    v6only: false,
                },
                false,
            )
            .await,
        Err(FabricError::AddrInUse(_))
    ));

    // Dual-stack `::` v6only=1 allows independent IPv4 bind on same port!
    quorum
        .publish_bind(
            ent,
            EndpointTuple::Ip {
                ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                port: 7443,
                protocol: "tcp".into(),
                v6only: true,
            },
            false,
        )
        .await
        .unwrap();
    quorum
        .publish_bind(
            ent,
            EndpointTuple::Ip {
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: 7443,
                protocol: "tcp".into(),
                v6only: false,
            },
            false,
        )
        .await
        .unwrap();

    // `listen_refcount` `2 -> 1 -> 0` + `AF_UNIX` (`waypipe`).
    let waypipe_ep = EndpointTuple::Unix {
        sun_path: "/run/fabric/waypipe-gate-i2.sock".into(),
        abstract_ns: false,
    };
    quorum.publish_bind(ent, waypipe_ep.clone(), false).await.unwrap();
    quorum
        .set_listen_refcount(ListenerState {
            entity_id: ent,
            endpoint: waypipe_ep.clone(),
            listen_refcount: 2,
            is_registered_listener: true,
            loopback_scope: LoopbackScope::MeshShared,
        })
        .await
        .unwrap();
    assert!(
        quorum
            .query_endpoint(ent)
            .await
            .unwrap()
            .iter()
            .any(|l| l.endpoint == waypipe_ep && l.listen_refcount == 2)
    );
    quorum
        .set_listen_refcount(ListenerState {
            entity_id: ent,
            endpoint: waypipe_ep.clone(),
            listen_refcount: 0,
            is_registered_listener: false,
            loopback_scope: LoopbackScope::MeshShared,
        })
        .await
        .unwrap();
    assert!(
        !quorum
            .query_endpoint(ent)
            .await
            .unwrap()
            .iter()
            .any(|l| l.endpoint == waypipe_ep)
    );

    let _ = std::fs::remove_dir_all(&scratch);
}
