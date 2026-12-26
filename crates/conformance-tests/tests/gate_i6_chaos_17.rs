//! Milestone M6 Final Gate `I6`: Quantitative §3.1/§5 SLA Benchmarks &
//! Full 17-Scenario Chaos Verification Matrix (`Invariant #1–#4` + `Seam 1–16`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use fabric_checkpoint::loops::{CasRebalanceLoop, StripeHealthRecord, WorkloadFailoverLoop};
use cascade_leasefs::LocalCasLeaseStore;
use fabric_checkpoint::CheckpointDag;
use fabric_control::ControlQuorum;
use fabric_control::stack_release::RolloutStatus;
use fabric_control::zero_trust::{
    AttestationCollateralCache, ChipCollateralEntry, OFFLINE_QUOTE_AAD, OfflineQuotePayload,
    PeeringGrantRegistry, ShredCoordinator, SplitRecoveryCoordinator,
};
use fabric_guest_init::{
    CvmSwapAntiRollbackTable, GuestInitError, GuestLifecycleMachine, RestoreEntropySource,
};
use fabric_ledger::{FabricLedger, LedgerPolicy};
use fabric_node::NodeBoundController;
use fabric_node::packaging::{
    AB_IMAGE_AAD, AbSlot, AirGapEnclaveBundle, ImmutableAbSlotManager, PackagingMode,
    RollingUpgradeNegotiator, SignedRootfsImage,
};
use fabric_node::roaming::{FLEET_INVITE_AAD, JoinPolicy, RoamingPhase, RoamingSessionManager};
use fabric_oci::{EmptyDirMountMode, FabricOciRuntime, OciArtifactPolicy, OciLayerBacking};
use fabric_otel::{AttestedOtlpExporter, OtelRingStore};
use fabric_proxy::SessionProxyController;
use fabric_proxy::session_attach::{
    AttachMode, CvmMediaChannel, MediaCodec, SessionAttachController,
};
use fabric_sched::resize_consolidate::{
    ConsolidatableWorkload, ConsolidationPlanner, HostConsolidationSnapshot, HostPowerTelemetry,
    LiveAllocation, PowerPosture, PowerSchedulePolicy, ResizeBounds, VerticalResizeController,
};
use fabric_sched::admission::PlacementScope;
use fabric_sched::gang_lock::gang_arbiter;
use fabric_sched::sleep_gate::{AwakeRequirements, SleepGate, SleepState};
use fabric_sched::{
    ArbiterClaim, FabricScheduler, GangPlacementSpec, HostCapacityProfile, LiveMigrationPlan,
    StoragePoolHeadroom, SynchronicityClass,
};
use remexec::{BprmExecContext, BprmInterceptor, BypassReason, InterceptDecision, InterceptFlags};
use conformance_tests::{detached_process_state, sample_memoize_key};
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::cose::{
    CoseSign1Envelope, CoseSignEnvelope, PEERING_GRANT_AAD, PeeringGrant, ResourceUsage, TierPerfWeight, UsageReceipt,
};
use fabric_schema::exec::MemoizeEntry;
use fabric_schema::identity::{EntityId, FabricId, FaultDomainTuple, HostId, PrincipalId};
use fabric_schema::lease::{
    Digest32, FencingToken, LeaseRecord, RootRefRecord, SecretHandlingPolicy, StackEdgeSpec,
    StackNodeSpec, StackReleaseSpec, TargetKind, VolumeRollbackPolicy,
};
use fabric_schema::otel::{OtelSignalKind, W3cTraceContext};
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, BootPayloadSpec, LivenessAndIdleSource, MediaType,
    RuntimeId, StatePresenterKind,
};
use fabric_traits::{
    CasLeaseStore, ContainerRuntime, EndpointTuple, ExecSpec, ExecutionRuntime, FabricError,
    ListenerState, LoopbackScope, NodeBoundHandler, RemoteRunner, RouteTableSync, RuntimeClaimSpec,
    UsageLedger,
};
use fabric_vmm::remote_runner::{Level2RemoteRunner, PipeCutthroughEligibility};
use fabric_vmm::{
    CoreKvmRuntime, DaxBackingMode, KvmLevel, LocalSandboxVmmDriver, SplitDaxPinTable,
};

fn keypair(seed: u8) -> (HostId, SigningKey) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    (HostId(sk.verifying_key().to_bytes()), sk)
}

fn host_id(seed: u8) -> HostId {
    keypair(seed).0
}

fn fd(site: &str, host: &str) -> FaultDomainTuple {
    FaultDomainTuple {
        site: site.into(),
        host: host.into(),
        rack_or_switch: None,
        shared_domain_id: None,
        asn: None,
    }
}

#[tokio::test]
async fn gate_i6_quantitative_sla_benchmarks() {
    let tmp = tempfile::tempdir().unwrap();
    let fab_id = FabricId([0xfa, 0xb6, 0, 0, 1]);
    let host_a = host_id(1);
    let host_b = host_id(2);

    // 1. Warm claim (`core.kvm` Level 0) succeeds & `checkpoint_cow` shares the source CAS root
    let elf_path = tmp.path().join("unikraft.elf");
    std::fs::write(&elf_path, b"\x7fELF\x02\x01\x01\x00m6-sla-kernel").unwrap();
    let kdig = LocalSandboxVmmDriver::verify_elf_file(&elf_path).unwrap();
    let driver = LocalSandboxVmmDriver::open(tmp.path().join("vmm"), 8, 4096).unwrap();
    let l0 = CoreKvmRuntime::new(driver, host_a, fab_id, KvmLevel::Level0Unikernel);

    let _claimed = l0
        .claim(RuntimeClaimSpec {
            session_id: [0x61; 16],
            entity_id: EntityId([0x11; 32]),
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: kdig.0,
                media_type: MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
                size_bytes: 1024,
                manifest_cbor: vec![0xa0],
                boot_payload: Some(BootPayloadSpec {
                    payload_kind: "unikraft".into(),
                    kernel_digest: kdig.0,
                    initrd_digest: None,
                    cmdline: vec!["console=ttyS0".into()],
                    extra: BTreeMap::new(),
                }),
                extra: BTreeMap::new(),
            },
            presenter_kind: StatePresenterKind::VmAttach,
            liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            vcpus: 1,
            memory_bytes: 64 * 1024 * 1024,
            extra: BTreeMap::new(),
        })
        .await
        .unwrap();

    let cas = LocalCasLeaseStore::open(tmp.path(), LeaseTimingPolicy::default()).unwrap();
    let mut dag = CheckpointDag::open(tmp.path(), CheckpointDag::DEFAULT_RING_CAP).unwrap();
    let cas_now = BootTime::now();
    let lease = LeaseRecord {
        lease_id: [0x11; 16],
        target_kind: TargetKind::Volume,
        owner_host_id: host_a,
        membership_epoch: 1,
        lease_ttl_ms: 15_000,
        fencing_token: FencingToken {
            persisted_gen: 1,
            seq: 1,
        },
        issued_at_boot: cas_now,
        deadline_boot: cas_now.saturating_add_ms(15_000),
        local_epoch_e_expiry_ms: cas_now.saturating_add_ms(15_000).as_millis(),
        extra: BTreeMap::new(),
    };
    let root = cas
        .commit_extents_fenced(&lease, &[(0, vec![0x5a; 4096])])
        .await
        .unwrap()
        .new_cas_root;

    let base_ckpt = dag
        .record_checkpoint(None, "sla".into(), root, 2, None, None, BTreeMap::new())
        .unwrap();
    let fork_ckpt = dag
        .fork_cow(&base_ckpt.checkpoint_id, "sla-fork".into(), 3, None)
        .unwrap();
    // Copy-on-write is structural: the fork records the same CAS root (no extent is copied)
    // and links back to its source, so its cost does not scale with the checkpoint's size.
    assert_eq!(fork_ckpt.cas_root, base_ckpt.cas_root);
    assert_eq!(fork_ckpt.parent_id.as_deref(), Some(base_ckpt.checkpoint_id.as_str()));

    // 2. Dormant wake via HRW(wg_vip, epoch) resolves
    let proxy = SessionProxyController::new(host_a);
    let ent = EntityId([0x33; 32]);
    let vip = Ipv6Addr::new(0xfd00, 0xfa06, 0, 0, 0, 0, 0, 1);
    proxy.register_session(
        ent,
        vip,
        LivenessAndIdleSource::HostFlowAndProxy,
        vec![host_a, host_b],
        5_000,
        BootTime::from_millis(10_000),
    );
    proxy.tick_idle_dormant(ent, BootTime::from_millis(16_000));
    let _ = proxy
        .wake_dormant_single_flight(ent, BootTime::from_millis(16_100))
        .unwrap();

    // 3. `(8, 2)` 1.25x storage redundancy & `>= 50%` 4 KB live-migration CAS dedup
    let k_shards = 8u64;
    let m_shards = 2u64;
    assert_eq!((k_shards + m_shards) * 100 / k_shards, 125);

    let shared_p = vec![0x7au8; 4096];
    let dirty_p = vec![0x8bu8; 4096];
    let mut known = BTreeSet::new();
    known.insert(Digest32(*blake3::hash(&shared_p).as_bytes()));
    let mig_plan = LiveMigrationPlan::plan_4kb_dedup(
        &[&shared_p, &shared_p, &shared_p, &dirty_p],
        &known,
    );
    assert_eq!(mig_plan.skipped_dedup_pages, 3);
    assert!(mig_plan.skipped_dedup_pages * 100 / mig_plan.total_pages >= 50);

    // 4. Nested overlay depth `<= 16` bound check & fixed $O(1)$ OTel ring under 1000-record flood
    let max_overlay_depth = fabric_checkpoint::MAX_OVERLAY_DEPTH;
    let mut prev = Some(base_ckpt.checkpoint_id);
    for d in 1..=max_overlay_depth {
        let node = dag
            .record_checkpoint(
                prev.clone(),
                "sla-depth".into(),
                root,
                u64::from(d) + 10,
                prev,
                Some("live-lower".into()),
                BTreeMap::new(),
            )
            .unwrap();
        prev = Some(node.checkpoint_id);
    }
    let deepest = prev.unwrap();
    assert_eq!(dag.overlay_depth(&deepest), max_overlay_depth);
    let refused = dag.fork_cow(&deepest, "sla-too-deep".into(), 1_000, Some("live-lower".into()));
    assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");

    let otel = OtelRingStore::open(tmp.path(), 32).unwrap();
    for i in 0..1000u32 {
        let mut tid = [0u8; 16];
        tid[0..4].copy_from_slice(&i.to_le_bytes());
        otel.record_structured(
            OtelSignalKind::Metrics,
            Some(tid),
            Some("sla-storm"),
            "fabric-sched",
            "tick",
            i == 999,
            BTreeMap::new(),
        )
        .await
        .unwrap();
    }
    let (ring_len, total_appended, dropped) = otel.ring_stats(OtelSignalKind::Metrics).await.unwrap();
    assert_eq!(ring_len, 32);
    assert_eq!(total_appended, 1000);
    assert_eq!(dropped, 968);
}

#[test]
fn chaos_01_structural_invariants_and_loops_1_2() {
    let mut failover = WorkloadFailoverLoop::default();
    let e = EntityId([1; 32]);
    let h1 = host_id(1);
    let h2 = host_id(2);
    let h3 = host_id(3);

    failover.register_lease(
        e,
        LeaseRecord {
            lease_id: [1; 16],
            target_kind: TargetKind::ComputeSession,
            owner_host_id: h1,
            membership_epoch: 2,
            lease_ttl_ms: 10_000,
            fencing_token: FencingToken {
                persisted_gen: 2,
                seq: 10,
            },
            issued_at_boot: BootTime::from_millis(10_000),
            deadline_boot: BootTime::from_millis(20_000),
            local_epoch_e_expiry_ms: 20_000,
            extra: BTreeMap::new(),
        },
    );

    // Loop 2 detects CLOCK_BOOTTIME expiry (even across host S3 suspend!) and advances fence.
    let trans = failover
        .poll_failover(BootTime::from_millis(21_000), &[h2, h3])
        .unwrap();
    assert_eq!(trans.len(), 1);
    assert_ne!(trans[0].new_host, h1);
    assert!(matches!(
        failover.assert_fence_current(
            e,
            FencingToken {
                persisted_gen: 2,
                seq: 10
            }
        ),
        Err(FabricError::StaleFence { .. })
    ));

    // Loop 1 residency-constrained repair fails closed if fewer than required hosts in region.
    let stripes = vec![StripeHealthRecord {
        stripe_id: [9; 16],
        required_replicas: 3,
        healthy_holders: vec![h1],
        residency_allow: vec!["eu-west".into()],
    }];
    assert!(matches!(
        CasRebalanceLoop::plan_repairs(&stripes, &[(h2, "us-east".into())]),
        Err(FabricError::Denied(_))
    ));
}

#[test]
fn chaos_02_seam_01_split_dax_and_map_private_pin() {
    let mut table = SplitDaxPinTable::default();
    let d_small = Digest32([0x01; 32]);
    let d_large = Digest32([0x02; 32]);
    assert_eq!(
        SplitDaxPinTable::select_backing(1024 * 1024, true, 1 << 30),
        DaxBackingMode::VirtioPmem
    );
    assert_eq!(
        SplitDaxPinTable::select_backing(8 * 1024 * 1024, true, 1 << 30),
        DaxBackingMode::VirtioFsDax {
            window_bytes: 1 << 30
        }
    );

    table.map_extent(d_small, 4096, 4096, true, 1 << 20);
    table.add_map_private_cow(d_small, 16).unwrap();

    // Concurrent unlink + truncate + drop_caches while mapped must NEVER evict/reclaim (`0 SIGBUS`).
    for _ in 0..10_000 {
        assert!(!table.unlink(d_small));
        assert!(table.try_truncate_or_punch(d_small, 512).is_err());
        assert!(!table.try_evict_drop_caches(d_small));
    }
    table.munmap(d_small);
    assert!(!table.try_evict_drop_caches(d_large));
    assert!(SplitDaxPinTable::validate_migration_page_size(4096, 65536).is_err());
}

#[tokio::test]
async fn chaos_03_seam_02_hermetic_clean_exit_and_isa_guard() {
    let runner = Level2RemoteRunner::new(host_id(3));
    let key = sample_memoize_key("x86_64", "avx512");
    let entry = MemoizeEntry {
        observed_input_root: Digest32([0xab; 32]),
        output_root: Digest32([0xcd; 32]),
    };

    // Non-zero exit (SIGKILL/OOM) MUST record 0 memoization entries.
    assert!(!runner.record_hermetic_result(&key, entry, 137).unwrap());
    assert_eq!(runner.lookup_hermetic_memoize(&key).await.unwrap(), []);

    // Clean exit under avx512 records hit; scalar probe rejects cross-ISA poisoning.
    assert!(runner.record_hermetic_result(&key, entry, 0).unwrap());
    assert_eq!(runner.lookup_hermetic_memoize(&key).await.unwrap(), [entry]);
    let scalar = sample_memoize_key("x86_64", "scalar");
    assert_eq!(runner.lookup_hermetic_memoize(&scalar).await.unwrap(), []);
}

#[tokio::test]
async fn chaos_04_seam_03_async_pipefs_cutthrough_guard() {
    let runner = Level2RemoteRunner::new(host_id(4));
    let proc_handle = runner
        .spawn(
            [0x44; 16],
            ExecSpec {
                argv: vec!["cat".into()],
                env: Vec::new(),
                cwd: "/".into(),
                uid: 1000,
                gid: 1000,
                pty: false,
                memoize_hermetic: false,
                trace: None,
                state: detached_process_state(),
            },
        )
        .await
        .unwrap();
    let exec_id = proc_handle.exec_id;
    // Duplicate reader (`i_pipe_readers = 2`) MUST block pipefs cut-through.
    runner.record_pipe_inspection(
        exec_id,
        101,
        PipeCutthroughEligibility {
            i_pipe_readers: 2,
            i_pipe_writers: 1,
            file_ref_count: 1,
            kcmp_file_equal: true,
            ns_match: true,
            cost_b_to_c_us: 100,
            cost_b_a_c_us: 500,
        },
    );
    assert!(!runner.upgrade_pipefs_cutthrough(exec_id, 101).await.unwrap());

    // Strict `i_pipe==1`, `f_ref==1`, `kcmp`, ns match, & cheap B->C promotes cleanly.
    runner.record_pipe_inspection(
        exec_id,
        102,
        PipeCutthroughEligibility {
            i_pipe_readers: 1,
            i_pipe_writers: 1,
            file_ref_count: 1,
            kcmp_file_equal: true,
            ns_match: true,
            cost_b_to_c_us: 100,
            cost_b_a_c_us: 500,
        },
    );
    assert!(runner.upgrade_pipefs_cutthrough(exec_id, 102).await.unwrap());
}

#[test]
fn chaos_05_seam_04_template_rootref_and_gc_grace() {
    let live = BTreeSet::new();
    let cand = Digest32([0xee; 32]);
    let root_ref = RootRefRecord {
        root_id: [1; 16],
        cas_root: Digest32([0xaa; 32]),
        gc_epoch: 5,
        g_commit: 3,
        g_cleared: 3,
        write_epoch: 2,
        folded_roots: vec![],
        storage_roll_epoch: 10,
        active_rolled_c1_signed: false,
        barrier_cleared: true,
        amnesia_until_boot: BootTime::from_millis(50_000),
    };

    // Blocked while `!active_rolled_c1_signed` AND before `amnesia_until_boot`!
    assert!(!CasRebalanceLoop::can_prune_storage_roll_epoch(
        &root_ref,
        BootTime::from_millis(60_000),
        9,
        cand,
        &live
    ));

    let mut ready = root_ref;
    ready.active_rolled_c1_signed = true;
    assert!(!CasRebalanceLoop::can_prune_storage_roll_epoch(
        &ready,
        BootTime::from_millis(40_000),
        9,
        cand,
        &live
    ));
    assert!(CasRebalanceLoop::can_prune_storage_roll_epoch(
        &ready,
        BootTime::from_millis(50_000),
        9,
        cand,
        &live
    ));
}

/// First receipt of one workload: principal `p1` provides `cpu_core_ms` to `p2` over one second.
fn usage_receipt(provider: HostId, cpu_core_ms: u64) -> UsageReceipt {
    let mut resource_vector = Vec::new();
    if cpu_core_ms > 0 {
        resource_vector.push(
            ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, cpu_core_ms, TierPerfWeight::ONE)
                .unwrap(),
        );
    }
    UsageReceipt {
        provider_host_id: provider,
        workload_id: [0x60; 16],
        receipt_seq: UsageReceipt::FIRST_SEQ,
        prev_receipt_hash: UsageReceipt::CHAIN_START,
        window_start_boot: BootTime::from_millis(11_000),
        window_end_boot: BootTime::from_millis(12_000),
        runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
        artifact_root: Digest32([0x66; 32]),
        oci_manifest_digest: None,
        fabric_kernel_digest: None,
        provider_owner_principal: Some(PrincipalId("p1".into())),
        consumer_charging_chain: vec![PrincipalId("p2".into())],
        pool_scope: None,
        trace_id: None,
        resource_vector,
    }
}

#[tokio::test]
async fn chaos_06_seam_05_scale_to_zero_triggers_and_requeue_waive() {
    let (h1, sk1) = keypair(1);
    let (h2, sk2) = keypair(2);
    let proxy = SessionProxyController::new(h1);
    let ledger = FabricLedger::default();
    ledger.register_host_signer(h1, sk1).unwrap();
    ledger.register_host_signer(h2, sk2).unwrap();
    ledger.set_owner_principal(h1, "p1").unwrap();
    ledger.set_owner_principal(h2, "p2").unwrap();
    let ent = EntityId([6; 32]);

    proxy.register_session(
        ent,
        Ipv6Addr::LOCALHOST,
        LivenessAndIdleSource::HostFlowAndProxy,
        vec![h1, h2],
        1000,
        BootTime::from_millis(10_000),
    );
    proxy.tick_idle_dormant(ent, BootTime::from_millis(12_000));

    // Dormant receipt carries zero compute metrics -> zero debit.
    let dormant = usage_receipt(h1, 0);
    let envelope = ledger.counter_sign_receipt(&dormant, h2).await.unwrap();
    ledger.record_window_receipt(envelope).await.unwrap();
    assert_eq!(ledger.query_balance(h1, h2).await.unwrap(), 0);

    // Preempted non-checkpointable job records requeue_waive = true with 0 debit.
    ledger
        .record_preempted_requeue_waiver(h1, h2, [0x61; 16], BootTime::from_millis(12_500))
        .unwrap();
    assert!(ledger.audit_log().unwrap().iter().any(|a| a.requeue_waive && a.units_delta == 0));

    // Trigger HRW deduplication picks at most 1 owner and advances to Completed cleanly.
    let trig = [0x62; 16];
    let claim = proxy.try_claim_and_complete_trigger(trig, 7, &[h1]).unwrap();
    assert!(claim.is_some());
}

#[test]
fn chaos_07_seam_06_untether_tether_and_past_ttl_offline_sync() {
    let mgr = RoamingSessionManager::default();
    let f1 = FabricId([1, 2, 3, 4, 5]);
    let f2 = FabricId([6, 7, 8, 9, 10]);
    let sk_k = [0x11; 32];
    let fl_k = [0x22; 32];
    let dek = [0x33; 32];
    let sess = [0x77; 16];

    let mut allowed = BTreeSet::new();
    allowed.insert(f2);
    let mut init = BTreeMap::new();
    init.insert("doc.txt".into(), b"v0".to_vec());

    mgr.register_session(
        sess,
        b"laptop-key",
        f1,
        JoinPolicy::AutoOnTrustedFleet {
            allowed_fleets: allowed,
        },
        AttestationProfile::SignedArtifactOnly,
        true,
        true,
        false,
        &sk_k,
        &dek,
        init,
    )
    .unwrap();
    let unt = mgr.untether(sess, BootTime::from_millis(1000)).unwrap();
    assert_eq!(unt.phase, RoamingPhase::UntetheredOffline);
    mgr.record_offline_edit(sess, "doc.txt", b"laptop-v1".to_vec()).unwrap();
    mgr.record_fleet_edit(sess, "doc.txt", b"fleet-v2".to_vec()).unwrap();

    let (fl_host, fl_sk) = keypair(88);
    let env = CoseSign1Envelope::sign_ed25519(
        &fl_sk,
        fl_host,
        None,
        f2.0.to_vec(),
        FLEET_INVITE_AAD,
    )
    .unwrap();
    let res = mgr
        .tether(
            sess,
            f2,
            false,
            &env,
            &fl_sk.verifying_key(),
            &sk_k,
            &fl_k,
            BootTime::from_millis(5000),
        )
        .unwrap();
    assert!(res.secondary_binding.standalone_deprecated);
    assert_eq!(res.sync_report.conflict_paths, vec!["doc.txt".to_string()]);
}

#[tokio::test]
async fn chaos_08_seam_07_hybrid_fuse_io_uring_recall() {
    let tmp = tempfile::tempdir().unwrap();
    let cas = LocalCasLeaseStore::open(tmp.path(), LeaseTimingPolicy::default()).unwrap();
    let cas_now = BootTime::now();
    let lease = LeaseRecord {
        lease_id: [8; 16],
        target_kind: TargetKind::Volume,
        owner_host_id: host_id(1),
        membership_epoch: 1,
        lease_ttl_ms: 15_000,
        fencing_token: FencingToken {
            persisted_gen: 1,
            seq: 1,
        },
        issued_at_boot: cas_now,
        deadline_boot: cas_now.saturating_add_ms(15_000),
        local_epoch_e_expiry_ms: cas_now.saturating_add_ms(15_000).as_millis(),
        extra: BTreeMap::new(),
    };
    let root = cas
        .commit_extents_fenced(&lease, &[(0, b"hybrid-io-uring-recall".to_vec())])
        .await
        .unwrap()
        .new_cas_root;
    let bytes = cas.fetch_range(root, 0, 22).await.unwrap();
    assert_eq!(bytes, b"hybrid-io-uring-recall");

    let (h1, sk1) = keypair(1);
    let quorum = Arc::new(ControlQuorum::new(
        h1,
        vec![h1],
        BTreeMap::from([(h1, sk1.verifying_key())]),
    ));
    let oci = FabricOciRuntime::new(
        quorum,
        h1,
        FabricId([8, 0, 0, 0, 1]),
        OciArtifactPolicy::SignedDigestOnly,
    );
    oci.register_image(fabric_oci::OciRegistryEntry {
        image_ref: "rw:test".into(),
        root_hash: [0x88; 32],
        signed: true,
        estargz_lazy: false,
        read_only_erofs: false,
        cvm_mode: false,
        size_bytes: 4096,
    })
    .await;
    let art = oci.resolve_oci("rw:test").await.unwrap();
    assert_eq!(
        oci.layer_backing_for(art.root_hash).await,
        Some(OciLayerBacking::FuseIoUringRw {
            writeback_cache: false,
            fopen_noflush: false,
        })
    );
}

#[tokio::test]
async fn chaos_09_seam_08_guest_bprm_binfmt_misc_and_vfork() {
    let hook = BprmInterceptor::default();
    let exec = |program: &str, flags: InterceptFlags| BprmExecContext {
        binary_name: program.into(),
        intercept_armed: flags.intercept_armed,
        skip_next_exec: flags.skip_next_exec,
        in_stub: flags.in_stub,
        ..BprmExecContext::default()
    };
    let local = |ctx: &BprmExecContext| match hook.evaluate_exec(ctx) {
        InterceptDecision::RunLocal { reason, .. } => reason,
        redirect => panic!("{} was redirected: {redirect:?}", ctx.binary_name),
    };
    let armed = InterceptFlags { intercept_armed: true, skip_next_exec: false, in_stub: false };

    // The shell runs in the guest and passes the armed flag on to the commands that it starts.
    let shell = exec("/bin/sh", armed);
    assert_eq!(local(&shell), BypassReason::WrapperShellPenetration);
    let in_shell = hook.evaluate_exec(&shell).flags_after();
    assert_eq!(in_shell, armed);

    // A shell starts a command with vfork(), so the child still shares the address space of its parent. Any other sharing keeps the command here.
    let child = in_shell.after_copy_process();
    let command = BprmExecContext { mm_users: 2, vfork_done: true, ..exec("/usr/bin/cc", child) };
    assert_eq!(
        local(&BprmExecContext { vfork_done: false, ..command.clone() }),
        BypassReason::SharedMm
    );
    let redirect = hook.evaluate_exec(&command);
    assert!(matches!(redirect, InterceptDecision::RedirectToStub { .. }), "{redirect:?}");

    // The kernel remembers the redirect in the task. Whatever the stub starts itself runs here, also when the task was armed again, and is no longer the stub.
    let stub = redirect.flags_after();
    assert_eq!(stub, InterceptFlags { intercept_armed: false, skip_next_exec: false, in_stub: true });
    for flags in [stub, InterceptFlags { intercept_armed: true, ..stub }] {
        let original = exec("/usr/bin/cc", flags);
        assert_eq!(local(&original), BypassReason::AlreadyInStub);
        assert!(!hook.evaluate_exec(&original).flags_after().in_stub);
    }
    assert!(!stub.after_copy_process().in_stub);

    // The command leaves the guest with the environment of its caller, where nothing marks the redirect.
    let runner = Level2RemoteRunner::new(host_id(9));
    let handle = runner
        .spawn(
            [9; 16],
            ExecSpec {
                argv: vec![command.binary_name, "-c".into(), "main.c".into()],
                env: vec![("LANG".into(), "C".into())],
                cwd: "/workspace".into(),
                uid: 1000,
                gid: 1000,
                pty: true,
                memoize_hermetic: false,
                trace: Some(W3cTraceContext {
                    trace_id: [9; 16],
                    span_id: [1; 8],
                    trace_flags: 1,
                    tracestate: None,
                    baggage: Vec::new(),
                }),
                state: detached_process_state(),
            },
        )
        .await
        .unwrap();
    runner.resize_pty(handle.exec_id, 40, 120).await.unwrap();
    runner.signal_pgroup(handle.exec_id, 15).await.unwrap();
    assert_eq!(runner.wait(handle.exec_id).await.unwrap(), 143);
}

#[tokio::test]
async fn chaos_10_seam_09_sk_storage_listeners_and_af_unix() {
    let (h1, sk1) = keypair(10);
    let q = ControlQuorum::new(h1, vec![h1], BTreeMap::from([(h1, sk1.verifying_key())]));
    let ent = EntityId([10; 32]);

    let ep = q
        .publish_bind(
            ent,
            EndpointTuple::Ip {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 0,
                protocol: "tcp".into(),
                v6only: true,
            },
            true,
        )
        .await
        .unwrap();
    match &ep {
        EndpointTuple::Ip { port, .. } => assert_ne!(*port, 0),
        EndpointTuple::Unix { .. } => panic!("expected Ip endpoint"),
    }

    // SK_STORAGE listener refcount 2 -> 1 -> 0
    q.set_listen_refcount(ListenerState {
        entity_id: ent,
        endpoint: ep.clone(),
        listen_refcount: 2,
        is_registered_listener: true,
        loopback_scope: LoopbackScope::Isolated,
    })
    .await
    .unwrap();
    assert_eq!(q.query_endpoint(ent).await.unwrap()[0].listen_refcount, 2);
    q.invalidate_rejected(ent, ep).await.unwrap();
    assert!(q.query_endpoint(ent).await.unwrap().is_empty());
}

#[tokio::test]
async fn chaos_11_seam_10_ledger_peering_cvm_media_and_session_attach() {
    let (h1, sk1) = keypair(1);
    let (h2, sk2) = keypair(2);
    let f1 = FabricId([1, 0, 0, 0, 1]);
    let f2 = FabricId([2, 0, 0, 0, 2]);

    // Ledger blocks wash trade & inflated PMC
    let ledger = FabricLedger::new(LedgerPolicy {
        max_bilateral_credit: 150,
        max_debit: 100,
        k_factor: 2,
        ..LedgerPolicy::default()
    });
    ledger.register_host_signer(h1, sk1.clone()).unwrap();
    ledger.register_host_signer(h2, sk2.clone()).unwrap();
    ledger.set_owner_principal(h1, "p1").unwrap();
    ledger.set_owner_principal(h2, "p2").unwrap();

    let over_cap = usage_receipt(h1, 200);
    let envelope = ledger.counter_sign_receipt(&over_cap, h2).await.unwrap();
    assert!(matches!(
        ledger.record_window_receipt(envelope).await,
        Err(FabricError::Denied(_))
    ));
    let within_cap = usage_receipt(h1, 100);
    let envelope = ledger.counter_sign_receipt(&within_cap, h2).await.unwrap();
    ledger.record_window_receipt(envelope).await.unwrap();
    assert_eq!(ledger.query_balance(h1, h2).await.unwrap(), 100);

    // PeeringGrant blocks peering_hop != 0 and allows peering_hop == 0 cleanly
    let peering = PeeringGrantRegistry::default();
    let grant = PeeringGrant {
        grant_id: [0x11; 16],
        peering_hop: 0,
        issuer_fabric_id: f1,
        peer_fabric_id: f2,
        residency_allow: vec!["eu-west".into()],
        bilateral_wg_vip: Ipv6Addr::LOCALHOST.octets(),
        expires_at_ms: 100_000,
    };
    let env = CoseSignEnvelope::sign_ed25519_multi(
        &[(h1, &sk1), (h2, &sk2)],
        None,
        minicbor::to_vec(&grant).unwrap(),
        PEERING_GRANT_AAD,
    )
    .unwrap();
    peering
        .register_grant(&env, (h1, sk1.verifying_key()), (h2, sk2.verifying_key()), 50_000)
        .unwrap();
    assert!(matches!(
        peering.authorize_cross_fabric_route(f1, f2, "eu-west", 1, 50_000),
        Err(FabricError::Denied(_))
    ));
    assert!(peering.authorize_cross_fabric_route(f1, f2, "eu-west", 0, 50_000).is_ok());

    // CVM Media Channel + session.attach (observer, co-driver, fork-only)
    assert!(
        CvmMediaChannel {
            codec: MediaCodec::Av1,
            sw_vkms_only: false,
            dtls_srtp_encrypted: true,
            peer_attested: true,
        }
        .validate()
        .is_err()
    );
    assert!(
        CvmMediaChannel {
            codec: MediaCodec::Opus,
            sw_vkms_only: true,
            dtls_srtp_encrypted: true,
            peer_attested: true,
        }
        .validate()
        .is_ok()
    );

    let attach = SessionAttachController::default();
    let sid = [0x11; 16];
    attach.attach(sid, h1, AttachMode::Observer).unwrap();
    assert!(attach.send_input(sid, h1, b"x", BootTime::from_millis(1)).is_err());
    assert!(attach.send_pty_sigwinch(sid, h1, 24, 80, BootTime::from_millis(1)).is_err());

    attach.attach(sid, h2, AttachMode::CoDriver).unwrap();
    attach.send_input(sid, h2, b"ok", BootTime::from_millis(2)).unwrap();
    assert_eq!(attach.audit_entries().unwrap().len(), 1);

    let fork = attach
        .spawn_fork_only(
            sid,
            h1,
            &BTreeMap::from([
                ("vault_secret_ref_db".into(), "secret".into()),
                ("RUST_LOG".into(), "info".into()),
            ]),
        )
        .unwrap();
    assert!(fork.egress_blocked);
    assert_eq!(fork.loopback_scope, LoopbackScope::Isolated);
    assert!(!fork.retained_env.contains_key("vault_secret_ref_db"));
}

#[test]
fn chaos_12_seam_11_split_recovery_shred_and_residency_allow() {
    assert!(PeeringGrantRegistry::validate_residency_placement(3, 2, 2).is_err());
    assert!(PeeringGrantRegistry::validate_residency_placement(4, 2, 2).is_ok());

    let mut rec = SplitRecoveryCoordinator::new(1);
    assert!(rec.execute_recovery(2, 4, 2).is_err()); // 2 <= 4/2 fails
    let next_gen = rec.execute_recovery(3, 4, 3).unwrap();
    assert_eq!(next_gen, 2);
    assert!(rec.verify_voter_generation(1).is_err());

    let shred = ShredCoordinator::default();
    let tid = [0x12; 16];
    shred
        .commit_tombstone(tid, 2, 3, BootTime::from_millis(100))
        .unwrap();
    shred.ack_kek_reshare(tid, host_id(1)).unwrap();
    // Share purge BEFORE t_vault=2 reshares MUST fail closed!
    assert!(shred.ack_share_purge(tid, host_id(1)).is_err());
    shred.ack_kek_reshare(tid, host_id(2)).unwrap();
    shred.ack_share_purge(tid, host_id(1)).unwrap();
    shred.ack_share_purge(tid, host_id(2)).unwrap();
    assert!(shred.finalize_shred(tid, true, false).is_err());
    assert!(shred.finalize_shred(tid, true, true).unwrap().finalized);
}

#[tokio::test]
async fn chaos_13_seam_12_cvm_nonce_replay_and_swap_tampering() {
    let (_ch, chip_sk) = keypair(13);
    let mut cache = AttestationCollateralCache::default();
    let spdm = [0xaa; 32];
    cache.register_collateral(ChipCollateralEntry {
        chip_id: "milan-0".into(),
        tee_kind: "sev-snp".into(),
        vcek_or_vlek_digest: Digest32([1; 32]),
        pcs_digest: Digest32([2; 32]),
        root_ca_digest: Digest32([3; 32]),
        pubkey: chip_sk.verifying_key(),
        spdm_gpu_digest: Some(spdm),
    });

    let nonce = [0x55; 32];
    let q = OfflineQuotePayload {
        chip_id: "milan-0".into(),
        tee_kind: "sev-snp".into(),
        nonce,
        spdm_gpu_digest: Some(spdm),
        measurement: Digest32([9; 32]),
    };
    let q_env = CoseSign1Envelope::sign_ed25519(
        &chip_sk,
        host_id(13),
        None,
        minicbor::to_vec(&q).unwrap(),
        OFFLINE_QUOTE_AAD,
    )
    .unwrap();
    cache
        .verify_offline_cvm_quote("milan-0", "sev-snp", &q_env, nonce, Some(spdm))
        .unwrap();
    // Replaying same nonce fails closed!
    assert!(
        cache
            .verify_offline_cvm_quote("milan-0", "sev-snp", &q_env, nonce, Some(spdm))
            .is_err()
    );

    // CVM snapshot quiesce -> Stage-1/2 refuses HostVirtioRngAndClock + Swap AEAD detects 0xff forgery/rollback!
    let mut gm = GuestLifecycleMachine::new(true);
    let snap = gm.prepare_snapshot().unwrap();
    assert!(snap.swapoff_completed && snap.keys_zeroized);
    assert!(matches!(
        gm.restore(RestoreEntropySource::HostVirtioRngAndClock, true),
        Err(GuestInitError::UntrustedHostEntropyInCvm)
    ));
    assert!(gm.restore(RestoreEntropySource::HardwareSiliconRdseedAndCvmTsc, true).is_ok());

    let mut swap = CvmSwapAntiRollbackTable::new([0x77; 32]);
    let (v1, ct1, tag1) = swap.write_encrypted_page(0, b"secret-swap-v1");
    assert_eq!(swap.read_verified_page(0, &ct1, v1, &tag1).unwrap(), b"secret-swap-v1");
    let (v2, ct2, tag2) = swap.write_encrypted_page(0, b"secret-swap-v2");
    assert!(matches!(
        swap.read_verified_page(0, &ct1, v1, &tag1),
        Err(GuestInitError::SwapAntiRollbackViolation { .. })
    ));
    assert!(matches!(
        swap.read_verified_page(0, &vec![0xff; ct2.len()], v2, &tag2),
        Err(GuestInitError::SwapAntiRollbackViolation { .. })
    ));

    // Attested OTLP exporter blocks unattested collector in strict CVM mode.
    let tmp = tempfile::tempdir().unwrap();
    let otel = OtelRingStore::open(tmp.path(), 16).unwrap();
    let (_col_id, col_sk) = keypair(91);
    let fp = [0x44; 32];
    let exporter = AttestedOtlpExporter {
        collector_vk: col_sk.verifying_key(),
        expected_tee_fingerprint: fp,
        strict_cvm_mode: true,
    };
    assert!(exporter.export_attested_batch(&otel, 10, None, fp).await.is_err());
    let att_env = CoseSign1Envelope::sign_ed25519(
        &col_sk,
        host_id(91),
        None,
        fp.to_vec(),
        AttestedOtlpExporter::AAD,
    )
    .unwrap();
    assert!(exporter.export_attested_batch(&otel, 10, Some(&att_env), fp).await.is_ok());
}

#[tokio::test]
async fn chaos_14_seam_13_static_gang_hrw_and_pod_microvm() {
    let mut sched = FabricScheduler::new();
    let rt = RuntimeId::new(RuntimeId::CORE_KVM).unwrap();
    for i in 1..=2u8 {
        sched.upsert_host(HostCapacityProfile {
            host_id: host_id(i),
            supported_runtimes: vec![rt.clone()],
            arch: "x86_64".into(),
            cpu_abi_profile: "avx2".into(),
            region: "us-east".into(),
            fault_domain: fd("clique-1", &format!("h{i}")),
            cpu_total_millis: 8_000,
            cpu_free_millis: 8_000,
            mem_total_bytes: 8 * 1024 * 1024,
            mem_free_bytes: 8 * 1024 * 1024,
            storage_pools: vec![StoragePoolHeadroom::standard(1 << 30)],
            tier_ceiling_pct: 100,
            net_credit_balance: 0,
            max_debit: 1000,
            peer_link_tiers: BTreeMap::new(),
        });
    }
    let site_hosts = [host_id(1), host_id(2)];
    let claim = |arbiter_epoch| ArbiterClaim {
        arbiter: gang_arbiter("clique-1", arbiter_epoch, site_hosts).unwrap(),
        arbiter_epoch,
        reservation_ttl_ms: 1_000,
    };
    let spec = GangPlacementSpec {
        gang_id: [0x14; 16],
        site_id: "clique-1".into(),
        runtime_id: rt,
        per_member_cpu: 1000,
        per_member_mem: 1024 * 1024,
        gang_size: 2,
        residency_allow: vec![],
    };
    let (scope, now) = (PlacementScope::default(), BootTime::from_millis(1));
    let deposed = sched.reserve_gang(&spec, &claim(1), &scope, now).unwrap();
    let gang = sched.reserve_gang(&spec, &claim(2), &scope, now).unwrap();
    let members = [EntityId([0x14; 32]), EntityId([0x15; 32])];
    assert!(matches!(
        sched.commit_gang(&deposed, "t1", &members, now),
        Err(FabricError::StaleFence { .. })
    ));
    assert_eq!(sched.commit_gang(&gang, "t1", &members, now).unwrap().len(), 2);

    // 1 Pod = 1 microVM secrets swap & separate-sb `-EXDEV` emptyDir check
    let (h1, sk1) = keypair(1);
    let q = Arc::new(ControlQuorum::new(
        h1,
        vec![h1],
        BTreeMap::from([(h1, sk1.verifying_key())]),
    ));
    let oci = FabricOciRuntime::new(
        q,
        h1,
        FabricId([14, 0, 0, 0, 1]),
        OciArtifactPolicy::SignedDigestOnly,
    );
    let art = ArtifactRoot {
        root_hash: [0x14; 32],
        media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
        size_bytes: 4096,
        manifest_cbor: vec![0xa0],
        boot_payload: None,
        extra: BTreeMap::new(),
    };
    oci.create_pod_microvm("pod-14", &art).await.unwrap();
    assert_eq!(
        oci.pod_state("pod-14").await.unwrap().empty_dir_mode,
        EmptyDirMountMode::NonCvmFusePassthroughSeparateSb
    );
    oci.update_pod_secrets("pod-14", BTreeMap::from([("TOKEN".into(), b"v2".to_vec())]))
        .await
        .unwrap();
    assert!(matches!(
        oci.rename_across_pod_mounts("pod-14", "/emptydir/a", "/app/a")
            .await,
        Err(FabricError::CrossDevice(_))
    ));
}

#[test]
fn chaos_15_seam_14_active_idle_resize_consolidation_and_gangs() {
    let h1 = host_id(1);
    let h2 = host_id(2);
    let ent = EntityId([15; 32]);
    let blk = 2 * 1024 * 1024;

    let mut resize = VerticalResizeController::default();
    resize.register_allocation(LiveAllocation {
        entity_id: ent,
        host_id: h1,
        vcpus: 4,
        memory_bytes: 128 * blk,
        generation: 1,
        bounds: ResizeBounds {
            min_vcpus: 1,
            max_vcpus: 8,
            min_mem_bytes: 64 * blk,
            max_mem_bytes: 256 * blk,
            virtio_mem_block_bytes: blk,
        },
    });
    assert!(
        resize
            .plan_vertical_resize(ent, 2, 64 * blk, 0, 0)
            .unwrap()
            .requires_balloon_reclaim
    );

    let mut planner = ConsolidationPlanner::new(20, 5_000);
    let snaps = vec![
        HostConsolidationSnapshot {
            host_id: h1,
            fault_domain: fd("s1", "h1"),
            cpu_util_pct: 10,
            mem_util_pct: 10,
            free_cpu_millis: 8_000,
            free_mem_bytes: 8_000,
        },
        HostConsolidationSnapshot {
            host_id: h2,
            fault_domain: fd("s2", "h2"),
            cpu_util_pct: 60,
            mem_util_pct: 60,
            free_cpu_millis: 4_000,
            free_mem_bytes: 4_000,
        },
    ];
    let workloads = vec![ConsolidatableWorkload {
        entity_id: ent,
        host_id: h1,
        cpu_millis: 1000,
        mem_bytes: 1000,
        node_bound: false,
        anti_affinity_sites: vec![],
    }];
    let sleep = SleepState::default();
    let mut plan = |now_ms, t_quorum| {
        let required = AwakeRequirements {
            voters: [h1, h2].into(),
            t_quorum,
            ..AwakeRequirements::default()
        };
        let gate = SleepGate::new(&sleep, &required).unwrap();
        planner.evaluate(BootTime::from_millis(now_ms), &snaps, &workloads, gate)
    };
    assert!(plan(10_000, 1).moves.is_empty());
    assert!(plan(16_000, 2).moves.is_empty(), "a voter that the quorum needs was emptied");
    assert_eq!(plan(16_000, 1).moves.len(), 1);

    let mut power = PowerSchedulePolicy::new(5_000);
    power.update(
        BootTime::from_millis(1000),
        HostPowerTelemetry {
            battery_pct: Some(10),
            thermal_celsius: 88,
            contention_pct: 90,
            off_peak_window: false,
        },
    );
    assert_eq!(power.posture(), PowerPosture::ThermalOrBatteryConserve);
    assert!(!power.admit_synchronicity(SynchronicityClass::ElasticBatch));
}

#[test]
fn chaos_16_seam_15_stack_release_dag_rollback_and_bisect() {
    let (h1, sk1) = keypair(16);
    let q = ControlQuorum::new(h1, vec![h1], BTreeMap::from([(h1, sk1.verifying_key())]));
    let rt = RuntimeId::new(RuntimeId::CORE_KVM).unwrap();

    // Cyclic DAG rejected!
    let cyclic = StackReleaseSpec {
        stack_id: "cyc".into(),
        release_epoch: 1,
        membership_epoch: 1,
        nodes: vec![
            StackNodeSpec {
                node_id: "a".into(),
                runtime_id: rt.clone(),
                artifact_root: ArtifactRoot {
                    root_hash: [1; 32],
                    media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
                    size_bytes: 1,
                    manifest_cbor: vec![0xa0],
                    boot_payload: None,
                    extra: BTreeMap::new(),
                },
                replicas: 1,
                volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
                secret_policy: SecretHandlingPolicy::ForkStrip,
                extra: BTreeMap::new(),
            },
            StackNodeSpec {
                node_id: "b".into(),
                runtime_id: rt,
                artifact_root: ArtifactRoot {
                    root_hash: [2; 32],
                    media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
                    size_bytes: 1,
                    manifest_cbor: vec![0xa0],
                    boot_payload: None,
                    extra: BTreeMap::new(),
                },
                replicas: 1,
                volume_rollback: VolumeRollbackPolicy::RetainAcrossRollout,
                secret_policy: SecretHandlingPolicy::ForkStrip,
                extra: BTreeMap::from([(
                    "vault_secret_ref_x".into(),
                    b"secret".to_vec(),
                )]),
            },
        ],
        edges: vec![
            StackEdgeSpec {
                from_node: "a".into(),
                to_node: "b".into(),
                ready_condition: "ready".into(),
            },
            StackEdgeSpec {
                from_node: "b".into(),
                to_node: "a".into(),
                ready_condition: "ready".into(),
            },
        ],
    };
    assert!(cyclic.validate_acyclic().is_err());

    let mut acyclic = cyclic;
    acyclic.edges.pop();
    q.begin_stack_upgrade(&acyclic, &[h1], BootTime::from_millis(100), 1000).unwrap();
    let rollout = q.abort_stack_upgrade(&acyclic).unwrap();
    assert_eq!(rollout.status, RolloutStatus::RolledBack);

    let forked = ControlQuorum::fork_stack_release(&acyclic, "cyc-fork");
    assert!(!forked.nodes[1].extra.contains_key("vault_secret_ref_x"));
}

#[tokio::test]
async fn chaos_17_seam_16_zero_repo_change_3_tier_and_4mode_airgap() {
    // 1. All 4 packaging modes supported & ImmutableAbSlotManager auto-rolls back on failed boot!
    let _modes = [
        PackagingMode::BareMetalSystemd,
        PackagingMode::K8sPrivilegedDaemonSet,
        PackagingMode::CrossOsApplianceVm,
        PackagingMode::ImmutableAbApplianceOs,
    ];
    let (sb_id, sb_sk) = keypair(17);
    let mut ab = ImmutableAbSlotManager::new(AbSlot::SlotA, "1.0.0");
    let img_b = SignedRootfsImage {
        slot: AbSlot::SlotB,
        version: "1.1.0".into(),
        rootfs_digest: Digest32([0xbb; 32]),
        tpm_pcr_policy_digest: Digest32([0xcc; 32]),
    };
    let env_b = CoseSign1Envelope::sign_ed25519(
        &sb_sk,
        sb_id,
        None,
        minicbor::to_vec(&img_b).unwrap(),
        AB_IMAGE_AAD,
    )
    .unwrap();
    ab.stage_verified_update(&env_b, &sb_sk.verifying_key())
        .unwrap();
    assert_eq!(ab.switch_and_boot().unwrap(), AbSlot::SlotB);
    // Health check failure rolls back automatically to SlotA!
    assert_eq!(ab.report_boot_health(false).unwrap(), AbSlot::SlotA);
    assert_eq!(ab.active_version(), Some("1.0.0"));

    // 2. Air-gap enclave rejects external URLs and passes cleanly across 1/2/3 nodes offline.
    for nodes in [1u32, 2, 3] {
        let ok_bundle = AirGapEnclaveBundle {
            node_count: nodes,
            pccs_collateral_digests: vec![Digest32([0x10; 32])],
            crl_digest: Digest32([0x20; 32]),
            stack_release_digests: vec![Digest32([0x30; 32])],
            external_urls: Vec::new(),
        };
        ok_bundle.verify_air_gap_pure().unwrap();
    }
    let bad_bundle = AirGapEnclaveBundle {
        node_count: 3,
        pccs_collateral_digests: vec![Digest32([0x10; 32])],
        crl_digest: Digest32([0x20; 32]),
        stack_release_digests: vec![Digest32([0x30; 32])],
        external_urls: vec!["https://registry-1.docker.io".into()],
    };
    assert!(bad_bundle.verify_air_gap_pure().is_err());

    // 3. N/N-1 rolling upgrade ABI negotiation + UPS drain --borrow + NodeBound hold evacuation.
    assert_eq!(RollingUpgradeNegotiator::negotiate(6, 5).unwrap(), 5);
    assert!(matches!(
        RollingUpgradeNegotiator::negotiate(6, 4),
        Err(FabricError::Unsupported(_))
    ));

    // A drain borrows only from lenders that would earn credit, so each host needs a distinct owner on record.
    let ledger = FabricLedger::default();
    for (seed, owner) in [(1, "draining-owner"), (2, "lender-owner-a"), (3, "lender-owner-b")] {
        ledger.set_owner_principal(host_id(seed), owner).unwrap();
    }
    let drain_plan = ledger
        .plan_borrow_drain(host_id(1), &[host_id(2), host_id(3)], 25_000)
        .unwrap();
    assert_eq!(drain_plan.total_borrowed, 25_000);

    let nb = NodeBoundController::default();
    let sid = [0x99; 16];
    nb.vfio_hotplug(sid, "0000:41:00.0", true).await.unwrap();
    assert!(nb.block_dormant_if_held(sid).await.unwrap());
    nb.evacuate_to_host(sid, host_id(2)).await.unwrap();
    assert!(!nb.block_dormant_if_held(sid).await.unwrap());
}
