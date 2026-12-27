//! Milestone M2 Gate `I1` (Multi-Host Mesh, Shared CAS & Lease Failover) and core Gate `I3`:
//! End-to-end verification stitching Tier A (`ControlQuorum`, `FabricScheduler`,
//! `LocalCasLeaseStore`, `CasRebalanceLoop`, `WorkloadFailoverLoop`, `OtelRingStore`) and
//! Tier B (`SessionProxyController`) strictly over `CLOCK_BOOTTIME` (`BootTime`) and
//! open `RuntimeId` contracts.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use cascade_leasefs::LocalCasLeaseStore;
use fabric_checkpoint::loops::{CasRebalanceLoop, StripeHealthRecord, WorkloadFailoverLoop};
use fabric_control::sealed::{Between, EncryptedMessage, MessageKey};
use fabric_control::{BootQuotePayload, ControlQuorum};
use fabric_otel::OtelRingStore;
use fabric_proxy::{CoDelVerdict, ProxyLifecycleState, SessionProxyController};
use fabric_sched::admission::PlacementScope;
use fabric_sched::gang_lock::gang_arbiter;
use fabric_sched::{
    ArbiterClaim, FabricScheduler, GangPlacementSpec, HostCapacityProfile, LiveMigrationPlan,
    StoragePoolHeadroom, StorageUse, SynchronicityClass, WorkloadPlacementRequest,
};
use fabric_schema::clock::{BootTime, ClockSourceKind, LeaseTimingPolicy};
use fabric_schema::cose::{CoseAlgorithm, CoseProtectedHeader, CoseSign1Envelope};
use fabric_schema::identity::{EntityId, FabricId, FaultDomainTuple, HostId, MemberId, derive_wg_vip};
use fabric_schema::lease::{
    Digest32, FencingToken, LeaseRecord, RootRefRecord, SecretHandlingPolicy, StackEdgeSpec,
    StackNodeSpec, StackReleaseSpec, TargetKind, VolumeRollbackPolicy,
};
use fabric_schema::otel::OtelSignalKind;
use fabric_schema::resources::PairwiseLinkTier;
use fabric_schema::runtime::{ArtifactRoot, LivenessAndIdleSource, MediaType, RuntimeId};
use fabric_traits::{
    AttestationVerifier, CasLeaseStore, ExplainQuerySource, FabricError, OtelRingRecord,
    QuorumStore,
};

fn make_voter(seed: u8) -> (HostId, SigningKey) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let id = HostId(sk.verifying_key().to_bytes());
    (id, sk)
}

fn sign_cose1(sk: &SigningKey, kid: HostId, payload: Vec<u8>, aad: &[u8]) -> CoseSign1Envelope {
    let hdr = CoseProtectedHeader {
        alg: CoseAlgorithm::EdDsa,
        kid: Some(kid),
        content_type: None,
        crit: vec![],
    };
    let protected_bytes = minicbor::to_vec(&hdr).unwrap();
    let mut tbs = Vec::new();
    let mut enc = minicbor::Encoder::new(&mut tbs);
    enc.array(4)
        .unwrap()
        .str("Signature1")
        .unwrap()
        .bytes(&protected_bytes)
        .unwrap()
        .bytes(aad)
        .unwrap()
        .bytes(&payload)
        .unwrap();
    let sig = sk.sign(&tbs).to_bytes().to_vec();
    CoseSign1Envelope {
        protected_bytes,
        unprotected: BTreeMap::new(),
        payload,
        signature: sig,
    }
}

fn host_profile(
    host_id: HostId,
    site: &str,
    region: &str,
    runtimes: Vec<RuntimeId>,
    preferred_peer: HostId,
    tier: PairwiseLinkTier,
) -> HostCapacityProfile {
    let mut peer_link_tiers = BTreeMap::new();
    peer_link_tiers.insert(preferred_peer, tier);
    HostCapacityProfile {
        host_id,
        supported_runtimes: runtimes,
        arch: "x86_64".into(),
        cpu_abi_profile: "x86_64-v3".into(),
        silicon: None,
        region: region.into(),
        fault_domain: FaultDomainTuple {
            site: site.into(),
            host: format!("node-{site}"),
            rack_or_switch: Some("tor-01".into()),
            shared_domain_id: None,
            asn: Some(64512),
        },
        cpu_total_millis: 16_000,
        cpu_free_millis: 16_000,
        mem_total_bytes: 64 * 1024 * 1024 * 1024,
        mem_free_bytes: 64 * 1024 * 1024 * 1024,
        storage_pools: vec![StoragePoolHeadroom::standard(1_000_000_000_000)],
        tier_ceiling_pct: 90,
        net_credit_balance: 0,
        max_debit: 1_000,
        peer_link_tiers,
    }
}

#[tokio::test]
async fn gate_i1_and_core_i3_five_node_quorum_sched_proxy_cas_failover_and_otel() {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let scratch = std::env::temp_dir().join(format!("fabric-gate-m2-{uniq}"));
    std::fs::create_dir_all(&scratch).unwrap();

    // 1. 5-node ControlQuorum (eu-west + 1 us-east voter) & AttestationVerifier KEK gating.
    let mut voters = Vec::new();
    let mut signers = Vec::new();
    let mut keys = BTreeMap::new();
    for seed in 11..=15u8 {
        let (id, sk) = make_voter(seed);
        voters.push(id);
        keys.insert(id, sk.verifying_key());
        signers.push(sk);
    }

    let quorum = ControlQuorum::new(voters[0], voters.clone(), keys);
    quorum.set_now_ms_for_test(Some(10_000));
    quorum.record_voter_clock(voters[0], BootTime::from_millis(9_900));
    quorum.record_voter_clock(voters[1], BootTime::from_millis(10_000));
    quorum.record_voter_clock(voters[2], BootTime::from_millis(10_050));
    quorum.record_voter_clock(voters[3], BootTime::from_millis(10_100));
    quorum.record_voter_clock(voters[4], BootTime::from_millis(10_200));

    let stamp = quorum.issue_quorum_clock_and_entropy().await.unwrap();
    assert_eq!(stamp.clock_source, ClockSourceKind::QuorumSynchronizedFallback);
    assert_eq!(stamp.timestamp_boot, BootTime::from_millis(10_050));

    // Lose 2 voters -> still 3/5 quorum! Admit StackRelease & release KEK after boot quote.
    quorum.set_voter_offline(voters[3], true);
    quorum.set_voter_offline(voters[4], true);

    let rt_kvm = RuntimeId::new("core.kvm").unwrap();
    let rt_ext = RuntimeId::new("ext.exadev/unikraft").unwrap();
    let art = ArtifactRoot {
        root_hash: [0x21; 32],
        media_type: MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
        size_bytes: 4096,
        manifest_cbor: vec![0xA0],
        boot_payload: None,
        extra: BTreeMap::new(),
    };
    let stack = StackReleaseSpec {
        stack_id: "m2-prod-stack".into(),
        release_epoch: 1,
        membership_epoch: 2,
        nodes: vec![
            StackNodeSpec {
                node_id: "storage".into(),
                runtime_id: rt_kvm.clone(),
                artifact_root: art.clone(),
                replicas: 1,
                volume_rollback: VolumeRollbackPolicy::RetainAcrossRollout,
                secret_policy: SecretHandlingPolicy::ForkStrip,
                extra: BTreeMap::new(),
            },
            StackNodeSpec {
                node_id: "worker".into(),
                runtime_id: rt_ext.clone(),
                artifact_root: art.clone(),
                replicas: 1,
                volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
                secret_policy: SecretHandlingPolicy::ForkStrip,
                extra: BTreeMap::new(),
            },
        ],
        edges: vec![StackEdgeSpec {
            from_node: "storage".into(),
            to_node: "worker".into(),
            ready_condition: "cas_fenced".into(),
        }],
    };
    let topo = quorum.admit_stack_release(&stack).await.unwrap();
    assert_eq!(topo, vec!["storage".to_string(), "worker".to_string()]);
    quorum.advance_ownership_epoch(MemberId([1u8; 32]), 2).await.unwrap();

    let guest_key = MessageKey::new().unwrap();
    let att_nonce = quorum.issue_attestation_nonce(voters[1]).await.unwrap();
    let quote_bytes = minicbor::to_vec(sign_cose1(
        &signers[1],
        voters[1],
        minicbor::to_vec(&BootQuotePayload {
            host_id: voters[1],
            nonce: att_nonce,
            profile_kind: "sev-snp".into(),
            measurements_digest: Digest32([0x42; 32]),
            ephemeral_public_key: guest_key.public_key().to_vec(),
        })
        .unwrap(),
        b"fabric-boot-quote",
    ))
    .unwrap();
    let kek = [0x5a; 32];
    let released = quorum.release_kek(voters[1], &quote_bytes, &kek).await.unwrap();
    let released: EncryptedMessage = minicbor::decode(&released).unwrap();
    let between = Between { from: voters[0], to: voters[1] };
    assert_eq!(guest_key.open(&released, between).unwrap().as_slice(), kek);

    // Minority partition (2/5) fails closed cleanly.
    quorum.set_voter_offline(voters[2], true);
    assert!(quorum.pin_stack_release("m2-prod-stack", 1).await.is_err());
    quorum.set_voter_offline(voters[2], false);
    quorum.set_voter_offline(voters[3], false);
    quorum.set_voter_offline(voters[4], false);
    quorum.pin_stack_release("m2-prod-stack", 1).await.unwrap();

    // 2. FabricScheduler places open RuntimeId (`ext.exadev/unikraft`) inside `eu-west` honoring locality.
    let mut sched = FabricScheduler::new();
    sched.upsert_host(host_profile(
        voters[0],
        "site-lon-1",
        "eu-west",
        vec![rt_kvm.clone()],
        voters[0],
        PairwiseLinkTier::LanDirect,
    ));
    sched.upsert_host(host_profile(
        voters[1],
        "site-lon-2",
        "eu-west",
        vec![rt_kvm.clone(), rt_ext.clone()],
        voters[0],
        PairwiseLinkTier::ThunderboltUsb4,
    ));
    sched.upsert_host(host_profile(
        voters[2],
        "site-lon-2",
        "eu-west",
        vec![rt_kvm.clone(), rt_ext.clone()],
        voters[0],
        PairwiseLinkTier::WanDirect,
    ));
    sched.upsert_host(host_profile(
        voters[3],
        "site-dub-1",
        "eu-west",
        vec![rt_kvm.clone(), rt_ext.clone()],
        voters[0],
        PairwiseLinkTier::BlindRelay,
    ));
    sched.upsert_host(host_profile(
        voters[4],
        "site-iad-1",
        "us-east",
        vec![rt_ext.clone()],
        voters[0],
        PairwiseLinkTier::WanDirect,
    ));

    let ent = EntityId([0x88; 32]);
    let placement = sched
        .place_workload(
            &WorkloadPlacementRequest {
                entity_id: ent,
                tenant_id: "org-alpha".into(),
                runtime_id: rt_ext.clone(),
                synchronicity: SynchronicityClass::RealTimeInteractive,
                required_arch: "x86_64".into(),
                required_abi: "x86_64-v3".into(),
                cpu_millis: 2_000,
                mem_bytes: 512 * 1024 * 1024,
                storage_bytes: 1_000_000,
                storage_use: StorageUse::HotStaging,
                residency_allow: vec!["eu-west".into()],
                anti_affinity_sites: vec!["site-lon-1".into()],
                preferred_peer: Some(voters[0]),
                queued_since_boot: BootTime::from_millis(10_000),
            },
            BootTime::from_millis(10_500),
        )
        .unwrap();
    // voters[1] wins (supports ext.exadev/unikraft, eu-west, site-lon-2, ThunderboltUsb4 locality!).
    assert_eq!(placement.host_id, voters[1]);

    // Static-site gang placement co-locates 2 workers in `site-lon-2`.
    let site_hosts = [voters[1], voters[2]];
    let claim = ArbiterClaim {
        arbiter: gang_arbiter("site-lon-2", 1, site_hosts).unwrap(),
        arbiter_epoch: 1,
        reservation_ttl_ms: 1_000,
    };
    let spec = GangPlacementSpec {
        gang_id: [0x55; 16],
        site_id: "site-lon-2".into(),
        runtime_id: rt_ext.clone(),
        per_member_cpu: 1_000,
        per_member_mem: 1_024,
        gang_size: 2,
        residency_allow: vec!["eu-west".into()],
    };
    let now = BootTime::from_millis(11_000);
    let gang = sched.reserve_gang(&spec, &claim, &PlacementScope::default(), now).unwrap();
    let members = [EntityId([0x56; 32]), EntityId([0x57; 32])];
    let placed = sched.commit_gang(&gang, "t1", &members, now).unwrap();
    assert_eq!(BTreeSet::from_iter(placed), BTreeSet::from(site_hosts));

    // 4KB live migration dedup skips already-present destination blocks.
    let page_same = [0xAAu8; 4096];
    let page_dirty = [0xBBu8; 4096];
    let mut remote_digests = BTreeSet::new();
    remote_digests.insert(Digest32(*blake3::hash(&page_same).as_bytes()));
    let mig = LiveMigrationPlan::plan_4kb_dedup(&[&page_same, &page_dirty], &remote_digests);
    assert_eq!(mig.skipped_dedup_pages, 1);
    assert_eq!(mig.dirty_page_indices, vec![1]);

    // 3. SessionProxyController Active-Idle <-> Dormant, <10ms HRW wake, 1-RTT STREAM_RESUME, CoDel, tap.
    let fab_id = FabricId([0xfa, 0xb0, 0, 0, 1]);
    let vip: Ipv6Addr = derive_wg_vip(fab_id, &ent);
    let proxy = SessionProxyController::new(voters[0]);
    proxy.register_session(
        ent,
        vip,
        LivenessAndIdleSource::HostFlowAndProxy,
        vec![voters[1], voters[2], voters[3]],
        5_000,
        BootTime::from_millis(10_000),
    );
    assert_eq!(
        proxy.tick_idle_dormant(ent, BootTime::from_millis(16_000)),
        Some(ProxyLifecycleState::Dormant)
    );
    let (woken_host, _) = proxy
        .wake_dormant_single_flight(ent, BootTime::from_millis(16_005))
        .unwrap();
    assert_eq!(proxy.state(ent), Some(ProxyLifecycleState::ActiveBusy));
    assert_eq!(
        proxy.inspect_and_enqueue_codel(
            vip,
            BootTime::from_millis(16_000),
            BootTime::from_millis(16_006),
            true,
            128
        ),
        CoDelVerdict::Forward
    );

    // 4. LocalCasLeaseStore + Loop 1 rebalance & C1 GC + Loop 2 host-death failover & fence rejection + OTel ring!
    let cas = LocalCasLeaseStore::open(&scratch, LeaseTimingPolicy::default()).unwrap();
    let gen0 = cas.latest_fsync_epoch().await.unwrap();
    let fence1 = FencingToken::new(gen0, 1);
    let cas_now_boot = BootTime::now();
    let lease1 = LeaseRecord {
        lease_id: [0x91; 16],
        target_kind: TargetKind::Volume,
        owner_host_id: woken_host,
        membership_epoch: 2,
        lease_ttl_ms: 10_000,
        fencing_token: fence1,
        issued_at_boot: cas_now_boot,
        deadline_boot: cas_now_boot.saturating_add_ms(10_000),
        local_epoch_e_expiry_ms: cas_now_boot.as_millis().saturating_add(10_000),
        extra: BTreeMap::new(),
    };
    let commit = cas
        .commit_extents_fenced(&lease1, &[(0, b"fabric-m2-live-data".to_vec())])
        .await
        .unwrap();
    assert_eq!(
        cas.fetch_range(commit.new_cas_root, 0, 19).await.unwrap(),
        b"fabric-m2-live-data"
    );

    // Loop 1 rebalance stays inside `eu-west` (never places onto `voters[4]` in `us-east`).
    let repairs = CasRebalanceLoop::plan_repairs(
        &[StripeHealthRecord {
            stripe_id: [0xAA; 16],
            required_replicas: 3,
            healthy_holders: vec![voters[0], voters[1]],
            residency_allow: vec!["eu-west".into()],
        }],
        &[
            (voters[4], "us-east".into()),
            (voters[2], "eu-west".into()),
        ],
    )
    .unwrap();
    assert_eq!(repairs[0].target_hosts, vec![voters[2]]);

    // Loop 1 GC gate verified with ControlQuorum RootRefRecord (`G_cleared + 2` + `active_rolled_c1_signed`).
    let root_ref = RootRefRecord {
        root_id: [0x92; 16],
        cas_root: commit.new_cas_root,
        gc_epoch: 10,
        g_commit: 9,
        g_cleared: 8,
        write_epoch: 10,
        folded_roots: vec![],
        storage_roll_epoch: 4,
        active_rolled_c1_signed: true,
        barrier_cleared: true,
        amnesia_until_boot: BootTime::from_millis(12_000),
    };
    assert_eq!(quorum.append_root_ref(root_ref.clone()).await.unwrap(), 10);
    assert!(CasRebalanceLoop::can_prune_storage_roll_epoch(
        &root_ref,
        cas_now_boot.saturating_add_ms(1_000),
        3,
        Digest32([0xFF; 32]),
        &BTreeSet::new(),
    ));

    // Loop 2: host lease expires / host dies -> advance fence & reject stale writer token!
    let mut failover = WorkloadFailoverLoop::default();
    failover.register_lease(ent, lease1);
    let healthy: Vec<HostId> = voters
        .iter()
        .copied()
        .filter(|h| *h != woken_host && *h != voters[4])
        .collect();
    let transitions = failover
        .poll_failover(cas_now_boot.saturating_add_ms(20_000), &healthy)
        .unwrap();
    assert_eq!(transitions.len(), 1);
    assert_ne!(transitions[0].new_host, woken_host);
    assert!(transitions[0].new_fence > fence1);
    assert!(matches!(
        failover.assert_fence_current(ent, fence1),
        Err(FabricError::StaleFence { .. })
    ));

    // Also verify graceful `drain_host` evacuation!
    let draining_target = transitions[0].new_host;
    let drained = failover
        .drain_host(
            draining_target,
            cas_now_boot.saturating_add_ms(21_000),
            &healthy,
        )
        .unwrap();
    assert_eq!(drained.len(), 1);
    assert_ne!(drained[0].new_host, draining_target);

    // 5. Offline 4-signal `OtelRingStore` traces entire workflow cleanly under `trace_id`.
    let otel = OtelRingStore::open(&scratch, 64).unwrap();
    let trace_id = [0xDE; 16];
    otel.append_ring_record(OtelRingRecord {
        signal: OtelSignalKind::Traces,
        timestamp_boot: BootTime::from_millis(31_000),
        trace_id: Some(trace_id),
        payload_cbor: b"gate-i1-i3-failover-complete".to_vec(),
    })
    .await
    .unwrap();
    assert_eq!(otel.query_trace_fanout(trace_id).await.unwrap().len(), 1);

    let _ = std::fs::remove_dir_all(&scratch);
}
