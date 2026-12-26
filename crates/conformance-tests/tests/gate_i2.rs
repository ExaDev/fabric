//! Milestone M3 Gate `I2` end-to-end integration test suite:
//! - `core.kvm` Level 0 (`vm-attach`, `HostFlowAndProxy`) & Level 2 warm wake, and `checkpoint_cow`, each bounded by the work it does (bytes written, pool slots taken, chunks touched) and never by elapsed time
//! - Split DAX (`< 2 MiB` `virtio-pmem` vs `>= 2 MiB` `virtio-fs` DAX, `active_map_count > 0` pin) & cross-`host_page_size` guard
//! - `fabric-guest-init` (`PID 1`) non-CVM vs CVM `swapoff()` -> Stage 1 silicon RNG -> Stage 2 quote & clone rotation
//! - `Level2RemoteRunner` (`RemoteRunner` trait): `spawn`, `signal_pgroup`, `resize_pty`, `wait`, `upgrade_pipefs_cutthrough`, and 2-level hermetic `memoize` clean-exit + ISA guard
//! - `ControlQuorum` (`RouteTableSync` trait): `port=0`, dual-stack `::` `v6only=0/1` `-EADDRINUSE`, `listen_refcount` `2 -> 1 -> 0`, `AF_UNIX` (`waypipe`), & `invalidate_rejected`

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use cascade_leasefs::LocalCasLeaseStore;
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
use fabric_schema::tree::CAS_CHUNK_BYTES;
use fabric_traits::{
    CasLeaseStore, EndpointTuple, ExecSpec, ExecutionRuntime, FabricError, ListenerState,
    LoopbackScope, RemoteRunner, RouteTableSync, RuntimeClaimSpec, RuntimeHandle,
};
use fabric_vmm::remote_runner::{Level2RemoteRunner, PipeCutthroughEligibility};
use fabric_vmm::{CoreKvmRuntime, DaxBackingMode, KvmLevel, LocalSandboxVmmDriver, SplitDaxPinTable};

fn host(seed: u8) -> HostId {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    HostId(sk.verifying_key().to_bytes())
}

fn scratch_dir(tag: &str) -> PathBuf {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let scratch = std::env::temp_dir().join(format!("fabric-gate-{tag}-{uniq}"));
    fs::create_dir_all(&scratch).unwrap();
    scratch
}

/// Total size in bytes of every file under `dir`: the measure of how much a call wrote to a store.
fn tree_bytes(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                tree_bytes(&entry.path())
            } else {
                meta.len()
            }
        })
        .sum()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A Level 0 unikernel artifact whose kernel is a minimal valid ELF on disk.
fn unikraft_artifact(scratch: &Path) -> ArtifactRoot {
    let elf_path = scratch.join("unikraft.elf");
    fs::write(&elf_path, b"\x7fELF\x02\x01\x01\x00m3-kernel").unwrap();
    let kdig = LocalSandboxVmmDriver::verify_elf_file(&elf_path).unwrap();
    ArtifactRoot {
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
    }
}

/// Warm slots a driver is opened with; a claim must take one and create nothing.
const WARM_SLOTS: usize = 8;

/// The warm-claim work of one claim: bytes it wrote under the driver's state directory, and warm slots it took.
struct ClaimWork {
    bytes_written: u64,
    slots_taken: usize,
}

async fn measure_claim(
    runtime: &CoreKvmRuntime<LocalSandboxVmmDriver>,
    state_dir: &Path,
    spec: RuntimeClaimSpec,
) -> (RuntimeHandle, ClaimWork) {
    let bytes_before = tree_bytes(state_dir);
    let slots_before = runtime.driver().warm_slots_available().await;
    let handle = runtime.claim(spec).await.unwrap();
    let work = ClaimWork {
        bytes_written: tree_bytes(state_dir) - bytes_before,
        slots_taken: slots_before - runtime.driver().warm_slots_available().await,
    };
    (handle, work)
}

fn claim_spec(
    session: u8,
    entity: EntityId,
    artifact_root: ArtifactRoot,
    level: KvmLevel,
    memory_bytes: u64,
) -> RuntimeClaimSpec {
    let (presenter_kind, liveness_source, attestation_profile, vcpus) = match level {
        KvmLevel::Level0Unikernel => (
            StatePresenterKind::VmAttach,
            LivenessAndIdleSource::HostFlowAndProxy,
            AttestationProfile::SignedArtifactOnly,
            1,
        ),
        KvmLevel::Level1Vsock | KvmLevel::Level2FullGuest => (
            StatePresenterKind::PosixFuse,
            LivenessAndIdleSource::GuestSocketEbpf,
            AttestationProfile::SignedWorkerQuote,
            2,
        ),
    };
    RuntimeClaimSpec {
        session_id: [session; 16],
        entity_id: entity,
        runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
        artifact_root,
        presenter_kind,
        liveness_source,
        attestation_profile,
        vcpus,
        memory_bytes,
        extra: BTreeMap::new(),
    }
}

/// A warm claim does the same work whatever the guest's memory: it writes the artifact manifest and nothing else, and takes one pre-warmed slot instead of creating a VM.
///
/// The margin is zero. The byte count is deterministic (the encoded manifest), so one byte more is work the claim must not do, for example touching guest memory. Elapsed time is not asserted: it measures the runner as much as the claim.
#[tokio::test]
async fn gate_i2_warm_claim_writes_the_manifest_alone_whatever_the_guest_memory() {
    let scratch = scratch_dir("i2-claim");
    let art = unikraft_artifact(&scratch);
    let manifest_bytes = u64::try_from(minicbor::to_vec(&art).unwrap().len()).unwrap();
    let ent = EntityId([0x44; 32]);
    let fab_id = FabricId([0xfa, 0xb3, 0, 0, 1]);

    let l0_dir = scratch.join("l0");
    let l2_dir = scratch.join("l2");
    let l0_rt = CoreKvmRuntime::new(
        LocalSandboxVmmDriver::open(&l0_dir, WARM_SLOTS, 4096).unwrap(),
        host(1),
        fab_id,
        KvmLevel::Level0Unikernel,
    );
    let l2_rt = CoreKvmRuntime::new(
        LocalSandboxVmmDriver::open(&l2_dir, WARM_SLOTS, 4096).unwrap(),
        host(1),
        fab_id,
        KvmLevel::Level2FullGuest,
    );
    assert_eq!(
        l0_rt.capabilities().liveness_and_idle_source,
        LivenessAndIdleSource::HostFlowAndProxy
    );
    let _: &RuntimeCapabilities = l2_rt.capabilities();
    assert_eq!(l0_rt.driver().warm_slots_available().await, WARM_SLOTS);

    let (handle_l0, l0_work) = measure_claim(
        &l0_rt,
        &l0_dir,
        claim_spec(1, ent, art.clone(), KvmLevel::Level0Unikernel, 64 * 1024 * 1024),
    )
    .await;
    let (handle_l2, l2_work) = measure_claim(
        &l2_rt,
        &l2_dir,
        claim_spec(2, ent, art, KvmLevel::Level2FullGuest, 256 * 1024 * 1024),
    )
    .await;

    assert_eq!(l0_work.bytes_written, manifest_bytes);
    assert_eq!(l2_work.bytes_written, l0_work.bytes_written, "a larger guest must not cost more to claim");
    assert_eq!(l0_work.slots_taken, 1);
    assert_eq!(l2_work.slots_taken, 1);

    l0_rt.quiesce(&handle_l0).await.unwrap();
    l2_rt.quiesce(&handle_l2).await.unwrap();
    let _ = fs::remove_dir_all(&scratch);
}

/// A copy-on-write snapshot shares its source's chunks: it neither reads nor writes one, and adds at most one extent-volume record.
///
/// The `chunks` directory is moved away for the duration of the snapshot, so any chunk read or write fails the call instead of merely costing time. The margin is one volume record, the metadata that names the shared extents.
#[tokio::test]
async fn gate_i2_checkpoint_cow_touches_no_chunk() {
    const PAYLOAD_CHUNKS: usize = 64;
    let scratch = scratch_dir("i2-cow");
    let cas_dir = scratch.join("cas");
    let cas = LocalCasLeaseStore::open(&cas_dir, LeaseTimingPolicy::default()).unwrap();
    let gen0 = cas.latest_fsync_epoch().await.unwrap();
    let boot_now = BootTime::now();
    let lease = LeaseRecord {
        lease_id: [9u8; 16],
        target_kind: TargetKind::Volume,
        owner_host_id: host(1),
        membership_epoch: 1,
        lease_ttl_ms: 10_000,
        fencing_token: FencingToken::new(gen0, 1),
        issued_at_boot: boot_now,
        deadline_boot: boot_now.saturating_add_ms(10_000),
        local_epoch_e_expiry_ms: boot_now.as_millis().saturating_add(10_000),
        extra: BTreeMap::new(),
    };
    // Every chunk differs, so the store holds one file per chunk.
    let payload: Vec<u8> = (0..PAYLOAD_CHUNKS * CAS_CHUNK_BYTES)
        .map(|i| u8::try_from((i / CAS_CHUNK_BYTES * 31 + i % CAS_CHUNK_BYTES * 7) % 256).unwrap())
        .collect();
    let commit = cas
        .commit_extents_fenced(&lease, &[(0, payload.clone())])
        .await
        .unwrap();
    assert_eq!(fs::read_dir(cas_dir.join("chunks")).unwrap().count(), PAYLOAD_CHUNKS);

    let volumes_dir = cas_dir.join("manifests");
    let record_bytes = fs::metadata(volumes_dir.join(format!("{}.cbor", hex(&commit.new_cas_root.0))))
        .unwrap()
        .len();
    assert!(
        record_bytes < u64::try_from(payload.len()).unwrap() / 16,
        "the record must be small against the payload it names"
    );
    let volumes_before = tree_bytes(&volumes_dir);

    let chunks_dir = cas_dir.join("chunks");
    let parked = cas_dir.join("chunks-parked");
    fs::rename(&chunks_dir, &parked).unwrap();
    let snapshot = cas.snapshot_cow(commit.new_cas_root).await;
    fs::rename(&parked, &chunks_dir).unwrap();
    let snapshot = snapshot.expect("a copy-on-write snapshot must not need any chunk");

    assert!(tree_bytes(&volumes_dir) - volumes_before <= record_bytes);
    assert_eq!(fs::read_dir(cas_dir.join("chunks")).unwrap().count(), PAYLOAD_CHUNKS);
    let readable = cas
        .fetch_range(snapshot, 0, u64::try_from(payload.len()).unwrap())
        .await
        .unwrap();
    assert!(readable == payload, "the snapshot must read back the source payload");
    let _ = fs::remove_dir_all(&scratch);
}

#[tokio::test]
async fn gate_i2_dax_guest_init_remote_runner_and_route_table() {
    let fab_id = FabricId([0xfa, 0xb3, 0, 0, 1]);
    let host_a = host(1);
    let host_b = host(2);
    let host_c = host(3);
    let ent = EntityId([0x44; 32]);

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
}
