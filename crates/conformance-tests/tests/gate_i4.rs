#![cfg(unix)]
//! Milestone M5 Gate `I4` end-to-end verification suite:
//! - Live `AF_UNIX` out-of-tree plugin server & `RuntimePluginSupervisor` (`ext.acme/pytorch-distributed`)
//! - `FabricAdoptBridge`: fail-closed opt-in `COSE_Sign1`, `ReadOnlySnapshot` vs `StrictLockstep`,
//!   `watch_external_mutations`, `project_host_socket`, `macos://`/`windows://` bridge, `OwnerInputActivity`
//! - `VerticalResizeController`, `ConsolidationPlanner` (`T_consolidate`), and `PowerSchedulePolicy`
//! - `RoamingSessionManager`: CVM/`node_bound` untether refusal, `untether` hydrate+detach,
//!   `tether` `JoinPolicy` + `SecondaryFleetBinding` (`IFA_F_DEPRECATED`) + DEK promotion + `@offline` 3-way/2-way sync

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use fabric_adopt::{ADOPTION_GRANT_AAD, AdoptionGrant, FabricAdoptBridge};
use fabric_node::NodeBoundController;
use fabric_node::plugin_files::{CasFile, CasFiles};
use fabric_node::plugin_supervisor::{PluginRuntime, PluginServer, RuntimePluginSupervisor};
use fabric_node::roaming::{
    FLEET_INVITE_AAD, JoinPolicy, RoamingPhase, RoamingSessionManager,
};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::{EntityId, FabricId, FaultDomainTuple, HostId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, LivenessAndIdleSource, MediaType, RuntimeCapabilities,
    RuntimeId, StatePresenterKind,
};
use fabric_sched::SynchronicityClass;
use fabric_sched::resize_consolidate::{
    ConsolidatableWorkload, ConsolidationPlanner, HostConsolidationSnapshot, HostPowerTelemetry,
    LiveAllocation, PowerPosture, PowerSchedulePolicy, ResizeBounds, VerticalResizeController,
};
use fabric_sched::sleep_gate::{AwakeRequirements, SleepGate, SleepState};
use fabric_traits::{
    AdoptionPosture, CheckpointHandle, ExecutionRuntime, FabricError, FabricResult,
    HostAdoptionBridge, NodeBoundHandler, PreemptReason, RuntimeClaimSpec, RuntimeHandle,
};

fn keypair(seed: u8) -> (HostId, SigningKey) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    (HostId(sk.verifying_key().to_bytes()), sk)
}

#[derive(Debug)]
struct MockPytorchPluginRuntime {
    caps: RuntimeCapabilities,
    host_id: HostId,
    claims: Mutex<BTreeMap<[u8; 16], (u32, u64)>>,
    weights: Mutex<Vec<u8>>,
}

impl MockPytorchPluginRuntime {
    fn new(host_id: HostId) -> Self {
        Self {
            caps: RuntimeCapabilities {
                runtime_id: RuntimeId::new("ext.acme/pytorch-distributed").unwrap(),
                supported_media_types: vec![MediaType(
                    "application/vnd.acme.weights.v1+cas".into(),
                )],
                state_presenters: vec![StatePresenterKind::CasDirect],
                liveness_and_idle_source: LivenessAndIdleSource::RuntimeReported,
                attestation_profile: AttestationProfile::SignedArtifactOnly,
                max_concurrent_claims: 8,
                extra: BTreeMap::new(),
            },
            host_id,
            claims: Mutex::new(BTreeMap::new()),
            weights: Mutex::default(),
        }
    }
}

#[async_trait]
impl ExecutionRuntime for MockPytorchPluginRuntime {
    fn capabilities(&self) -> &RuntimeCapabilities {
        &self.caps
    }

    async fn claim(&self, spec: RuntimeClaimSpec) -> FabricResult<RuntimeHandle> {
        let mut map = self.claims.lock().unwrap();
        map.insert(spec.session_id, (spec.vcpus, spec.memory_bytes));
        Ok(RuntimeHandle {
            session_id: spec.session_id,
            runtime_id: self.caps.runtime_id.clone(),
            host_id: self.host_id,
            wg_vip: Ipv6Addr::new(0xfd00, 0xfa05, 0, 0, 0, 0, 0, 1),
        })
    }

    async fn resize(
        &self,
        handle: &RuntimeHandle,
        vcpus: u32,
        memory_bytes: u64,
    ) -> FabricResult<()> {
        let mut map = self.claims.lock().unwrap();
        let entry = map
            .get_mut(&handle.session_id)
            .ok_or_else(|| FabricError::NotFound("claim missing".into()))?;
        *entry = (vcpus, memory_bytes);
        Ok(())
    }

    async fn checkpoint(&self, handle: &RuntimeHandle) -> FabricResult<CheckpointHandle> {
        let map = self.claims.lock().unwrap();
        let (vcpus, mem) = map
            .get(&handle.session_id)
            .copied()
            .ok_or_else(|| FabricError::NotFound("claim missing".into()))?;
        let mut h = blake3::Hasher::new();
        h.update(&handle.session_id);
        h.update(&vcpus.to_le_bytes());
        h.update(&mem.to_le_bytes());
        Ok(CheckpointHandle {
            checkpoint_id: [0xC1; 16],
            cas_root: Digest32(*h.finalize().as_bytes()),
            taken_at_boot: BootTime::from_millis(42_000),
        })
    }

    async fn quiesce(&self, handle: &RuntimeHandle) -> FabricResult<()> {
        let mut map = self.claims.lock().unwrap();
        map.remove(&handle.session_id);
        Ok(())
    }
}

/// Reads the weights through the descriptors that came with the claim.
#[async_trait]
impl PluginRuntime for MockPytorchPluginRuntime {
    async fn claim_with_files(
        &self,
        spec: RuntimeClaimSpec,
        files: Vec<CasFile>,
    ) -> FabricResult<RuntimeHandle> {
        let mut weights = Vec::new();
        for mut file in files {
            let mut chunk = Vec::new();
            file.file.read_to_end(&mut chunk).unwrap();
            if *blake3::hash(&chunk).as_bytes() != file.digest.0 {
                return Err(FabricError::Denied("another chunk than named".into()));
            }
            weights.extend(chunk);
        }
        *self.weights.lock().unwrap() = weights;
        self.claim(spec).await
    }
}

/// The chunks of every artifact, as files of a content store.
struct Chunks(Vec<std::path::PathBuf>);

#[async_trait]
impl CasFiles for Chunks {
    async fn open(&self, _: &ArtifactRoot) -> FabricResult<Vec<CasFile>> {
        Ok(self
            .0
            .iter()
            .map(|path| CasFile {
                digest: Digest32(*blake3::hash(&fs::read(path).unwrap()).as_bytes()),
                size_bytes: fs::metadata(path).unwrap().len(),
                file: fs::File::open(path).unwrap(),
            })
            .collect())
    }
}

#[tokio::test]
async fn gate_i4_live_unix_plugin_abi_and_node_bound_controller() {
    let dir = tempfile::tempdir().unwrap();
    let (host_id, _) = keypair(11);
    let sock_path = dir.path().join("ext.acme.pytorch-distributed.sock");

    let plugin = Arc::new(MockPytorchPluginRuntime::new(host_id));
    let _server = PluginServer::bind(&sock_path, Arc::clone(&plugin) as _).unwrap();

    let chunks = ["first half, ", "second half"].map(|chunk| {
        let path = dir.path().join(format!("{}.chunk", chunk.len()));
        fs::write(&path, chunk).unwrap();
        path
    });
    let supervisor = RuntimePluginSupervisor::new(dir.path(), Arc::new(Chunks(chunks.into())));
    let discovered = supervisor.discover_plugins().await.unwrap();
    let target_id = RuntimeId::new("ext.acme/pytorch-distributed").unwrap();
    assert_eq!(discovered, vec![target_id.clone()]);

    let client = supervisor.runtime_for(&target_id).await.unwrap();
    assert_eq!(
        client.capabilities().liveness_and_idle_source,
        LivenessAndIdleSource::RuntimeReported
    );

    let session_id = [0xA5; 16];
    let spec = RuntimeClaimSpec {
        session_id,
        entity_id: EntityId([0x22; 32]),
        runtime_id: target_id.clone(),
        artifact_root: ArtifactRoot {
            root_hash: [0x33; 32],
            media_type: MediaType("application/vnd.acme.weights.v1+cas".into()),
            size_bytes: 1_048_576,
            manifest_cbor: b"\xa0".to_vec(),
            boot_payload: None,
            extra: BTreeMap::new(),
        },
        presenter_kind: StatePresenterKind::CasDirect,
        liveness_source: LivenessAndIdleSource::RuntimeReported,
        attestation_profile: AttestationProfile::SignedArtifactOnly,
        vcpus: 4,
        memory_bytes: 4 * 1024 * 1024 * 1024,
        extra: BTreeMap::new(),
    };

    let handle = client.claim(spec).await.unwrap();
    assert_eq!(handle.runtime_id, target_id);
    assert_eq!(*plugin.weights.lock().unwrap(), b"first half, second half");
    client
        .resize(&handle, 8, 8 * 1024 * 1024 * 1024)
        .await
        .unwrap();
    let ckpt = client.checkpoint(&handle).await.unwrap();
    assert_eq!(ckpt.checkpoint_id, [0xC1; 16]);
    client.quiesce(&handle).await.unwrap();
    assert!(client.checkpoint(&handle).await.is_err());

    let node_bound = NodeBoundController::default();
    node_bound
        .vfio_hotplug(session_id, "0000:41:00.0", true)
        .await
        .unwrap();
    assert!(node_bound.block_dormant_if_held(session_id).await.unwrap());
    node_bound
        .evacuate_to_host(session_id, HostId([0xBB; 32]))
        .await
        .unwrap();
    assert!(!node_bound.block_dormant_if_held(session_id).await.unwrap());
}

#[tokio::test]
async fn gate_i4_host_adoption_postures_non_linux_accel_and_hid_preempt() {
    let dir = tempfile::tempdir().unwrap();
    let workspace_dir = dir.path().join("project");
    fs::create_dir_all(&workspace_dir).unwrap();
    fs::write(workspace_dir.join("main.rs"), b"fn main() {}").unwrap();

    let (owner_host, owner_sk) = keypair(21);
    let bridge = FabricAdoptBridge::default();
    let path_str = workspace_dir.to_string_lossy().to_string();

    // Fail-closed before explicit owner grant.
    assert!(matches!(
        bridge
            .adopt_path(&path_str, AdoptionPosture::ReadOnlySnapshot)
            .await,
        Err(FabricError::Denied(_))
    ));

    let now = BootTime::now();
    let grant = AdoptionGrant {
        path_or_socket: path_str.clone(),
        allow_socket: false,
        issued_at_boot: now,
        expires_at_boot: now.saturating_add_ms(60_000),
    };
    let grant_env = CoseSign1Envelope::sign_ed25519(
        &owner_sk,
        owner_host,
        Some("application/fabric-adoption-grant+cbor"),
        minicbor::to_vec(&grant).unwrap(),
        ADOPTION_GRANT_AAD,
    )
    .unwrap();
    bridge
        .authorize_grant(&grant_env, &owner_sk.verifying_key(), now)
        .unwrap();

    // ReadOnlySnapshot forbids io_uring lockstep.
    bridge
        .adopt_path(&path_str, AdoptionPosture::ReadOnlySnapshot)
        .await
        .unwrap();
    assert!(matches!(
        bridge
            .mount_io_uring_lockstep(&path_str, "/mnt/workspace")
            .await,
        Err(FabricError::Denied(_))
    ));

    // Upgrade to StrictLockstep -> allows io_uring lockstep and detects external mutations.
    let root_before = bridge
        .adopt_path(&path_str, AdoptionPosture::StrictLockstep)
        .await
        .unwrap();
    bridge
        .mount_io_uring_lockstep(&path_str, "/mnt/workspace")
        .await
        .unwrap();
    fs::write(workspace_dir.join("main.rs"), b"fn main() { println!(\"v2\"); }").unwrap();
    fs::write(workspace_dir.join("notes.md"), b"new").unwrap();
    let mutated = bridge.watch_external_mutations(&path_str).await.unwrap();
    assert_eq!(mutated, vec!["main.rs".to_string(), "notes.md".to_string()]);
    let root_after = bridge
        .adopt_path(&path_str, AdoptionPosture::StrictLockstep)
        .await
        .unwrap();
    assert_ne!(root_before, root_after);

    // Host socket projection requires explicit allow_socket=true grant.
    let sock_target = "/run/user/1000/docker.sock";
    assert!(matches!(
        bridge
            .project_host_socket(sock_target, "/run/host.sock")
            .await,
        Err(FabricError::Denied(_))
    ));
    let sock_grant = AdoptionGrant {
        path_or_socket: sock_target.into(),
        allow_socket: true,
        issued_at_boot: now,
        expires_at_boot: now.saturating_add_ms(60_000),
    };
    let sock_env = CoseSign1Envelope::sign_ed25519(
        &owner_sk,
        owner_host,
        None,
        minicbor::to_vec(&sock_grant).unwrap(),
        ADOPTION_GRANT_AAD,
    )
    .unwrap();
    bridge
        .authorize_grant(&sock_env, &owner_sk.verifying_key(), now)
        .unwrap();
    bridge
        .project_host_socket(sock_target, "/run/host.sock")
        .await
        .unwrap();

    // Non-Linux Apple Metal + Windows DirectML bridges + owner HID preempt signal.
    let mac = bridge
        .bridge_non_linux_accel("macos://local/metal0")
        .await
        .unwrap();
    assert_eq!(mac.runtime_id.as_str(), "ext.apple/metal-objc2");
    let win = bridge
        .bridge_non_linux_accel("windows://local/dml0")
        .await
        .unwrap();
    assert_eq!(win.runtime_id.as_str(), "ext.microsoft/directml-winrs");

    bridge
        .push_owner_preempt_signal(PreemptReason::OwnerInputActivity)
        .unwrap();
    assert_eq!(
        bridge.poll_owner_preempt_signals().await.unwrap(),
        Some(PreemptReason::OwnerInputActivity)
    );
}

#[test]
fn gate_i4_resize_consolidation_and_power_scheduling() {
    let blk = 2 * 1024 * 1024;
    let ent_id = EntityId([0x71; 32]);
    let host_a = HostId([1; 32]);
    let host_b = HostId([2; 32]);

    let mut resize = VerticalResizeController::default();
    resize.register_allocation(LiveAllocation {
        entity_id: ent_id,
        host_id: host_a,
        vcpus: 2,
        memory_bytes: 128 * blk,
        generation: 1,
        bounds: ResizeBounds {
            min_vcpus: 1,
            max_vcpus: 16,
            min_mem_bytes: 64 * blk,
            max_mem_bytes: 512 * blk,
            virtio_mem_block_bytes: blk,
        },
    });
    let grow = resize
        .plan_vertical_resize(ent_id, 6, 256 * blk, 8, 512 * blk)
        .unwrap();
    assert_eq!(grow.vcpu_delta, 4);
    assert!(!grow.requires_balloon_reclaim);

    let shrink = resize
        .plan_vertical_resize(ent_id, 2, 64 * blk, 0, 0)
        .unwrap();
    assert!(shrink.requires_balloon_reclaim);

    let mut consolidator = ConsolidationPlanner::new(20, 5_000);
    let fd_a = FaultDomainTuple {
        site: "us-east".into(),
        host: "h1".into(),
        rack_or_switch: None,
        shared_domain_id: None,
        asn: None,
    };
    let fd_b = FaultDomainTuple {
        site: "us-west".into(),
        host: "h2".into(),
        rack_or_switch: None,
        shared_domain_id: None,
        asn: None,
    };
    let snaps = vec![
        HostConsolidationSnapshot {
            host_id: host_a,
            fault_domain: fd_a,
            cpu_util_pct: 12,
            mem_util_pct: 15,
            free_cpu_millis: 8_000,
            free_mem_bytes: 10_000,
        },
        HostConsolidationSnapshot {
            host_id: host_b,
            fault_domain: fd_b,
            cpu_util_pct: 65,
            mem_util_pct: 55,
            free_cpu_millis: 4_000,
            free_mem_bytes: 10_000,
        },
    ];
    let workloads = vec![ConsolidatableWorkload {
        entity_id: ent_id,
        host_id: host_a,
        cpu_millis: 1_000,
        mem_bytes: 1_000,
        node_bound: false,
        anti_affinity_sites: vec![],
    }];

    let t0 = BootTime::from_millis(50_000);
    let mut sleep = SleepState::default();
    let required = AwakeRequirements {
        voters: [host_a, host_b].into(),
        t_quorum: 1,
        ..AwakeRequirements::default()
    };
    let gate = SleepGate::new(&sleep, &required).unwrap();
    assert!(consolidator.evaluate(t0, &snaps, &workloads, gate.clone()).moves.is_empty());
    let plan = consolidator.evaluate(t0.saturating_add_ms(5_500), &snaps, &workloads, gate);
    assert_eq!(plan.moves.len(), 1);
    assert_eq!(plan.moves[0].to_host, host_b);
    sleep.commit(&plan.sleep, &required).unwrap();
    assert_eq!(*sleep.sleeping(), [host_a].into());

    let mut power = PowerSchedulePolicy::new(5_000);
    power.update(
        t0,
        HostPowerTelemetry {
            battery_pct: Some(15),
            thermal_celsius: 86,
            contention_pct: 80,
            off_peak_window: false,
        },
    );
    assert_eq!(power.posture(), PowerPosture::ThermalOrBatteryConserve);
    assert!(!power.admit_synchronicity(SynchronicityClass::ElasticBatch));
}

#[test]
fn gate_i4_roaming_untether_tether_vip_deprecation_and_offline_sync() {
    let mgr = RoamingSessionManager::default();
    let standalone_fab = FabricId([0x10, 0x20, 0x30, 0x40, 0x01]);
    let target_fab = FabricId([0xAA, 0xBB, 0xCC, 0xDD, 0x02]);
    let standalone_kek = [0x11; 32];
    let fleet_kek = [0x22; 32];
    let session_dek = [0x33; 32];

    // Hardware CVM cannot untether to untrusted endpoint.
    let cvm_id = [0xC0; 16];
    mgr.register_session(
        cvm_id,
        b"laptop-hw-pubkey",
        standalone_fab,
        JoinPolicy::Manual,
        AttestationProfile::HardwareTeeQuote {
            tee_kind: "sev-snp".into(),
        },
        true,
        true,
        false,
        &standalone_kek,
        &session_dek,
        BTreeMap::new(),
    )
    .unwrap();
    assert!(matches!(
        mgr.untether(cvm_id, BootTime::from_millis(10_000)),
        Err(FabricError::Denied(_))
    ));

    // Standard local-first roaming session untethers cleanly, edits offline, and tethers back.
    let sess_id = [0x55; 16];
    let mut allowed = BTreeSet::new();
    allowed.insert(target_fab);
    let mut init = BTreeMap::new();
    init.insert("shared.txt".into(), b"v1".to_vec());
    init.insert("notes.txt".into(), b"base".to_vec());

    let reg = mgr
        .register_session(
            sess_id,
            b"laptop-hw-pubkey",
            standalone_fab,
            JoinPolicy::AutoOnTrustedFleet {
                allowed_fleets: allowed,
            },
            AttestationProfile::SignedArtifactOnly,
            true,
            true,
            false,
            &standalone_kek,
            &session_dek,
            init,
        )
        .unwrap();

    let untethered = mgr.untether(sess_id, BootTime::from_millis(20_000)).unwrap();
    assert_eq!(untethered.phase, RoamingPhase::UntetheredOffline);

    // Offline edit to laptop-only path + conflicting edit to shared.txt vs fleet edit.
    mgr.record_offline_edit(sess_id, "notes.txt", b"laptop-edit".to_vec())
        .unwrap();
    mgr.record_offline_edit(sess_id, "shared.txt", b"laptop-shared".to_vec())
        .unwrap();
    mgr.record_fleet_edit(sess_id, "shared.txt", b"fleet-shared".to_vec())
        .unwrap();
    mgr.record_fleet_edit(sess_id, "fleet-new.txt", b"from-fleet".to_vec())
        .unwrap();

    let (fleet_host, fleet_sk) = keypair(99);
    let invite = CoseSign1Envelope::sign_ed25519(
        &fleet_sk,
        fleet_host,
        None,
        target_fab.0.to_vec(),
        FLEET_INVITE_AAD,
    )
    .unwrap();

    let tethered = mgr
        .tether(
            sess_id,
            target_fab,
            false,
            &invite,
            &fleet_sk.verifying_key(),
            &standalone_kek,
            &fleet_kek,
            BootTime::from_millis(30_000),
        )
        .unwrap();
    assert_eq!(tethered.phase, RoamingPhase::TetheredToFleet);
    assert!(tethered.secondary_binding.standalone_deprecated);
    assert_eq!(
        tethered.secondary_binding.standalone_ula,
        reg.standalone_wg_vip
    );
    assert_ne!(
        tethered.secondary_binding.fleet_wg_vip,
        tethered.secondary_binding.standalone_ula
    );
    assert_eq!(tethered.new_key_epoch, 2);
    assert_eq!(
        tethered.sync_report.conflict_paths,
        vec!["shared.txt".to_string()]
    );

    // Unwrapped DEK under new fleet KEK recovers exact original session DEK!
    let updated = mgr.get_session(sess_id).unwrap();
    assert_eq!(*updated.dek_envelope.unwrap_with_kek(&fleet_kek), session_dek);
    assert_eq!(
        updated.local_overlay.get("shared.txt.offline-conflict"),
        Some(&b"fleet-shared".to_vec())
    );
    assert_eq!(
        updated.local_overlay.get("fleet-new.txt"),
        Some(&b"from-fleet".to_vec())
    );
    assert_eq!(
        updated.local_overlay.get("notes.txt"),
        Some(&b"laptop-edit".to_vec())
    );
}
