//! Milestone M4 Gate `I5` end-to-end integration test suite:
//! - Tier A `ControlQuorum` `StackRelease` DAG admission, `HRW(stack_id, membership_epoch)` rollout leases,
//!   `pre_upgrade` rollback (`RollbackWithStack` vs `RetainAcrossRollout`), and `fork_stack_release`
//!   (`vault_secret_ref*` strip + `egress=blocked` + `loopback_scope=isolated`)
//! - Tier C `FabricOciRuntime` (`eStargz`/`Nydus` EROFS DAX vs CVM `dm-verity` vs `IO_URING` rw `!writeback_cache`/`!FOPEN_NOFLUSH`)
//! - `SignedDigestOnly` + disconnected-registry `-EIO` + BuildKit `nlink == 1` unshared `tmpfs` secret check
//! - OCI `StackRelease` bundle import delegating to Tier A + `1 Pod = 1 microVM` (`L4 offload = false`,
//!   `-EXDEV` `emptyDir` rename, live ConfigMap/Secret swap without restart, and $O(1)$ Merkle `docker commit`)

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use fabric_control::ControlQuorum;
use fabric_control::stack_release::RolloutStatus;
use fabric_oci::{
    BuildkitSecretMount, EmptyDirMountMode, FabricOciRuntime, OciArtifactPolicy, OciLayerBacking,
    OciRegistryEntry, OciStackBundleSpec, OciStackNodeBundle,
};
use conformance_tests::detached_process_state;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, FabricId, HostId, MemberId};
use fabric_schema::lease::{SecretHandlingPolicy, VolumeRollbackPolicy};
use fabric_schema::route::{ListenerContractVersion, ListenerRecord, ListenerUpdate};
use fabric_traits::{ContainerRuntime, EndpointTuple, ExecSpec, FabricError, LoopbackScope, RouteTableSync};
use overwire::route_table::HostRouteTable;

fn host(seed: u8) -> (HostId, SigningKey) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = HostId(sk.verifying_key().to_bytes());
    (pk, sk)
}

#[tokio::test]
async fn gate_i5_tier_a_stack_release_and_tier_c_oci_pods() {
    let (h1, sk1) = host(1);
    let (h2, sk2) = host(2);
    let (h3, sk3) = host(3);
    let mut keys = BTreeMap::new();
    keys.insert(h1, sk1.verifying_key());
    keys.insert(h2, sk2.verifying_key());
    keys.insert(h3, sk3.verifying_key());

    let quorum = Arc::new(ControlQuorum::new(h1, vec![h1, h2, h3], keys));
    let fab_id = FabricId([0xfa, 0xb4, 0, 0, 1]);
    let routes = Arc::new(HostRouteTable::new(quorum.clone()));
    let oci = FabricOciRuntime::new(
        quorum.clone(),
        routes.clone(),
        h1,
        fab_id,
        OciArtifactPolicy::SignedDigestOnly,
    );

    // 1. Register OCI images: read-only EROFS eStargz, CVM dm-verity, unsigned, and RW rootfs.
    let dig_ro = [0x11; 32];
    let dig_cvm = [0x22; 32];
    let dig_rw = [0x33; 32];
    let dig_unsigned = [0x44; 32];
    oci.register_image(OciRegistryEntry {
        image_ref: "ghcr.io/exadev/app:erofs".into(),
        root_hash: dig_ro,
        signed: true,
        estargz_lazy: true,
        read_only_erofs: true,
        cvm_mode: false,
        size_bytes: 8 * 1024 * 1024,
    })
    .await;
    oci.register_image(OciRegistryEntry {
        image_ref: "ghcr.io/exadev/app:cvm".into(),
        root_hash: dig_cvm,
        signed: true,
        estargz_lazy: false,
        read_only_erofs: true,
        cvm_mode: true,
        size_bytes: 16 * 1024 * 1024,
    })
    .await;
    oci.register_image(OciRegistryEntry {
        image_ref: "ghcr.io/exadev/app:rw".into(),
        root_hash: dig_rw,
        signed: true,
        estargz_lazy: false,
        read_only_erofs: false,
        cvm_mode: false,
        size_bytes: 4 * 1024 * 1024,
    })
    .await;
    oci.register_image(OciRegistryEntry {
        image_ref: "ghcr.io/exadev/evil:unsigned".into(),
        root_hash: dig_unsigned,
        signed: false,
        estargz_lazy: false,
        read_only_erofs: true,
        cvm_mode: false,
        size_bytes: 1024,
    })
    .await;

    // SignedDigestOnly blocks unsigned images!
    assert!(matches!(
        oci.resolve_oci("ghcr.io/exadev/evil:unsigned").await,
        Err(FabricError::Denied(_))
    ));

    // Resolve verifies exact backing invariants!
    let art_ro = oci.resolve_oci("ghcr.io/exadev/app:erofs").await.unwrap();
    assert_eq!(
        oci.layer_backing_for(art_ro.root_hash).await,
        Some(OciLayerBacking::FusePassthroughErofsDax {
            active_map_pinned: true
        })
    );
    let art_cvm = oci.resolve_oci("ghcr.io/exadev/app:cvm").await.unwrap();
    assert_eq!(
        oci.layer_backing_for(art_cvm.root_hash).await,
        Some(OciLayerBacking::CvmDmVerity)
    );
    let art_rw = oci.resolve_oci("ghcr.io/exadev/app:rw").await.unwrap();
    assert_eq!(
        oci.layer_backing_for(art_rw.root_hash).await,
        Some(OciLayerBacking::FuseIoUringRw {
            writeback_cache: false,
            fopen_noflush: false
        })
    );

    // Disconnected registry returns `-EIO` (`Transport`) cleanly.
    oci.set_registry_online(false).await;
    assert!(matches!(
        oci.resolve_oci("ghcr.io/exadev/app:erofs").await,
        Err(FabricError::Transport(_))
    ));
    oci.set_registry_online(true).await;

    // 2. BuildKit `nlink == 1` unshared `tmpfs` secrets (`nosuid,nodev,noexec`).
    assert!(BuildkitSecretMount {
        target_path: "/run/secrets/npmrc".into(),
        nlink: 1,
        nosuid: true,
        nodev: true,
        noexec: true,
        unshared_tmpfs: true,
        excluded_from_cas: true,
    }
    .validate()
    .is_ok());
    assert!(BuildkitSecretMount {
        target_path: "/run/secrets/bad".into(),
        nlink: 2,
        nosuid: true,
        nodev: true,
        noexec: false,
        unshared_tmpfs: true,
        excluded_from_cas: true,
    }
    .validate()
    .is_err());

    // 3. OCI StackRelease bundle delegates cleanly to Tier A ControlQuorum + rollback + fork-strip!
    oci.register_stack_bundle_json(
        "oci://ghcr.io/exadev/ai-stack:v2",
        &OciStackBundleSpec {
            bundle_ref: "oci://ghcr.io/exadev/ai-stack:v2".into(),
            stack_id: "ai-prod".into(),
            release_epoch: 2,
            membership_epoch: 5,
            nodes: vec![
                OciStackNodeBundle {
                    node_id: "vec-db".into(),
                    runtime_id: "core.kvm".into(),
                    image_digest_hex: dig_ro,
                    replicas: 1,
                    volume_rollback: VolumeRollbackPolicy::RetainAcrossRollout,
                    secret_policy: SecretHandlingPolicy::ForkStrip,
                    vault_secret_ref: Some("vault://kv/vec-db-token".into()),
                },
                OciStackNodeBundle {
                    node_id: "gateway".into(),
                    runtime_id: "ext.envoy/gateway".into(),
                    image_digest_hex: dig_rw,
                    replicas: 2,
                    volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
                    secret_policy: SecretHandlingPolicy::ForkStrip,
                    vault_secret_ref: Some("vault://kv/gw-cert".into()),
                },
            ],
            edges: vec![("vec-db".into(), "gateway".into(), "ready".into())],
        },
    )
    .await
    .unwrap();

    let spec = oci
        .import_oci_stack_bundle("oci://ghcr.io/exadev/ai-stack:v2")
        .await
        .unwrap();
    quorum
        .begin_stack_upgrade(&spec, &[h1, h2, h3], BootTime::from_millis(5_000), 25_000)
        .unwrap();
    let rollout = quorum.abort_stack_upgrade(&spec).unwrap();
    assert_eq!(rollout.status, RolloutStatus::RolledBack);
    assert_eq!(rollout.rolled_back_volumes, vec!["gateway".to_string()]);
    assert_eq!(rollout.retained_volumes, vec!["vec-db".to_string()]);

    let forked = ControlQuorum::fork_stack_release(&spec, "ai-fork");
    for n in &forked.nodes {
        assert!(!n.extra.keys().any(|k| k.starts_with("vault_secret_ref")));
        assert_eq!(n.extra.get("egress").map(Vec::as_slice), Some(b"blocked".as_slice()));
    }

    // 4. `1 Pod = 1 microVM` (`l4_offload_disabled`, `-EXDEV` emptyDir, live secret swap, $O(1)$ Merkle commit)!
    let _handle = oci.create_pod_microvm("pod-default-api", &art_ro).await.unwrap();
    let pod_init = oci.pod_state("pod-default-api").await.unwrap();
    assert!(pod_init.l4_offload_disabled);
    assert_eq!(pod_init.loopback_scope, LoopbackScope::Isolated);
    assert_eq!(
        pod_init.empty_dir_mode,
        EmptyDirMountMode::NonCvmFusePassthroughSeparateSb
    );

    assert!(matches!(
        oci.rename_across_pod_mounts("pod-default-api", "/emptydir/tmp.bin", "/app/tmp.bin")
            .await,
        Err(FabricError::CrossDevice(_))
    ));

    // Live ConfigMap/Secret swap increments secret_generation in-place!
    let mut sec = BTreeMap::new();
    sec.insert("API_KEY".into(), b"rotated-v2".to_vec());
    oci.update_pod_secrets("pod-default-api", sec).await.unwrap();
    assert_eq!(
        oci.pod_state("pod-default-api").await.unwrap().secret_generation,
        1
    );

    // A port goes through the table of the host: the quorum reserves it, but not when a guest shares a listener on it that only the host knows of.
    let (ip, protocol) = (Ipv6Addr::UNSPECIFIED.into(), "tcp".to_owned());
    let listener = ListenerRecord {
        entity_id: EntityId([7; 32]),
        endpoint: EndpointTuple::Ip { ip, port: 9443, protocol, v6only: true },
        member_id: MemberId([7; 32]),
        host_id: h1,
        seq: 1,
        so_reuseport: false,
        loopback_scope: LoopbackScope::MeshShared,
        listen_refcount: 1,
    };
    let update = ListenerUpdate { version: ListenerContractVersion::V1, session_id: [7; 16], listeners: vec![listener] };
    routes.replicate_listeners(update).await.unwrap();
    let taken = oci.publish_port("pod-default-api", 9443, LoopbackScope::MeshShared).await;
    assert!(matches!(taken, Err(FabricError::AddrInUse(_))), "{taken:?}");
    assert!(quorum.query_endpoint(pod_init.entity_id).await.unwrap().is_empty());
    oci.publish_port("pod-default-api", 8443, LoopbackScope::Isolated)
        .await
        .unwrap();
    assert_eq!(quorum.query_endpoint(pod_init.entity_id).await.unwrap().len(), 1);

    // $O(1)$ Merkle docker commit changes digest strictly from written overlay path.
    let c0 = oci.commit_merkle("pod-default-api").await.unwrap();
    oci.record_pod_write("pod-default-api", "/var/lib/state.db")
        .await
        .unwrap();
    let c1 = oci.commit_merkle("pod-default-api").await.unwrap();
    assert_ne!(c0, c1);

    let exec_h = oci
        .exec(
            "pod-default-api",
            ExecSpec {
                argv: vec!["id".into()],
                env: vec![],
                cwd: "/".into(),
                uid: 0,
                gid: 0,
                pty: false,
                memoize_hermetic: false,
                trace: None,
                state: detached_process_state(),
            },
        )
        .await
        .unwrap();
    assert_ne!(exec_h.exec_id, [0u8; 16]);
}
