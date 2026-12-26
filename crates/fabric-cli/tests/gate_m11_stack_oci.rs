#![forbid(unsafe_code)]
//! Gate M11 (B5): `fabric stack` CLI (`up`, `upgrade`, `rollback`, `fork`, `diff`, `import-oci`)
//! end-to-end verification delegating OCI StackRelease bundles cleanly from Tier C to Tier A.

use std::collections::BTreeMap;
use std::process::Command;

use fabric_oci::{OciStackBundleSpec, OciStackNodeBundle};
use fabric_schema::lease::{
    SecretHandlingPolicy, StackEdgeSpec, StackNodeSpec, StackReleaseSpec, VolumeRollbackPolicy,
};
use fabric_schema::runtime::{ArtifactRoot, MediaType, RuntimeId};
use tempfile::TempDir;

fn fabric_bin() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_fabric") {
        return std::path::PathBuf::from(p);
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_fabric") {
        return std::path::PathBuf::from(p);
    }
    let name = if cfg!(windows) { "fabric.exe" } else { "fabric" };
    std::env::current_exe()
        .unwrap()
        .ancestors()
        .find_map(|d| {
            let cand = d.join(name);
            cand.is_file().then_some(cand)
        })
        .expect("locate fabric binary")
}

fn make_stack(epoch: u64, web_hash: [u8; 32], replicas: u32) -> StackReleaseSpec {
    let mut db_extra = BTreeMap::new();
    db_extra.insert(
        "vault_secret_ref.db_pass".into(),
        b"vault://prod/db-pass".to_vec(),
    );
    StackReleaseSpec {
        stack_id: "demo-app".into(),
        release_epoch: epoch,
        membership_epoch: 1,
        nodes: vec![
            StackNodeSpec {
                node_id: "db".into(),
                runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
                artifact_root: ArtifactRoot {
                    root_hash: [0x11; 32],
                    media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
                    size_bytes: 1024,
                    manifest_cbor: vec![0xA0],
                    boot_payload: None,
                    extra: BTreeMap::new(),
                },
                replicas: 1,
                // Volume snapshots need members that run, which `stack_rollout.rs` has.
                volume_rollback: VolumeRollbackPolicy::RetainAcrossRollout,
                secret_policy: SecretHandlingPolicy::ForkStrip,
                extra: db_extra,
            },
            StackNodeSpec {
                node_id: "web".into(),
                runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
                artifact_root: ArtifactRoot {
                    root_hash: web_hash,
                    media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
                    size_bytes: 2048,
                    manifest_cbor: vec![0xA0],
                    boot_payload: None,
                    extra: BTreeMap::new(),
                },
                replicas,
                volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
                secret_policy: SecretHandlingPolicy::ForkStrip,
                extra: BTreeMap::new(),
            },
        ],
        edges: vec![StackEdgeSpec {
            from_node: "db".into(),
            to_node: "web".into(),
            ready_condition: "tcp:5432".into(),
        }],
    }
}

#[test]
fn gate_m11_fabric_stack_cli_up_upgrade_diff_rollback_fork_and_import_oci() {
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("state");

    // 1. stack up (epoch 1)
    let v1_path = tmp.path().join("stack-v1.json");
    std::fs::write(&v1_path, serde_json::to_vec(&make_stack(1, [0x22; 32], 1)).unwrap()).unwrap();
    let up = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
            "stack",
            "up",
            "--file",
            v1_path.to_str().unwrap(),
        ])
        .output()
        .expect("run fabric stack up");
    assert!(up.status.success(), "stack up failed: {:?}", up);
    let up_json: serde_json::Value = serde_json::from_slice(&up.stdout).unwrap();
    assert_eq!(up_json["active_epoch"], 1);
    assert_eq!(up_json["topo_order"], serde_json::json!(["db", "web"]));

    // 2. stack upgrade (epoch 2)
    let v2_path = tmp.path().join("stack-v2.json");
    std::fs::write(&v2_path, serde_json::to_vec(&make_stack(2, [0x33; 32], 2)).unwrap()).unwrap();
    let upg = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
            "stack",
            "upgrade",
            "--file",
            v2_path.to_str().unwrap(),
        ])
        .output()
        .expect("run fabric stack upgrade");
    assert!(upg.status.success(), "stack upgrade failed: {:?}", upg);
    let upg_json: serde_json::Value = serde_json::from_slice(&upg.stdout).unwrap();
    assert_eq!(upg_json["active_epoch"], 2);

    // 3. stack diff 1..2 shows only 'web' changed
    let diff = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
            "stack",
            "diff",
            "demo-app",
            "1",
            "2",
        ])
        .output()
        .expect("run fabric stack diff");
    assert!(diff.status.success(), "stack diff failed: {:?}", diff);
    let diff_json: serde_json::Value = serde_json::from_slice(&diff.stdout).unwrap();
    assert_eq!(diff_json["changed_nodes"], serde_json::json!(["web"]));

    // 4. stack rollback to epoch 1
    let rb = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
            "stack",
            "rollback",
            "demo-app",
        ])
        .output()
        .expect("run fabric stack rollback");
    assert!(rb.status.success(), "stack rollback failed: {:?}", rb);
    let rb_json: serde_json::Value = serde_json::from_slice(&rb.stdout).unwrap();
    assert_eq!(rb_json["rolled_back_to_epoch"], 1);

    // 5. stack fork strips vault_secret_ref* keys cleanly
    let fork = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
            "stack",
            "fork",
            "demo-app",
            "demo-app-preview",
        ])
        .output()
        .expect("run fabric stack fork");
    assert!(fork.status.success(), "stack fork failed: {:?}", fork);
    let fork_json: serde_json::Value = serde_json::from_slice(&fork.stdout).unwrap();
    assert_eq!(fork_json["forked_stack_id"], "demo-app-preview");
    assert_eq!(fork_json["remaining_vault_secret_refs"], 0);

    // 6. stack import-oci imports an OCI-packaged StackRelease bundle into Tier A
    let bundle = OciStackBundleSpec {
        bundle_ref: "ghcr.io/exadev/stacks/chat:v1".into(),
        stack_id: "chat-stack".into(),
        release_epoch: 1,
        membership_epoch: 1,
        nodes: vec![
            OciStackNodeBundle {
                node_id: "redis".into(),
                runtime_id: RuntimeId::CORE_KVM.into(),
                image_digest_hex: [0x44; 32],
                replicas: 1,
                volume_rollback: VolumeRollbackPolicy::RetainAcrossRollout,
                secret_policy: SecretHandlingPolicy::ForkStrip,
                vault_secret_ref: Some("vault://prod/redis-auth".into()),
            },
            OciStackNodeBundle {
                node_id: "api".into(),
                runtime_id: RuntimeId::CORE_KVM.into(),
                image_digest_hex: [0x55; 32],
                replicas: 2,
                volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
                secret_policy: SecretHandlingPolicy::ForkStrip,
                vault_secret_ref: None,
            },
        ],
        edges: vec![("redis".into(), "api".into(), "tcp:6379".into())],
    };
    let bundle_path = tmp.path().join("oci-bundle.json");
    std::fs::write(&bundle_path, serde_json::to_vec(&bundle).unwrap()).unwrap();
    let imp = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
            "stack",
            "import-oci",
            "--bundle-file",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .expect("run fabric stack import-oci");
    assert!(imp.status.success(), "stack import-oci failed: {:?}", imp);
    let imp_json: serde_json::Value = serde_json::from_slice(&imp.stdout).unwrap();
    assert_eq!(imp_json["stack_id"], "chat-stack");
    assert_eq!(imp_json["topo_order"], serde_json::json!(["redis", "api"]));
}
