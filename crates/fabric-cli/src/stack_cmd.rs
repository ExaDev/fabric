#![forbid(unsafe_code)]
//! `fabric stack` CLI commands (`up`, `upgrade`, `rollback`, `fork`, `diff`, `import-oci`).
//!
//! Persists Tier A `StackReleaseSpec` releases locally under `<state-dir>/stacks/<stack_id>/`,
//! validating DAG acyclicity through `ControlQuorum`, stripping `vault_secret_ref*` on `fork`,
//! and importing optional OCI bundles through Tier C `FabricOciRuntime`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Subcommand;
use fabric_control::ControlQuorum;
use fabric_oci::{FabricOciRuntime, OciArtifactPolicy, OciStackBundleSpec};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{FabricId, HostId};
use fabric_schema::lease::StackReleaseSpec;
use fabric_traits::ContainerRuntime;
use serde::{Deserialize, Serialize};

#[derive(Subcommand)]
pub enum StackSubCmd {
    /// Admit and launch a Tier A StackReleaseSpec JSON manifest.
    Up {
        #[arg(long)]
        file: PathBuf,
    },
    /// Upgrade an existing stack to a higher release_epoch via HRW rollout admission.
    Upgrade {
        #[arg(long)]
        file: PathBuf,
    },
    /// Roll back a stack to a previous persisted release_epoch (honoring volume_rollback policy).
    Rollback {
        stack_id: String,
        #[arg(long)]
        to_epoch: Option<u64>,
    },
    /// Fork a stack release into a new stack_id, stripping vault_secret_ref* keys.
    Fork {
        stack_id: String,
        new_stack_id: String,
    },
    /// Structural O(1) diff between two release epochs of a stack.
    Diff {
        stack_id: String,
        epoch_a: u64,
        epoch_b: u64,
    },
    /// Import an OCI-packaged StackRelease bundle JSON via Tier C FabricOciRuntime into Tier A.
    ImportOci {
        #[arg(long)]
        bundle_file: PathBuf,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StackHistoryFile {
    stack_id: String,
    active_epoch: u64,
    releases: BTreeMap<u64, StackReleaseSpec>,
}

fn stack_path(state_dir: &Path, stack_id: &str) -> PathBuf {
    state_dir.join("stacks").join(format!("{stack_id}.json"))
}

fn load_history(state_dir: &Path, stack_id: &str) -> Result<StackHistoryFile, String> {
    let p = stack_path(state_dir, stack_id);
    let raw = fs::read_to_string(&p)
        .map_err(|e| format!("read stack history '{}': {e}", p.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse stack history: {e}"))
}

fn save_history(state_dir: &Path, hist: &StackHistoryFile) -> Result<(), String> {
    let dir = state_dir.join("stacks");
    fs::create_dir_all(&dir).map_err(|e| format!("create stacks dir: {e}"))?;
    let data = serde_json::to_vec_pretty(hist).map_err(|e| e.to_string())?;
    fs::write(stack_path(state_dir, &hist.stack_id), data).map_err(|e| e.to_string())
}

pub async fn run_stack_cmd(
    state_dir: &Path,
    local_host: HostId,
    fabric_id: FabricId,
    action: StackSubCmd,
    json: bool,
) -> Result<String, String> {
    let quorum = Arc::new(ControlQuorum::new(
        local_host,
        vec![local_host],
        BTreeMap::new(),
    ));
    match action {
        StackSubCmd::Up { file } | StackSubCmd::Upgrade { file } => {
            let raw = fs::read_to_string(&file)
                .map_err(|e| format!("read stack spec '{}': {e}", file.display()))?;
            let spec: StackReleaseSpec = serde_json::from_str(&raw)
                .map_err(|e| format!("parse StackReleaseSpec JSON: {e}"))?;
            let rollout = quorum
                .begin_stack_upgrade(&spec, &[local_host], BootTime::now(), 1_000, true)
                .map_err(|e| format!("stack admission failed: {e}"))?;

            let mut hist = load_history(state_dir, &spec.stack_id).unwrap_or(StackHistoryFile {
                stack_id: spec.stack_id.clone(),
                active_epoch: 0,
                releases: BTreeMap::new(),
            });
            if hist.active_epoch >= spec.release_epoch && hist.releases.contains_key(&spec.release_epoch)
            {
                return Err(format!(
                    "release_epoch {} already exists for stack '{}'",
                    spec.release_epoch, spec.stack_id
                ));
            }
            hist.active_epoch = spec.release_epoch;
            hist.releases.insert(spec.release_epoch, spec.clone());
            save_history(state_dir, &hist)?;

            if json {
                Ok(serde_json::json!({
                    "stack_id": spec.stack_id,
                    "active_epoch": hist.active_epoch,
                    "topo_order": rollout.topo_order,
                    "nodes": spec.nodes.len()
                })
                .to_string())
            } else {
                Ok(format!(
                    "stack '{}' epoch={} admitted topo_order={:?}",
                    spec.stack_id, hist.active_epoch, rollout.topo_order
                ))
            }
        }
        StackSubCmd::Rollback { stack_id, to_epoch } => {
            let mut hist = load_history(state_dir, &stack_id)?;
            let target = match to_epoch {
                Some(e) => e,
                None => hist
                    .releases
                    .keys()
                    .rev()
                    .find(|&&k| k < hist.active_epoch)
                    .copied()
                    .ok_or_else(|| format!("no earlier release epoch for stack '{stack_id}'"))?,
            };
            let spec = hist
                .releases
                .get(&target)
                .cloned()
                .ok_or_else(|| format!("release epoch {target} not found for stack '{stack_id}'"))?;
            let order = spec.validate_acyclic().map_err(|e| e.to_string())?;
            hist.active_epoch = target;
            save_history(state_dir, &hist)?;

            if json {
                Ok(serde_json::json!({
                    "stack_id": stack_id,
                    "rolled_back_to_epoch": target,
                    "topo_order": order
                })
                .to_string())
            } else {
                Ok(format!(
                    "stack '{stack_id}' rolled back to epoch={target} topo_order={order:?}"
                ))
            }
        }
        StackSubCmd::Fork {
            stack_id,
            new_stack_id,
        } => {
            let hist = load_history(state_dir, &stack_id)?;
            let active = hist
                .releases
                .get(&hist.active_epoch)
                .ok_or_else(|| format!("active epoch {} missing", hist.active_epoch))?;
            let forked = ControlQuorum::fork_stack_release(active, &new_stack_id);
            let order = forked.validate_acyclic().map_err(|e| e.to_string())?;
            let mut new_hist = StackHistoryFile {
                stack_id: new_stack_id.clone(),
                active_epoch: forked.release_epoch,
                releases: BTreeMap::new(),
            };
            new_hist.releases.insert(forked.release_epoch, forked.clone());
            save_history(state_dir, &new_hist)?;

            let remaining_secrets: usize = forked
                .nodes
                .iter()
                .map(|n| {
                    n.extra
                        .keys()
                        .filter(|k| k.starts_with(StackReleaseSpec::VAULT_SECRET_REF_KEY_PREFIX))
                        .count()
                })
                .sum();

            if json {
                Ok(serde_json::json!({
                    "source_stack_id": stack_id,
                    "forked_stack_id": new_stack_id,
                    "epoch": forked.release_epoch,
                    "topo_order": order,
                    "remaining_vault_secret_refs": remaining_secrets
                })
                .to_string())
            } else {
                Ok(format!(
                    "forked stack '{stack_id}' -> '{new_stack_id}' epoch={} remaining_vault_secret_refs={remaining_secrets}",
                    forked.release_epoch
                ))
            }
        }
        StackSubCmd::Diff {
            stack_id,
            epoch_a,
            epoch_b,
        } => {
            let hist = load_history(state_dir, &stack_id)?;
            let a = hist
                .releases
                .get(&epoch_a)
                .ok_or_else(|| format!("epoch {epoch_a} not found"))?;
            let b = hist
                .releases
                .get(&epoch_b)
                .ok_or_else(|| format!("epoch {epoch_b} not found"))?;

            let mut map_a = BTreeMap::new();
            for n in &a.nodes {
                map_a.insert(n.node_id.clone(), (n.artifact_root.root_hash, n.replicas));
            }
            let mut map_b = BTreeMap::new();
            for n in &b.nodes {
                map_b.insert(n.node_id.clone(), (n.artifact_root.root_hash, n.replicas));
            }

            let mut changed = Vec::new();
            let mut added = Vec::new();
            let mut removed = Vec::new();
            for (id, val_b) in &map_b {
                match map_a.get(id) {
                    None => added.push(id.clone()),
                    Some(val_a) if val_a != val_b => changed.push(id.clone()),
                    _ => {}
                }
            }
            for id in map_a.keys() {
                if !map_b.contains_key(id) {
                    removed.push(id.clone());
                }
            }

            if json {
                Ok(serde_json::json!({
                    "stack_id": stack_id,
                    "epoch_a": epoch_a,
                    "epoch_b": epoch_b,
                    "added_nodes": added,
                    "removed_nodes": removed,
                    "changed_nodes": changed
                })
                .to_string())
            } else {
                Ok(format!(
                    "stack '{stack_id}' diff {epoch_a}..{epoch_b}: added={added:?} removed={removed:?} changed={changed:?}"
                ))
            }
        }
        StackSubCmd::ImportOci { bundle_file } => {
            let raw = fs::read_to_string(&bundle_file)
                .map_err(|e| format!("read OCI stack bundle '{}': {e}", bundle_file.display()))?;
            let bundle: OciStackBundleSpec = serde_json::from_str(&raw)
                .map_err(|e| format!("parse OciStackBundleSpec JSON: {e}"))?;
            let oci = FabricOciRuntime::new(
                Arc::clone(&quorum),
                local_host,
                fabric_id,
                OciArtifactPolicy::Permissive,
            );
            oci.register_stack_bundle_json(&bundle.bundle_ref, &bundle)
                .await
                .map_err(|e| e.to_string())?;
            let spec = oci
                .import_oci_stack_bundle(&bundle.bundle_ref)
                .await
                .map_err(|e| format!("import OCI stack bundle failed: {e}"))?;
            let order = spec.validate_acyclic().map_err(|e| e.to_string())?;

            let mut hist = load_history(state_dir, &spec.stack_id).unwrap_or(StackHistoryFile {
                stack_id: spec.stack_id.clone(),
                active_epoch: 0,
                releases: BTreeMap::new(),
            });
            hist.active_epoch = spec.release_epoch;
            hist.releases.insert(spec.release_epoch, spec.clone());
            save_history(state_dir, &hist)?;

            if json {
                Ok(serde_json::json!({
                    "bundle_ref": bundle.bundle_ref,
                    "stack_id": spec.stack_id,
                    "release_epoch": spec.release_epoch,
                    "topo_order": order
                })
                .to_string())
            } else {
                Ok(format!(
                    "imported OCI bundle '{}' -> stack '{}' epoch={} topo_order={order:?}",
                    bundle.bundle_ref, spec.stack_id, spec.release_epoch
                ))
            }
        }
    }
}
