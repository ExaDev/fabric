#![forbid(unsafe_code)]
//! `fabric stack` CLI commands (`up`, `upgrade`, `rollback`, `fork`, `delete`, `diff`, `import-oci`).
//!
//! Keeps the releases of each stack in `<state-dir>/stacks/<stack_id>.json` and the `RootRef` that pins them in `<state-dir>/stacks-root-ref.json`. The members of a stack are microVMs of the fleet, which `fabricd` drains, snapshots and stops for a rollout.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use clap::Subcommand;
use fabric_control::ControlQuorum;
use fabric_control::stack_catalogue::{StackCatalogue, StackMembers, StackRecord, VolumeSnapshot};
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
use fabric_node::stack_members::{StackMemberReq, StackMemberResp};
use fabric_oci::{FabricOciRuntime, OciArtifactPolicy, OciStackBundleSpec};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{FabricId, HostId};
use fabric_schema::lease::{RootRefRecord, StackReleaseSpec};
use fabric_traits::{ContainerRuntime, FabricError, FabricResult};

/// How long one command may hold a rollout.
const ROLLOUT_MS: u64 = 15_000;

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
    /// Roll back a stack to an earlier release. If the active one takes volume snapshots before cutover, this stops the members and restores their volumes.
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
    /// Delete a stack: stop its members, revoke their leases, drop its volume snapshots and unpin its releases.
    Delete { stack_id: String },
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

/// The files that stacks are kept in. The lock makes one command at a time the one that changes them.
struct StackFiles {
    dir: PathBuf,
    root_ref: PathBuf,
    _lock: fs::File,
}

impl StackFiles {
    fn open(state_dir: &Path) -> Result<Self, String> {
        let dir = state_dir.join("stacks");
        fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let path = state_dir.join("stacks.lock");
        let lock = fs::File::create(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
        lock.try_lock().map_err(|e| format!("another stack command runs: {e}"))?;
        Ok(Self { dir, root_ref: state_dir.join("stacks-root-ref.json"), _lock: lock })
    }

    fn path(&self, stack_id: &str) -> PathBuf {
        self.dir.join(format!("{stack_id}.json"))
    }

    async fn load(&self, quorum: Arc<ControlQuorum>) -> Result<StackCatalogue, String> {
        let mut records = Vec::new();
        let entries = fs::read_dir(&self.dir)
            .map_err(|e| format!("read {}: {e}", self.dir.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| format!("read {}: {e}", self.dir.display()))?.path();
            if path.extension().is_some_and(|extension| extension == "json") {
                records.push(read_json::<StackRecord>(&path)?);
            }
        }
        let root_ref =
            if self.root_ref.exists() { Some(read_json::<RootRefRecord>(&self.root_ref)?) } else { None };
        StackCatalogue::restore(quorum, records, root_ref).await.map_err(|e| e.to_string())
    }

    fn save(&self, catalogue: &StackCatalogue, stack_id: &str) -> Result<(), String> {
        let record = catalogue.stack(stack_id).map_err(|e| e.to_string())?;
        // In this order nothing that a record names is ever unpinned.
        write_json(&self.root_ref, catalogue.root_ref())?;
        write_json(&self.path(stack_id), record)
    }

    fn remove(&self, catalogue: &StackCatalogue, stack_id: &str) -> Result<(), String> {
        let path = self.path(stack_id);
        fs::remove_file(&path).map_err(|e| format!("remove {}: {e}", path.display()))?;
        write_json(&self.root_ref, catalogue.root_ref())
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

/// Replace the file at `path` in one step.
fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    let new = path.with_extension("json.new");
    fs::File::create(&new)
        .and_then(|mut file| file.write_all(&bytes).and_then(|()| file.sync_all()))
        .and_then(|()| fs::rename(&new, path))
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// A name that is part of a file name and of the names of microVMs.
fn check_stack_id(stack_id: &str) -> Result<(), String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if stack_id.is_empty() || stack_id.starts_with('.') || !stack_id.chars().all(allowed) {
        return Err(format!(
            "stack id '{stack_id}' has something other than letters, digits, '-', '_' and '.'"
        ));
    }
    Ok(())
}

/// The members of stacks as `fabricd` has them.
struct FleetMembers<'a> {
    socket: &'a Path,
}

impl FleetMembers<'_> {
    async fn ask(&self, request: StackMemberReq) -> FabricResult<StackMemberResp> {
        let request = DaemonControlReq::StackMember(request);
        match send_daemon_request(self.socket, &request).await? {
            DaemonControlResp::StackMember(answer) => Ok(answer),
            DaemonControlResp::Error { message } => Err(FabricError::InvalidState(message)),
            other => Err(unexpected(&other)),
        }
    }

    async fn have_done(&self, request: StackMemberReq) -> FabricResult<()> {
        match self.ask(request).await? {
            StackMemberResp::Done => Ok(()),
            other => Err(unexpected(&other)),
        }
    }
}

fn unexpected(answer: &dyn std::fmt::Debug) -> FabricError {
    FabricError::InvalidState(format!("unexpected answer from fabricd: {answer:?}"))
}

#[async_trait]
impl StackMembers for FleetMembers<'_> {
    async fn is_running(&self, member: &str) -> FabricResult<bool> {
        // This host is in no fleet then, so no microVM is a member of its stacks.
        if !self.socket.exists() {
            return Ok(false);
        }
        match self.ask(StackMemberReq::IsRunning(member.into())).await? {
            StackMemberResp::Running(running) => Ok(running),
            other => Err(unexpected(&other)),
        }
    }

    async fn drain_ingress(&self, member: &str) -> FabricResult<bool> {
        match self.ask(StackMemberReq::DrainIngress(member.into())).await? {
            StackMemberResp::Drained(drained) => Ok(drained),
            other => Err(unexpected(&other)),
        }
    }

    async fn open_ingress(&self, member: &str) -> FabricResult<()> {
        self.have_done(StackMemberReq::OpenIngress(member.into())).await
    }

    async fn snapshot_volumes(&self, member: &str) -> FabricResult<VolumeSnapshot> {
        match self.ask(StackMemberReq::SnapshotVolumes(member.into())).await? {
            StackMemberResp::Snapshot { host, root } => {
                Ok(VolumeSnapshot { member: member.into(), host, root })
            }
            other => Err(unexpected(&other)),
        }
    }

    async fn restore_volumes(&self, snapshot: &VolumeSnapshot) -> FabricResult<()> {
        let VolumeSnapshot { host, root, .. } = *snapshot;
        self.have_done(StackMemberReq::RestoreVolumes { host, root }).await
    }

    async fn forget_snapshot(&self, snapshot: &VolumeSnapshot) -> FabricResult<()> {
        let VolumeSnapshot { host, root, .. } = *snapshot;
        self.have_done(StackMemberReq::ForgetSnapshot { host, root }).await
    }

    async fn stop(&self, member: &str) -> FabricResult<()> {
        self.have_done(StackMemberReq::Stop(member.into())).await
    }

    async fn put_groups(&self, groups: BTreeMap<String, BTreeSet<String>>) -> FabricResult<()> {
        // As for `is_running`: there is nobody to reach the stack.
        if !self.socket.exists() {
            return Ok(());
        }
        match send_daemon_request(self.socket, &DaemonControlReq::PutWorkloadGroups(groups)).await? {
            DaemonControlResp::Ack => Ok(()),
            DaemonControlResp::Error { message } => Err(FabricError::InvalidState(message)),
            other => Err(unexpected(&other)),
        }
    }
}

pub async fn run_stack_cmd(
    state_dir: &Path,
    socket: &Path,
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
    let files = StackFiles::open(state_dir)?;
    let mut stacks = files.load(Arc::clone(&quorum)).await?;
    let members = FleetMembers { socket };
    let candidates = [local_host];
    let lease = || {
        let now = BootTime::now();
        (now, now.saturating_add_ms(ROLLOUT_MS).as_millis())
    };
    match action {
        StackSubCmd::Up { file } | StackSubCmd::Upgrade { file } => {
            let spec: StackReleaseSpec = read_json(&file)?;
            check_stack_id(&spec.stack_id)?;
            let (stack_id, nodes) = (spec.stack_id.clone(), spec.nodes.len());
            let (now, expiry) = lease();
            let rollout = stacks
                .upgrade(&members, spec, &candidates, now, expiry)
                .await
                .map_err(|e| format!("stack rollout failed: {e}"))?;
            files.save(&stacks, &stack_id)?;

            if json {
                Ok(serde_json::json!({
                    "stack_id": stack_id,
                    "active_epoch": rollout.release_epoch,
                    "topo_order": rollout.topo_order,
                    "nodes": nodes
                })
                .to_string())
            } else {
                Ok(format!(
                    "stack '{stack_id}' epoch={} admitted topo_order={:?}",
                    rollout.release_epoch, rollout.topo_order
                ))
            }
        }
        StackSubCmd::Rollback { stack_id, to_epoch } => {
            let done = stacks
                .rollback(&members, &stack_id, to_epoch)
                .await
                .map_err(|e| format!("stack rollback failed: {e}"))?;
            files.save(&stacks, &stack_id)?;

            if json {
                Ok(serde_json::json!({
                    "stack_id": stack_id,
                    "rolled_back_to_epoch": done.to_epoch,
                    "topo_order": done.topo_order,
                    "stopped_members": done.stopped,
                    "restored_members": done.restored
                })
                .to_string())
            } else {
                Ok(format!(
                    "stack '{stack_id}' rolled back to epoch={} topo_order={:?} stopped={:?} restored={:?}",
                    done.to_epoch, done.topo_order, done.stopped, done.restored
                ))
            }
        }
        StackSubCmd::Delete { stack_id } => {
            let done = stacks
                .delete(&members, &stack_id)
                .await
                .map_err(|e| format!("stack delete failed: {e}"))?;
            files.remove(&stacks, &stack_id)?;
            let unpinned: Vec<String> = done
                .unpinned
                .iter()
                .map(|root| root.0.iter().map(|byte| format!("{byte:02x}")).collect())
                .collect();

            if json {
                Ok(serde_json::json!({
                    "stack_id": stack_id,
                    "stopped_members": done.stopped,
                    "unpinned_roots": unpinned
                })
                .to_string())
            } else {
                Ok(format!(
                    "stack '{stack_id}' deleted stopped={:?} unpinned_roots={}",
                    done.stopped,
                    unpinned.len()
                ))
            }
        }
        StackSubCmd::Fork {
            stack_id,
            new_stack_id,
        } => {
            check_stack_id(&new_stack_id)?;
            let (now, expiry) = lease();
            let rollout = stacks
                .fork(&members, &stack_id, &new_stack_id, &candidates, now, expiry)
                .await
                .map_err(|e| format!("stack fork failed: {e}"))?;
            files.save(&stacks, &new_stack_id)?;
            let forked = stacks
                .stack(&new_stack_id)
                .and_then(|record| record.active())
                .map_err(|e| e.to_string())?;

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
                    "epoch": rollout.release_epoch,
                    "topo_order": rollout.topo_order,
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
            let record = stacks.stack(&stack_id).map_err(|e| e.to_string())?;
            let a = record.release(epoch_a).map_err(|e| e.to_string())?;
            let b = record.release(epoch_b).map_err(|e| e.to_string())?;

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
            let bundle: OciStackBundleSpec = read_json(&bundle_file)?;
            let oci = FabricOciRuntime::new(
                quorum.clone(),
                quorum.clone(),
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
            check_stack_id(&spec.stack_id)?;
            let (now, expiry) = lease();
            let rollout = stacks
                .upgrade(&members, spec, &candidates, now, expiry)
                .await
                .map_err(|e| format!("stack rollout failed: {e}"))?;
            files.save(&stacks, &rollout.stack_id)?;
            let order = &rollout.topo_order;

            if json {
                Ok(serde_json::json!({
                    "bundle_ref": bundle.bundle_ref,
                    "stack_id": rollout.stack_id,
                    "release_epoch": rollout.release_epoch,
                    "topo_order": order
                })
                .to_string())
            } else {
                Ok(format!(
                    "imported OCI bundle '{}' -> stack '{}' epoch={} topo_order={order:?}",
                    bundle.bundle_ref, rollout.stack_id, rollout.release_epoch
                ))
            }
        }
    }
}
