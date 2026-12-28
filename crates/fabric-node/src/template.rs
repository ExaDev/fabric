//! Templates: checkpoints of warm microVMs that clones start from.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use fabric_checkpoint::{CheckpointDag, CheckpointNode, kvm_snapshot};
use fabric_schema::guest_rpc::GuestAgentReq;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde_json::Value;

use crate::daemon::FabricDaemon;
use crate::workspace::WorkspaceBundleManifest;

/// The file with a [`Parts`] in the snapshot of a template.
const PARTS: &str = "template.cbor";

/// What a clone needs besides the machine itself.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct Parts {
    /// The workspace of the template, if it had one.
    #[n(1)]
    workspace: Option<WorkspaceBundleManifest>,
}

/// The keys of the metadata of a template that say how much of a host a clone takes.
const VCPUS: &str = "vcpus";
const MEMORY_BYTES: &str = "memory_bytes";

impl FabricDaemon {
    /// Capture the warm microVM `vm` of this host as the template of its name, which takes the place of the one before it. The microVM goes on, also when this fails.
    ///
    /// Its workload has to have said that it is warm, and nothing may connect it with anything outside, as the guest agent checks for `PrepareTemplate`.
    ///
    /// # Errors
    ///
    /// `Unsupported` for a microVM that has something which only one can have, and the reason of the guest when it cannot be captured now.
    pub(crate) async fn capture_template(&self, vm: &str) -> FabricResult<CheckpointNode> {
        let id_hex = self
            .resolve_local_vm_id(vm)
            .await
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm} not found on this host")))?;
        let (vm_id, info) = {
            let vms = self.vms.lock().await;
            let vm = vms.get(&id_hex).ok_or_else(|| FabricError::NotFound(format!("vm {id_hex} not found")))?;
            if !vm.live_ch || !vm.interactive {
                return Err(FabricError::Unsupported("only a core.kvm microVM with a guest agent can be a template".into()));
            }
            (vm.vm_id, vm.info.clone())
        };
        let hypervisor = self.slots.cloud_hypervisor();
        let config = hypervisor.api_client(vm_id).await?.vm_info().await?;
        let own = if hypervisor.has_pod_network(vm_id).await {
            Some("the addresses of a network namespace")
        } else if info.enable_gpu == Some(true) {
            Some("a GPU session")
        } else {
            what_no_clone_can_have(&config["config"])
        };
        if let Some(own) = own {
            return Err(FabricError::Unsupported(format!("vm {vm} has {own}, which a clone cannot have")));
        }

        let _processors = self.claim_processors(vm_id).await?;
        self.tell_guest(&id_hex, &GuestAgentReq::PrepareTemplate).await?;
        let captured = self.capture_prepared(&id_hex, vm_id, info.rootfs_image.as_deref().map(Path::new)).await;
        let thawed = self.thaw(&id_hex, crate::host_sleep::ANSWER_LIMIT).await;
        let snapshot = captured?;
        let committed = match thawed {
            Ok(()) => {
                let metadata = BTreeMap::from([
                    (VCPUS.to_owned(), info.vcpus.to_string()),
                    (MEMORY_BYTES.to_owned(), info.memory_bytes.to_string()),
                ]);
                self.commit_template(snapshot.clone(), info.vm_name.unwrap_or_else(|| id_hex.clone()), metadata).await
            }
            Err(e) => Err(FabricError::Transport(format!("the workloads of vm {vm} stay stopped: {e}"))),
        };
        remove_snapshot(&snapshot)?;
        let node = committed?;
        if let Some(vm) = self.vms.lock().await.get_mut(&id_hex) {
            vm.info.last_snapshot_root = Some(node.cas_root);
        }
        Ok(node)
    }

    /// Write the state of a guest that is ready for it to a directory, which is returned.
    async fn capture_prepared(&self, id_hex: &str, vm_id: [u8; 16], disk: Option<&Path>) -> FabricResult<PathBuf> {
        let disk = disk.map(|disk| (disk, kvm_snapshot::DISK));
        let snapshot = self.slots.cloud_hypervisor().capture(vm_id, "template", disk).await?;
        let completed = async {
            // Nothing in the guest changes its workspace meanwhile.
            let parts = Parts { workspace: self.pack_workspace_to_move(id_hex).await? };
            let parts = minicbor::to_vec(parts)
                .map_err(|e| FabricError::InvalidState(format!("encode the parts of a template: {e}")))?;
            fs::write(snapshot.join(PARTS), parts)
                .map_err(|e| FabricError::Transport(format!("write the parts of a template: {e}")))?;
            // The kernel of the guest still answers a client that connects after it was asked the first time.
            self.tell_guest(id_hex, &GuestAgentReq::PrepareTemplate).await
        }
        .await;
        if completed.is_err() {
            remove_snapshot(&snapshot)?;
        }
        completed.map(|()| snapshot)
    }

    async fn commit_template(
        &self,
        snapshot: PathBuf,
        session: String,
        metadata: BTreeMap<String, String>,
    ) -> FabricResult<CheckpointNode> {
        self.with_checkpoints(move |daemon, runtime, dag| {
            runtime.block_on(dag.commit_kvm_template(daemon.cas.as_ref(), &snapshot, &session, metadata))
        })
        .await
    }

    /// Let clones start from the template `id` no more.
    ///
    /// # Errors
    ///
    /// `Denied` if it is not a template.
    pub(crate) async fn retire_template(&self, id: String) -> FabricResult<()> {
        self.with_checkpoints(move |daemon, runtime, dag| runtime.block_on(dag.retire_template(daemon.cas.as_ref(), &id))).await
    }

    /// Run `work` where it may read and write files, as the store and the graph do on the thread that asks them.
    async fn with_checkpoints<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Self, &tokio::runtime::Handle, &mut CheckpointDag) -> FabricResult<T> + Send + 'static,
    ) -> FabricResult<T> {
        let daemon = self.clone();
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let mut dag = CheckpointDag::open(&daemon.config.state_dir, CheckpointDag::DEFAULT_RING_CAP)?;
            work(&daemon, &runtime, &mut dag)
        })
        .await
        .map_err(|e| FabricError::Transport(format!("work on the checkpoints: {e}")))?
    }
}

/// What a VM has by its configuration that its clones cannot have as well.
fn what_no_clone_can_have(config: &Value) -> Option<&'static str> {
    let count = |devices: &str| config[devices].as_array().map_or(0, Vec::len);
    let platform = &config["platform"];
    if platform["sev_snp"] == true || platform["tdx"] == true {
        Some("memory that is encrypted for it")
    } else if count("devices") + count("user_devices") + count("vdpa") > 0 {
        Some("a device of its host")
    } else if count("disks") > 1 || count("pmem") > 0 {
        Some("more than one disk")
    } else if count("fs") > 1 {
        Some("a directory of its host")
    } else {
        None
    }
}

fn remove_snapshot(dir: &Path) -> FabricResult<()> {
    fs::remove_dir_all(dir).map_err(|e| FabricError::Transport(format!("remove the snapshot of a template: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_vm_with_something_that_only_one_can_have_is_no_template() {
        let one = json!([{}]);
        let two = json!([{}, {}]);
        assert_eq!(what_no_clone_can_have(&json!({ "disks": one, "fs": one, "net": two, "platform": { "sev_snp": false } })), None);
        for config in [
            json!({ "platform": { "sev_snp": true } }),
            json!({ "platform": { "tdx": true } }),
            json!({ "devices": one }),
            json!({ "user_devices": one }),
            json!({ "vdpa": one }),
            json!({ "disks": two }),
            json!({ "pmem": one }),
            json!({ "fs": two }),
        ] {
            assert!(what_no_clone_can_have(&config).is_some(), "{config}");
        }
    }
}
