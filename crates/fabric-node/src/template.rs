//! Templates: checkpoints of warm microVMs that clones start from (`scale_from = checkpoint_cow`).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fabric_checkpoint::{CheckpointNode, vm_snapshot};
use fabric_schema::cpu_abi::GuestOrigin;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, NewHardwareAddress};
use fabric_schema::runtime::CheckpointAbi;
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::cloud_hypervisor::{CloudHypervisorDriver, rename_nics};
use fabric_vmm::core_vmm::driver::call_worker;
use fabric_vmm::core_vmm::protocol::{CoreVmmWorkerReq, CoreVmmWorkerResp};
use minicbor::{Decode, Encode};
use serde_json::Value;

use crate::checkpoints::TEMPLATES;
use crate::daemon::{DaemonVmInfo, FabricDaemon, hex_encode};
use crate::daemon_m19::clone_disk_cow_or_copy;
use crate::daemon_m20::{LiveMigBeginReq, LiveMigStaging};
use crate::daemon_m21::{CoreVmmMigStaging, NewCoreVmm, new_core_vmm_id};
use crate::host_sleep::ANSWER_LIMIT;
use crate::net::host_bridge;
use crate::workspace::WorkspaceBundleManifest;

/// The file with a [`Parts`] in the snapshot of a template.
const PARTS: &str = "template.cbor";

/// The file with the configuration of the machine, as the VMM names it.
const CONFIG: &str = "config.json";

/// What a clone needs besides the machine itself.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct Parts {
    /// The workspace of the template, if it had one.
    #[n(1)]
    workspace: Option<WorkspaceBundleManifest>,
    /// What a guest of `core.vmm` has besides.
    #[n(2)]
    core_vmm: Option<CoreVmmParts>,
}

/// How long a guest that was captured may take to look for connections again. It gives its workloads and its connections three seconds each.
const LOOK_AGAIN_LIMIT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
struct CoreVmmParts {
    #[n(1)]
    cmdline: String,
    #[n(2)]
    origin: GuestOrigin,
}

/// What runs a microVM that becomes a template.
enum Vmm {
    CloudHypervisor,
    /// The worker that serves this socket.
    CoreVmm(PathBuf, CoreVmmParts),
}

impl Vmm {
    fn abi(&self) -> CheckpointAbi {
        match self {
            Self::CloudHypervisor => CheckpointAbi::KvmDirtyRam,
            Self::CoreVmm(..) => CheckpointAbi::UnifiedArm64Vmm,
        }
    }
}

/// The least memory of a guest.
const MIN_MEMORY_BYTES: u64 = 64 << 20;

/// How long the guest of a clone may take for one request. It waits up to six seconds for an address by DHCP.
const CLONE_ANSWER_LIMIT: Duration = Duration::from_secs(15);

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
        let (vm_id, info, vmm, has_binds) = {
            let vms = self.vms.lock().await;
            let vm = vms.get(&id_hex).ok_or_else(|| FabricError::NotFound(format!("vm {id_hex} not found")))?;
            let vmm = match (&vm.live_core_vmm_sock, &vm.guest_origin) {
                _ if !vm.interactive => None,
                (Some(worker), Some(origin)) => {
                    let cmdline = vm.core_vmm_cmdline.clone().unwrap_or_default();
                    Some(Vmm::CoreVmm(worker.clone(), CoreVmmParts { cmdline, origin: origin.clone() }))
                }
                _ => vm.live_ch.then_some(Vmm::CloudHypervisor),
            };
            let vmm = vmm.ok_or_else(|| {
                FabricError::Unsupported("only a microVM of core.kvm or core.vmm with a guest agent can be a template".into())
            })?;
            (vm.vm_id, vm.info.clone(), vmm, !vm.binds.held.is_empty())
        };
        let own = match &vmm {
            _ if info.enable_gpu == Some(true) => Some("a GPU session"),
            Vmm::CloudHypervisor => {
                let hypervisor = self.slots.cloud_hypervisor();
                let config = hypervisor.api_client(vm_id).await?.vm_info().await?;
                if hypervisor.has_pod_network(vm_id).await {
                    Some("the addresses of a network namespace")
                } else {
                    what_no_clone_can_have(&config["config"])
                }
            }
            Vmm::CoreVmm(..) if has_binds => Some("a directory of its host"),
            // Both would take the pages that were written since the last time.
            Vmm::CoreVmm(..) => self.is_shadowed(vm_id).await.then_some("a shadow"),
        };
        if let Some(own) = own {
            return Err(FabricError::Unsupported(format!("vm {vm} has {own}, which a clone cannot have")));
        }

        let _processors = self.claim_processors(vm_id).await?;
        self.tell_guest(&id_hex, &GuestAgentReq::PrepareTemplate).await?;
        let captured = self.capture_prepared(&id_hex, vm_id, &vmm, info.rootfs_image.as_deref().map(Path::new)).await;
        let thawed = self.thaw(&id_hex, ANSWER_LIMIT).await;
        let snapshot = captured?;
        let committed = match thawed {
            Ok(()) => {
                let metadata = BTreeMap::from([
                    (VCPUS.to_owned(), info.vcpus.to_string()),
                    (MEMORY_BYTES.to_owned(), info.memory_bytes.to_string()),
                ]);
                self.commit_template((snapshot.clone(), vmm.abi()), info.vm_name.unwrap_or_else(|| id_hex.clone()), metadata).await
            }
            Err(e) => Err(FabricError::Transport(format!("the workloads of vm {vm} stay stopped: {e}"))),
        };
        remove_snapshot(&snapshot)?;
        let node = committed?;
        self.collect_snapshots();
        if let Some(vm) = self.vms.lock().await.get_mut(&id_hex) {
            vm.info.last_snapshot_root = Some(node.cas_root);
        }
        Ok(node)
    }

    /// Write the state of a guest that is ready for it to a directory, which is returned.
    async fn capture_prepared(&self, id_hex: &str, vm_id: [u8; 16], vmm: &Vmm, disk: Option<&Path>) -> FabricResult<PathBuf> {
        let (snapshot, core_vmm) = match vmm {
            Vmm::CloudHypervisor => {
                let disk = disk.map(|disk| (disk, vm_snapshot::DISK));
                (self.slots.cloud_hypervisor().capture(vm_id, "template", disk).await?, None)
            }
            Vmm::CoreVmm(worker, parts) => {
                let snapshot = self.core_vmm_slot_dir(id_hex).join("template");
                (capture_core_vmm(worker.clone(), snapshot, disk.map(Path::to_owned)).await?, Some(parts.clone()))
            }
        };
        let completed = async {
            // Nothing in the guest changes its workspace meanwhile.
            let parts = Parts { workspace: self.pack_workspace_to_move(id_hex).await?, core_vmm };
            let parts = minicbor::to_vec(parts)
                .map_err(|e| FabricError::InvalidState(format!("encode the parts of a template: {e}")))?;
            fs::write(snapshot.join(PARTS), parts)
                .map_err(|e| FabricError::Transport(format!("write the parts of a template: {e}")))?;
            // The kernel of the guest still answers a client that connects after it was asked the first time.
            // One that waits for its workspace answers nobody, so this has a limit.
            self.ask_to(id_hex, &GuestAgentReq::PrepareTemplate, LOOK_AGAIN_LIMIT).await
        }
        .await;
        if completed.is_err() {
            remove_snapshot(&snapshot)?;
        }
        completed.map(|()| snapshot)
    }

    /// Start the microVM `vm_name` on this host from the template `id`. It is a guest of its own before its workloads go on.
    ///
    /// # Errors
    ///
    /// `Denied` if `id` is not a template, and when this host has no room, already runs a microVM of that name, or the guest does not start. Nothing of it is left then.
    pub(crate) async fn scale_from(&self, id: String, vm_name: String) -> FabricResult<DaemonVmInfo> {
        Self::validate_safe_vm_name(&vm_name)?;
        self.groups.check_is_free(&vm_name)?;
        if self.resolve_local_vm_id(&vm_name).await.is_some() {
            return Err(FabricError::InvalidState(format!("vm '{vm_name}' is already running on this host")));
        }
        let template = self.with_checkpoints(move |_, _, dag| dag.template(&id).cloned()).await?;
        let size = |key: &str| {
            let text = template.metadata.get(key).map_or("", String::as_str);
            text.parse::<u64>().map_err(|e| FabricError::InvalidState(format!("{key} of {}: {e}", template.checkpoint_id)))
        };
        let vcpus = u32::try_from(size(VCPUS)?).map_err(|e| FabricError::InvalidState(format!("{VCPUS}: {e}")))?;
        let size = (vcpus, size(MEMORY_BYTES)?);
        let mut info = match template.vm_abi() {
            Some(CheckpointAbi::UnifiedArm64Vmm) => self.clone_core_vmm(vm_name.clone(), size, template.clone()).await?,
            _ => self.clone_kvm(vm_name.clone(), size, template.clone()).await?,
        };
        info.last_snapshot_root = Some(template.cas_root);
        if let Some(vm) = self.vms.lock().await.get_mut(&info.vm_id_hex) {
            vm.info.last_snapshot_root = info.last_snapshot_root;
        }
        self.own_vip(&vm_name).await;
        if let Err(e) = self.thaw(&info.vm_id_hex, ANSWER_LIMIT).await {
            self.stop_local_vm_internal(&info.vm_id_hex, false).await?;
            return Err(FabricError::Transport(format!("the workloads of the clone did not start: {e}")));
        }
        Ok(info)
    }

    /// The disk of the clone `vm_id_hex`, which goes with it.
    fn disk_of_clone(&self, vm_id_hex: &str) -> PathBuf {
        self.config.state_dir.join("disks").join(format!("ephemeral-{vm_id_hex}.ext4"))
    }

    /// [`Self::scale_from`] with Cloud Hypervisor, up to the start of the workloads.
    async fn clone_kvm(
        &self,
        vm_name: String,
        (vcpus, memory_bytes): (u32, u64),
        template: CheckpointNode,
    ) -> FabricResult<DaemonVmInfo> {
        let begin = LiveMigBeginReq {
            mig_id: String::new(),
            vm_name,
            vcpus,
            memory_bytes,
            // It comes with the template.
            disk_size: 0,
            workspace_id: None,
            persistent: false,
            enable_gpu: false,
            for_shadow: false,
            shadow_peer_node: None,
        };
        let mut staged = self.stage_kvm_vm(self.identity.host_id, &begin).await?;
        let (vm_id, workspace) = (staged.dst_vm_id, staged.workspace_dir.clone());
        let disk = self.disk_of_clone(&staged.dst_vm_id_hex);
        if let Err(e) = self.start_clone(&mut staged, &disk, template).await {
            self.slots.release(vm_id).await?;
            remove_files_of_clone(&workspace, &disk);
            return Err(e);
        }
        let ephemeral = staged.disk_path.clone();
        Ok(self.track_restored_vm(staged, None, ephemeral).await)
    }

    /// [`Self::scale_from`] with `core.vmm`, up to the start of the workloads.
    async fn clone_core_vmm(
        &self,
        vm_name: String,
        (vcpus, memory_bytes): (u32, u64),
        template: CheckpointNode,
    ) -> FabricResult<DaemonVmInfo> {
        let (vcpus, memory_bytes) = (vcpus.max(1), memory_bytes.max(MIN_MEMORY_BYTES));
        let room = self.admit_guest(Some(&vm_name), vcpus, memory_bytes).await?;
        let dst_vm_id = new_core_vmm_id(&vm_name);
        let vm_id_hex = hex_encode(&dst_vm_id);
        let snapshot = self.core_vmm_slot_dir(&vm_id_hex).join("template");
        let (disk, workspace_dir) = (self.disk_of_clone(&vm_id_hex), self.config.state_dir.join("workspaces").join(&vm_id_hex));
        let staged = async {
            let parts = self.stage_template(template, &snapshot, &disk).await?;
            let own = parts.core_vmm.ok_or_else(|| FabricError::InvalidState("a template of core.vmm lacks its command line".into()))?;
            let new = NewCoreVmm {
                source_host: self.identity.host_id,
                dst_vm_id,
                room,
                vm_name,
                vcpus,
                memory_bytes,
                // It comes with the template.
                disk_size: 0,
                workspace_id: None,
                persistent: false,
                unmodified: false,
                enable_gpu: false,
                cmdline: own.cmdline,
                for_shadow: false,
                origin: own.origin,
            };
            Ok::<_, FabricError>((self.stage_core_vmm(new).await?, parts.workspace))
        }
        .await;
        let (mut staged, workspace) = match staged {
            Ok(staged) => staged,
            Err(e) => {
                self.remove_core_vmm_slot_dir(&vm_id_hex);
                remove_files_of_clone(&workspace_dir, &disk);
                return Err(e);
            }
        };
        staged.snap_dir = snapshot;
        staged.disk_path = disk.exists().then(|| disk.clone());
        let started = self.start_core_vmm_clone(&staged, workspace).await;
        let tracked = match started {
            Ok(()) => {
                let ephemeral = staged.disk_path.clone();
                self.track_restored_core_vmm(staged, None, ephemeral).await
            }
            Err(e) => {
                self.cleanup_core_vmm_staging_entry(staged).await;
                Err(e)
            }
        };
        if tracked.is_err() {
            remove_files_of_clone(&workspace_dir, &disk);
        }
        tracked
    }

    /// [`Self::start_clone`] for a guest of `core.vmm`, whose snapshot is there already. It has a network of its own, in which each guest has the same addresses.
    async fn start_core_vmm_clone(
        &self,
        staged: &CoreVmmMigStaging,
        workspace: Option<WorkspaceBundleManifest>,
    ) -> FabricResult<()> {
        if let Some(workspace) = &workspace {
            self.hydrate_workspace_dir(&staged.workspace_dir, crate::workspace::owner_store(false), workspace).await?;
        }
        let mut generation = [0; 16];
        getrandom::fill(&mut generation).map_err(|e| FabricError::Transport(format!("draw a generation for a clone: {e}")))?;
        self.restore_core_vmm(staged, true, Some(generation)).await?;
        let changes = self.identity_of_clone(staged.dst_vm_id, Vec::new())?;
        Self::set_apart(&staged.vsock_socket, changes, async { Ok(()) }).await
    }

    /// Write the snapshot that `template` is to `dir`, which it makes, but its disk to `disk` if it has one, and return what else a clone needs. The memory in `dir` is the one of every clone of the template, so nothing may write to it.
    async fn stage_template(&self, template: CheckpointNode, dir: &Path, disk: &Path) -> FabricResult<Parts> {
        let ready = self.config.state_dir.join(TEMPLATES).join(hex_encode(&template.cas_root.0));
        let layout = template.vm_abi().and_then(vm_snapshot::Layout::of);
        let layout = layout.ok_or_else(|| FabricError::InvalidState("a template is a snapshot of a VM".into()))?;
        let (dir, disk) = (dir.to_owned(), disk.to_owned());
        self.with_checkpoints(move |daemon, runtime, dag| {
            let mut templates = daemon.templates.blocking_read();
            while !ready.exists() {
                drop(templates);
                let making = daemon.templates.blocking_write();
                if !ready.exists() {
                    let partial = ready.with_extension("partial");
                    if let Some(all) = ready.parent() {
                        fs::create_dir_all(all).map_err(failed("make the directory of the templates"))?;
                    }
                    runtime.block_on(dag.materialise(daemon.checkpoint_stores(), &template, &partial))?;
                    fs::rename(&partial, &ready).map_err(failed("keep a template"))?;
                }
                drop(making);
                templates = daemon.templates.blocking_read();
            }
            stage_files(&ready, layout, &dir, &disk)
        })
        .await
    }

    /// What makes the guest of the clone `vm_id` one of its own, which gets the hardware `addresses`.
    fn identity_of_clone(&self, vm_id: [u8; 16], addresses: Vec<NewHardwareAddress>) -> FabricResult<[GuestAgentReq; 2]> {
        let mut seed = vec![0; 32];
        getrandom::fill(&mut seed).map_err(|e| FabricError::Transport(format!("draw a seed for a clone: {e}")))?;
        let identity = GuestAgentReq::RotateIdentity {
            fabric_id: self.identity.fabric_id,
            hw_pubkey: self.identity.hw_pubkey.to_vec(),
            session_id: vm_id.to_vec(),
            workload_group: None,
        };
        Ok([GuestAgentReq::Diverge { seed, addresses }, identity])
    }

    /// Start the guest of `template` as `staged`, with its disk at `disk`, and make it one of its own. Its workloads stay stopped, and nothing knows of it yet.
    async fn start_clone(&self, staged: &mut LiveMigStaging, disk: &Path, template: CheckpointNode) -> FabricResult<()> {
        staged.snap_dir.set_file_name("template");
        let parts = self.stage_template(template, &staged.snap_dir, disk).await?;
        let config = fs::read(staged.snap_dir.join(CONFIG)).map_err(failed("read a part of a template"))?;
        let mut config: Value = serde_json::from_slice(&config)
            .map_err(|e| FabricError::InvalidState(format!("decode the configuration of a template: {e}")))?;
        let nics = rename_nics(&mut config, staged.dst_vm_id, &staged.net_taps);
        fs::write(staged.snap_dir.join(CONFIG), config.to_string()).map_err(failed("write the configuration of a clone"))?;
        if let Some(workspace) = &parts.workspace {
            self.hydrate_workspace_dir(&staged.workspace_dir, crate::workspace::owner_store(true), workspace).await?;
        }
        staged.disk_path = disk.exists().then(|| disk.to_owned());
        // Until it has its own addresses, it would answer on the bridge to those of its template.
        for (tap, _) in &staged.net_taps {
            CloudHypervisorDriver::set_bridge_of(tap, None).await?;
        }
        self.restore_staged_vm(staged, true).await?;
        // The VMM has read all of it.
        remove_snapshot(&staged.snap_dir)?;

        let addresses = nics.into_iter().map(|(from, to)| NewHardwareAddress { from, to }).collect();
        let changes = self.identity_of_clone(staged.dst_vm_id, addresses)?;
        let connect = async {
            for (tap, _) in &staged.net_taps {
                CloudHypervisorDriver::set_bridge_of(tap, Some(&host_bridge())).await?;
            }
            Ok(())
        };
        Self::set_apart(&staged.vsock_socket, changes, connect).await
    }

    /// Have the guest behind the vsock proxy at `agent`, whose workloads are stopped, take what is its own by `changes`, and only then `connect` it with others. It has no connection to anything at the end, which its workloads would find when they go on.
    async fn set_apart(
        agent: &Path,
        changes: [GuestAgentReq; 2],
        connect: impl Future<Output = FabricResult<()>>,
    ) -> FabricResult<()> {
        for change in changes {
            Self::tell_clone(agent, change).await?;
        }
        connect.await?;
        // The second looks for connections again.
        for request in [GuestAgentReq::RequestAddresses, GuestAgentReq::PrepareTemplate] {
            Self::tell_clone(agent, request).await?;
        }
        Ok(())
    }

    /// Ask the guest of a clone, which is not tracked yet, for something that it acknowledges.
    async fn tell_clone(agent: &Path, request: GuestAgentReq) -> FabricResult<()> {
        let answer = tokio::time::timeout(CLONE_ANSWER_LIMIT, Self::ask_agent_at(agent, &request)).await;
        match answer.map_err(|_| FabricError::Transport("the guest of a clone did not answer in time".into()))?? {
            GuestAgentResp::Ack => Ok(()),
            GuestAgentResp::Error { message } => Err(FabricError::Transport(format!("the guest of a clone: {message}"))),
            other => Err(FabricError::Transport(format!("unexpected answer of the guest: {other:?}"))),
        }
    }

    async fn commit_template(
        &self,
        (snapshot, abi): (PathBuf, CheckpointAbi),
        session: String,
        metadata: BTreeMap<String, String>,
    ) -> FabricResult<CheckpointNode> {
        self.with_checkpoints(move |daemon, runtime, dag| {
            runtime.block_on(dag.commit_template(daemon.checkpoint_stores(), (&snapshot, abi), &session, metadata))
        })
        .await
    }

    /// Let clones start from the template `id` no more.
    ///
    /// # Errors
    ///
    /// `Denied` if it is not a template.
    pub(crate) async fn retire_template(&self, id: String) -> FabricResult<()> {
        self.with_checkpoints(move |daemon, runtime, dag| runtime.block_on(dag.retire_template(daemon.cas.as_ref(), &id))).await?;
        self.collect_snapshots();
        Ok(())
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

/// Write the state of the VM of `worker`, and its `disk`, to the directory `dir`, which is returned. The VM goes on, also when this fails, and nothing of the directory is left then.
async fn capture_core_vmm(worker: PathBuf, dir: PathBuf, disk: Option<PathBuf>) -> FabricResult<PathBuf> {
    tokio::task::spawn_blocking(move || {
        match fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(failed("remove an earlier snapshot")(e)),
            _ => {}
        }
        let ask = |request: &CoreVmmWorkerReq| match call_worker(&worker, request)? {
            CoreVmmWorkerResp::Error(message) => Err(FabricError::Transport(message)),
            _ => Ok(()),
        };
        let out_dir = dir.display().to_string();
        let written = ask(&CoreVmmWorkerReq::SnapshotDelta { out_dir, resume_after: false, full_ram: true }).and_then(|()| {
            // The processors of the guest stand still until the disk is copied, so that it fits the memory.
            let Some(disk) = &disk else { return Ok(()) };
            clone_disk_cow_or_copy(disk, &dir.join(vm_snapshot::DISK))
        });
        let captured = ask(&CoreVmmWorkerReq::Resume).and(written);
        if captured.is_err() && dir.exists() {
            remove_snapshot(&dir)?;
        }
        captured.map(|()| dir)
    })
    .await
    .map_err(|e| FabricError::Transport(format!("capture a VM: {e}")))?
}

/// Give a clone the template in the directory `ready`: its disk as `disk`, and the rest in `dir`, with the same file for the memory. The copy of the disk shares its blocks if the file system can do that.
fn stage_files(ready: &Path, layout: vm_snapshot::Layout, dir: &Path, disk: &Path) -> FabricResult<Parts> {
    fs::create_dir_all(dir).map_err(failed("make room for a clone"))?;
    for entry in fs::read_dir(ready).map_err(failed("list a template"))? {
        let entry = entry.map_err(failed("list a template"))?;
        let (from, name) = (entry.path(), entry.file_name());
        if name == vm_snapshot::DISK {
            clone_disk_cow_or_copy(&from, disk)?;
        } else if name == layout.memory {
            fs::hard_link(from, dir.join(name)).map_err(failed("give a clone its memory"))?;
        } else {
            fs::copy(from, dir.join(name)).map_err(failed("copy a part of a template"))?;
        }
    }
    let parts = fs::read(dir.join(PARTS)).map_err(failed("read a part of a template"))?;
    minicbor::decode(&parts).map_err(|e| FabricError::InvalidState(format!("decode the parts of a template: {e}")))
}

/// Remove what a clone that does not run has outside of its slot.
fn remove_files_of_clone(workspace: &Path, disk: &Path) {
    let left = [fs::remove_dir_all(workspace), fs::remove_file(disk)];
    for error in left.into_iter().filter_map(Result::err).filter(|e| e.kind() != std::io::ErrorKind::NotFound) {
        eprintln!("fabricd: what a clone that did not start left: {error}");
    }
}

fn failed(what: &'static str) -> impl Fn(std::io::Error) -> FabricError {
    move |e| FabricError::Transport(format!("{what}: {e}"))
}

fn remove_snapshot(dir: &Path) -> FabricResult<()> {
    fs::remove_dir_all(dir).map_err(|e| FabricError::Transport(format!("remove the snapshot of a template: {e}")))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    use fabric_vmm::core_vmm::requests::{HOTPLUG_RAM_FILE, RAM_FILE};

    use crate::daemon::{read_framed_bytes, write_framed_bytes};
    use crate::vm_resources::tests::serve_fake_worker_with;

    /// What happens to a clone, in order.
    type Events = Arc<Mutex<Vec<&'static str>>>;

    const ALL: [&str; 5] = ["diverge", "identity", "connect", "addresses", "count"];

    /// Run the agent of a guest at `socket`, which refuses the request that `events` calls `refused`.
    fn serve_agent(socket: &Path, events: Events, refused: Option<&'static str>) {
        let listener = UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut handshake = [0; b"CONNECT 5000\n".len()];
                stream.read_exact(&mut handshake).await.unwrap();
                stream.write_all(b"OK 5000\n").await.unwrap();
                let event = match minicbor::decode(&read_framed_bytes(&mut stream).await.unwrap()).unwrap() {
                    GuestAgentReq::Diverge { .. } => "diverge",
                    GuestAgentReq::RotateIdentity { .. } => "identity",
                    GuestAgentReq::RequestAddresses => "addresses",
                    GuestAgentReq::PrepareTemplate => "count",
                    other => panic!("{other:?}"),
                };
                events.lock().unwrap().push(event);
                let answer = if refused == Some(event) {
                    GuestAgentResp::Error { message: format!("no {event}") }
                } else {
                    GuestAgentResp::Ack
                };
                write_framed_bytes(&mut stream, &minicbor::to_vec(&answer).unwrap()).await.unwrap();
            }
        });
    }

    #[tokio::test]
    async fn a_clone_is_connected_once_it_differs_and_goes_on_only_without_connections() {
        for refused in [None, Some("diverge"), Some("identity"), Some("addresses"), Some("count")] {
            let dir = tempfile::tempdir().unwrap();
            let (socket, events) = (dir.path().join("agent.sock"), Events::default());
            serve_agent(&socket, Arc::clone(&events), refused);
            let identity = GuestAgentReq::RotateIdentity {
                fabric_id: fabric_schema::identity::FabricId([1; 5]),
                hw_pubkey: vec![2],
                session_id: vec![3],
                workload_group: None,
            };
            let changes = [GuestAgentReq::Diverge { seed: vec![0; 32], addresses: Vec::new() }, identity];
            let connect = async {
                events.lock().unwrap().push("connect");
                Ok(())
            };
            let outcome = FabricDaemon::set_apart(&socket, changes, connect).await;

            let reached = refused.map_or(ALL.len(), |refused| 1 + ALL.iter().position(|event| *event == refused).unwrap());
            assert_eq!(*events.lock().unwrap(), ALL[..reached]);
            match refused {
                None => outcome.unwrap(),
                Some(refused) => assert!(outcome.unwrap_err().to_string().contains(&format!("no {refused}"))),
            }
        }
    }

    #[tokio::test]
    async fn a_guest_of_core_vmm_goes_on_whatever_becomes_of_its_snapshot() {
        let accept: fn(&CoreVmmWorkerReq) -> CoreVmmWorkerResp = |_| CoreVmmWorkerResp::Ack;
        let refuse: fn(&CoreVmmWorkerReq) -> CoreVmmWorkerResp = |request| match request {
            CoreVmmWorkerReq::Resume => CoreVmmWorkerResp::Ack,
            _ => CoreVmmWorkerResp::Error("no".into()),
        };
        for (answer, has_disk, is_captured) in [(accept, true, true), (accept, false, false), (refuse, true, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let (worker, dir, disk) = (tmp.path().join("worker.sock"), tmp.path().join("template"), tmp.path().join("disk.ext4"));
            let requests = serve_fake_worker_with(&worker, answer);
            if has_disk {
                fs::write(&disk, b"blocks").unwrap();
            }
            // What an earlier one left is not part of it.
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("stale"), b"").unwrap();

            let captured = capture_core_vmm(worker, dir.clone(), Some(disk)).await;
            assert!(matches!(requests.recv().unwrap(), CoreVmmWorkerReq::SnapshotDelta { resume_after: false, full_ram: true, .. }));
            assert!(matches!(requests.recv().unwrap(), CoreVmmWorkerReq::Resume));
            if is_captured {
                assert_eq!(fs::read(captured.unwrap().join(vm_snapshot::DISK)).unwrap(), b"blocks");
                assert!(!dir.join("stale").exists());
            } else {
                captured.unwrap_err();
                assert!(!dir.exists());
            }
        }
    }

    #[test]
    fn the_store_knows_the_large_files_of_core_vmm() {
        let layout = vm_snapshot::Layout::of(CheckpointAbi::UnifiedArm64Vmm).unwrap();
        assert_eq!(layout, vm_snapshot::Layout { memory: RAM_FILE, plugged_memory: Some(HOTPLUG_RAM_FILE) });
    }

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
