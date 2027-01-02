//! Milestone M19 daemon methods:
//! - Snapshots of root filesystems for the warm microVMs of peers (`M19-1`)
//! - Dynamic headroom-aware default VM right-sizing bounded across eligible failover peers (`M19-2`)

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fabric_schema::cpu_abi::GuestOrigin;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, PoolExecNodeResult, PoolNodeRefusal};
#[cfg(unix)]
use fabric_schema::guest_rpc::{GuestFleetResp, ROOTFS_IMAGE_READ_BYTES};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::VcpuElasticityMode;
use fabric_traits::{ExecSpec, FabricError, FabricResult};
use remexec::peer::RootfsSnapshot;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use remexec::pool::{NO_RESULT, PoolNode};

use crate::daemon::{DaemonVmInfo, ExecRunPayload, FabricDaemon, PeerEntry, VmCommand};
#[cfg(unix)]
use crate::daemon::write_framed_bytes;
use crate::host_scheduler::{demand, larger, whole_vcpus};
use crate::offload::OffloadSource;
use crate::sizing::{
    ComputedVmSizing, HostHeadroomSample, MAX_HEALTHY_PSI_MEM_BP, SizingPolicy, compute_active_host_budget,
    compute_headroom_sizing,
};
use crate::workspace::{LentWorkspace, WorkspaceBundleManifest, owner_store};
use fabric_vmm::core_vmm::driver::call_worker;
use fabric_vmm::core_vmm::protocol::{CoreVmmWorkerReq, CoreVmmWorkerResp};
use fabric_vmm::guest_owner::{GuestOwner, OwnerStore};

/// The epoch of a snapshot, and its disk.
pub(crate) type SnapshotDisk = (u64, Arc<fs::File>);

/// Update or append `fabric.swap_mb=<mb>` in a VM kernel cmdline string.
pub fn set_cmdline_swap_mb(cmdline: &str, swap_bytes: u64) -> String {
    let swap_mb = (swap_bytes / (1024 * 1024)).clamp(512, 131_072);
    let mut parts: Vec<String> = cmdline
        .split_whitespace()
        .filter(|tok| !tok.starts_with("fabric.swap_mb="))
        .map(ToOwned::to_owned)
        .collect();
    parts.push(format!("fabric.swap_mb={swap_mb}"));
    parts.join(" ")
}

pub(crate) fn clone_disk_cow_or_copy(src: &Path, dst: &Path) -> FabricResult<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FabricError::Transport(format!("mkdir warm disk dir: {e}")))?;
    }
    let _ = fs::remove_file(dst);
    #[cfg(target_os = "macos")]
    {
        if std::process::Command::new("cp")
            .args(["-c"])
            .arg(src)
            .arg(dst)
            .status()
            .is_ok_and(|s| s.success())
        {
            return Ok(());
        }
    }
    #[cfg(target_os = "linux")]
    {
        if std::process::Command::new("cp")
            .args(["--reflink=auto", "--sparse=always"])
            .arg(src)
            .arg(dst)
            .status()
            .is_ok_and(|s| s.success())
        {
            return Ok(());
        }
    }
    fs::copy(src, dst)
        .map(|_| ())
        .map_err(|e| FabricError::Transport(format!("copy warm rootfs {}: {e}", dst.display())))
}

impl FabricDaemon {
    /// Write everything that the guest of `vm_id_hex` has cached to its durable disk, and that disk to the store, so that a peer can open the root filesystem as it is now. Returns its digest and epoch, or `None` for a microVM without a durable disk, which has nothing to flush.
    ///
    /// # Errors
    ///
    /// The error of the first step that failed. The store may then lack writes of the guest, so a command that needs them must not start on a peer.
    pub(crate) async fn flush_and_sync_parent_rootfs(
        &self,
        vm_id_hex: &str,
        vm_name: &str,
    ) -> FabricResult<Option<(Digest32, u64)>> {
        let disk_path = self
            .config
            .state_dir
            .join("disks")
            .join(format!("{vm_name}.ext4"));
        if !disk_path.is_file() {
            return Ok(None);
        }
        #[cfg(unix)]
        self.sync_guest_caches(vm_id_hex).await?;
        #[cfg(not(unix))]
        let _ = vm_id_hex;

        let meta = fs::metadata(&disk_path)
            .map_err(|e| FabricError::Transport(format!("stat {}: {e}", disk_path.display())))?;
        let sig_len = meta.len();
        let sig_mtime = meta.modified().ok();
        if let Some((old_len, old_mtime, digest, epoch)) =
            self.last_rootfs_sync_sig.lock().await.get(vm_name).cloned()
        {
            if old_len == sig_len && old_mtime == sig_mtime {
                return Ok(Some((digest, epoch)));
            }
        }
        let (digest, _blocks, epoch) = self.sync_durable_disk_once(vm_name).await?;
        self.last_rootfs_sync_sig
            .lock()
            .await
            .insert(vm_name.to_string(), (sig_len, sig_mtime, digest, epoch));
        Ok(Some((digest, epoch)))
    }

    /// Have the guest of `vm_id_hex` write its cached file data to its disks.
    #[cfg(unix)]
    async fn sync_guest_caches(&self, vm_id_hex: &str) -> FabricResult<()> {
        /// Half of what an offloaded command itself may take.
        const LIMIT: Duration = Duration::from_secs(30);

        let request = GuestAgentReq::Exec {
            argv: vec!["/bin/sync".to_string()],
            cwd: None,
            env: Vec::new(),
            stdin: Vec::new(),
        };
        let answer = tokio::time::timeout(LIMIT, self.send_guest_agent_rpc(vm_id_hex, &request))
            .await
            .map_err(|_| FabricError::Transport("sync in the guest did not finish".into()))??;
        match answer {
            GuestAgentResp::ExecResult { exit_code: 0, .. } => Ok(()),
            other => Err(FabricError::Transport(format!("sync in the guest: {other:?}"))),
        }
    }

    /// Make `disk`, that of the snapshot `rootfs`, what the commands of the warm microVM `vm_id_hex` see from now on. When this fails they may see either snapshot.
    #[cfg(unix)]
    pub(crate) async fn advance_warm_rootfs(
        &self,
        vm_id_hex: &str,
        disk: &Path,
        RootfsSnapshot { digest, epoch }: RootfsSnapshot,
    ) -> FabricResult<()> {
        /// The guest reads the superblock and the journal, so this waits only for one that is stuck.
        const LIMIT: Duration = Duration::from_secs(60);
        let image = self.config.state_dir.join("disks").join(format!("{vm_id_hex}.epoch-{epoch}"));
        let disk = disk.to_path_buf();
        let image = tokio::task::spawn_blocking(move || {
            clone_disk_cow_or_copy(&disk, &image)?;
            let failed = |e| FabricError::Transport(format!("open {}: {e}", image.display()));
            let file = fs::File::open(&image).map_err(failed)?;
            // The file lives on for as long as the microVM reads it.
            fs::remove_file(&image).map_err(failed)?;
            Ok::<_, FabricError>(file)
        })
        .await
        .map_err(|e| FabricError::Transport(format!("clone the disk of a snapshot: {e}")))??;
        self.rootfs_images
            .lock()
            .await
            .insert(vm_id_hex.to_string(), (epoch, Arc::new(image)));
        let request = GuestAgentReq::AdvanceRootfs { epoch, digest };
        let answer = tokio::time::timeout(LIMIT, self.send_guest_agent_rpc(vm_id_hex, &request))
            .await
            .map_err(|_| FabricError::Transport("the guest does not finish".into()))??;
        match answer {
            GuestAgentResp::RootfsAdvanced { epoch: visible } if visible >= epoch => Ok(()),
            other => Err(FabricError::Transport(format!("advance to epoch {epoch}: {other:?}"))),
        }
    }

    #[cfg(not(unix))]
    pub(crate) async fn advance_warm_rootfs(
        &self,
        _vm_id_hex: &str,
        _disk: &Path,
        _rootfs: RootfsSnapshot,
    ) -> FabricResult<()> {
        Err(FabricError::Unsupported("microVMs require Unix".into()))
    }

    /// Answer the reads of a guest that asked for `GuestFleetReq::RootfsImage`. A guest gets only the disk that this host offered to that same microVM.
    #[cfg(unix)]
    pub(crate) async fn serve_rootfs_image(
        &self,
        vm_id_hex: Option<&str>,
        epoch: u64,
        stream: &mut crate::output_hold::HeldStream,
    ) -> FabricResult<()> {
        use std::os::unix::fs::FileExt;

        let failed = |e: std::io::Error| FabricError::Transport(format!("serve a root file system: {e}"));
        let images = self.rootfs_images.lock().await;
        let offered = vm_id_hex.and_then(|vm| images.get(vm)).filter(|(offered, _)| *offered == epoch);
        let image = offered.map(|(_, image)| Arc::clone(image));
        drop(images);
        let answer = match &image {
            Some(_) => GuestFleetResp::StreamReady,
            None => GuestFleetResp::Error {
                message: format!("this microVM has no root file system of epoch {epoch} to read"),
            },
        };
        let answer = minicbor::to_vec(&answer)
            .map_err(|e| FabricError::Transport(format!("encode an answer: {e}")))?;
        write_framed_bytes(stream, &answer).await?;
        let Some(image) = image else {
            return Ok(());
        };
        loop {
            let offset = match stream.read_u64_le().await {
                Ok(offset) => offset,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(failed(e)),
            };
            let length = stream.read_u32_le().await.map_err(failed)?;
            if length > ROOTFS_IMAGE_READ_BYTES {
                return Err(FabricError::Denied(format!("a read of {length} bytes is too long")));
            }
            let image = Arc::clone(&image);
            let bytes = tokio::task::spawn_blocking(move || {
                let mut bytes = vec![0; length as usize];
                let mut filled = 0;
                while filled < bytes.len() {
                    match image.read_at(&mut bytes[filled..], offset.saturating_add(filled as u64)) {
                        Ok(0) => break,
                        Ok(read) => filled += read,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
                bytes.truncate(filled);
                Ok(bytes)
            })
            .await
            .map_err(|e| FabricError::Transport(format!("read a root file system: {e}")))?
            .map_err(failed)?;
            stream.write_u32_le(bytes.len() as u32).await.map_err(failed)?;
            stream.write_all(&bytes).await.map_err(failed)?;
            stream.flush().await.map_err(failed)?;
        }
    }

    /// Write the workspace of a command into `dir`, or note that it has none.
    pub(crate) async fn lend_workspace(
        &self,
        dir: &Path,
        owners: OwnerStore,
        manifest: Option<&WorkspaceBundleManifest>,
        default_owner: Option<GuestOwner>,
    ) -> FabricResult<LentWorkspace> {
        match manifest {
            Some(manifest) => {
                let fetched = self.fetch_workspace(manifest).await?;
                LentWorkspace::write(&fetched, dir, owners, default_owner)
            }
            None => LentWorkspace::none(dir, owners),
        }
    }

    /// The same for the command `spec` in the warm microVM `name`. Its user owns what has no owner in the manifest, the root of the workspace included.
    pub(crate) async fn lend_workspace_to_warm_vm(
        &self,
        name: &str,
        manifest: Option<&WorkspaceBundleManifest>,
        spec: &ExecSpec,
    ) -> FabricResult<LentWorkspace> {
        let vms = self.vms.lock().await;
        let live_ch = vms.values().any(|vm| vm.live_ch && vm.info.vm_name.as_deref() == Some(name));
        drop(vms);
        let user = GuestOwner { uid: spec.uid, gid: spec.gid };
        let dir = self.warm_workspace(name);
        self.lend_workspace(&dir, owner_store(live_ch), manifest, Some(user)).await
    }

    /// The manifest of the workspace at `dir` if the command that got `lent` changed it.
    pub(crate) async fn changed_workspace(
        &self,
        dir: &Path,
        workspace_id: Option<String>,
        lent: &LentWorkspace,
    ) -> Option<WorkspaceBundleManifest> {
        let tree = lent.changed(dir).ok()??;
        self.pack_workspace(workspace_id, tree).await.ok()
    }

    /// The headroom of each host that a microVM of this one can move or fail over to, which are only those of its fabric.
    pub(crate) async fn member_samples(&self) -> Vec<HostHeadroomSample> {
        self.member_entries().await.iter().map(|peer| HostHeadroomSample::of_peer(&peer.meta)).collect()
    }

    /// The host of this fabric on which a `core.vmm` guest of `origin`, which runs here with `vcpus` and `memory_bytes`, could become the biggest, and the size that it could have there. `None` if it can move to no host where it could have more than now.
    async fn best_bigger_member(
        &self,
        vcpus: u32,
        memory_bytes: u64,
        origin: Option<&GuestOrigin>,
    ) -> Option<(PeerEntry, u32, u64)> {
        let arch = self.local_meta().arch;
        let may_take = |peer: &PeerEntry| {
            peer.meta.arch == arch
                && peer.meta.psi_mem_some_avg10_bp.unwrap_or(0) < MAX_HEALTHY_PSI_MEM_BP
                && peer.meta.runtimes.iter().flatten().any(|runtime| runtime == "core.vmm")
        };
        let bigger = |peer: PeerEntry| {
            let (most_vcpus, most_memory) =
                compute_active_host_budget(&HostHeadroomSample::of_peer(&peer.meta), &SizingPolicy::default());
            self.check_running_target(&peer.meta, vcpus, memory_bytes, origin).ok()?;
            let room = self.scheduler.room_on(&peer.meta).ok()?;
            let (most_vcpus, most_memory) = (most_vcpus.min(whole_vcpus(room)), most_memory.min(room.mem_bytes));
            (most_vcpus > vcpus || most_memory > memory_bytes).then_some((peer, most_vcpus, most_memory))
        };
        let members = self.member_entries().await.into_iter();
        members.filter(may_take).filter_map(bigger).max_by_key(|(_, vcpus, memory)| (*memory, *vcpus))
    }

    /// Compute (and optionally apply via clean quiesced reboot) headroom-aware right-sizing for
    /// `vm_name` bounded across all healthy same-arch eligible failover peers.
    pub(crate) async fn vm_sizing_compute_and_apply(
        &self,
        vm_name: &str,
        apply: bool,
    ) -> FabricResult<ComputedVmSizing> {
        let local_meta = self.local_meta();
        let local_sample = HostHeadroomSample {
            node_name: local_meta.node_name.clone(),
            arch: local_meta.arch.clone(),
            cpu_cores: local_meta.cpu_cores.unwrap_or(2),
            mem_total_bytes: local_meta.mem_total_bytes.unwrap_or(8 << 30),
            mem_free_bytes: local_meta.mem_free_bytes.unwrap_or(4 << 30),
            psi_mem_bp: local_meta.psi_mem_some_avg10_bp.unwrap_or(0),
            is_local: true,
        };
        let peer_samples = self.member_samples().await;

        let committed_swap_bytes = self.committed_swap_bytes();
        let mut sizing = compute_headroom_sizing(
            vm_name,
            &local_sample,
            &peer_samples,
            &SizingPolicy::default(),
            committed_swap_bytes,
        );

        if !apply {
            return Ok(sizing);
        }
        // Before anything changes, because the microVM may have to stop to get its new size.
        if let Some(vm) =
            self.vms.lock().await.values().find(|v| v.info.vm_name.as_deref() == Some(vm_name))
        {
            let has = demand(vm.info.vcpus, vm.info.memory_bytes);
            vm.room.resize(larger(has, demand(sizing.vcpus, sizing.memory_bytes)))?;
            vm.room.resize(has)?;
        }

        let mut records = self.load_persistent_vm_records();
        let Some(rec_idx) = records.iter().position(|r| r.vm_name == vm_name) else {
            return Err(FabricError::NotFound(format!(
                "no persistent VM record named '{vm_name}' on {}",
                self.identity.node_name
            )));
        };
        let mut rec = records[rec_idx].clone();
        let old_vcpus = rec.vcpus;
        let old_mem = rec.memory_bytes;
        let old_cmdline = rec.cmdline.clone();
        rec.vcpus = sizing.vcpus;
        rec.memory_bytes = sizing.memory_bytes;
        rec.cmdline = set_cmdline_swap_mb(&rec.cmdline, sizing.swap_ceiling_bytes);
        records[rec_idx] = rec.clone();
        self.save_persistent_vm_records(&records)?;

        let running_id = self
            .vms
            .lock()
            .await
            .values()
            .find(|v| v.info.vm_name.as_deref() == Some(vm_name))
            .map(|v| v.info.vm_id_hex.clone());

        if let Some(vid) = running_id {
            let is_core_vmm = self
                .vms
                .lock()
                .await
                .get(&vid)
                .is_some_and(|v| v.live_core_vmm_sock.is_some());
            if old_cmdline == rec.cmdline && is_core_vmm {
                if old_vcpus != sizing.vcpus || old_mem != sizing.memory_bytes {
                    if self
                        .vm_resize_live(vm_name, sizing.vcpus, sizing.memory_bytes)
                        .await
                        .is_ok()
                    {
                        sizing.applied = true;
                        return Ok(sizing);
                    }
                } else {
                    sizing.applied = true;
                    return Ok(sizing);
                }
            }
            if old_vcpus != sizing.vcpus
                || old_mem != sizing.memory_bytes
                || old_cmdline != rec.cmdline
            {
                // The microVM starts again from the disk of this host, so only its copies on peers are behind.
                if let Err(e) = self.flush_and_sync_parent_rootfs(&vid, vm_name).await {
                    eprintln!("fabricd: flush '{vm_name}' before its restart: {e}");
                }
                let _ = self.stop_local_vm_internal(&vid, false).await;
                let new_info = self.start_persistent_vm(rec).await?;
                for _ in 0..80 {
                    if self.vm_ping_local(&new_info.vm_id_hex).await.is_ok() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
        sizing.applied = true;
        Ok(sizing)
    }

    /// Resize a running `core.vmm` VM's guest RAM (`virtio-mem`) and the vCPUs that it uses live without rebooting (`M22-3`).
    pub(crate) async fn vm_resize_live(
        &self,
        vm_name: &str,
        target_vcpus: u32,
        target_memory_bytes: u64,
    ) -> FabricResult<DaemonVmInfo> {
        let target_vcpus = target_vcpus.max(1);
        let align = crate::sizing::VIRTIO_MEM_ALIGN_BYTES;
        let target_mem = ((target_memory_bytes / align) * align).max(512 * 1024 * 1024);

        let vid = {
            let guard = self.vms.lock().await;
            let Some(v) = guard
                .values()
                .find(|v| v.info.vm_name.as_deref() == Some(vm_name))
            else {
                return Err(FabricError::NotFound(format!(
                    "vm '{vm_name}' not running on {}",
                    self.identity.node_name
                )));
            };
            let before = demand(v.info.vcpus, v.info.memory_bytes);
            v.room.resize(larger(before, demand(target_vcpus, target_mem)))?;
            v.info.vm_id_hex.clone()
        };
        let resized = self.resize_core_vmm(vm_name, target_vcpus, target_mem).await;
        if let Some(v) = self.vms.lock().await.get(&vid) {
            v.room.resize(demand(v.info.vcpus, v.info.memory_bytes))?;
        }
        resized
    }

    /// Give the microVM `vm_name`, which has the room for it, its new size. When this fails, the record of the microVM has what changed before.
    async fn resize_core_vmm(
        &self,
        vm_name: &str,
        target_vcpus: u32,
        target_mem: u64,
    ) -> FabricResult<DaemonVmInfo> {
        let (vid, api_sock, unmodified, shares_time) = {
            let guard = self.vms.lock().await;
            let Some(v) = guard
                .values()
                .find(|v| v.info.vm_name.as_deref() == Some(vm_name))
            else {
                return Err(FabricError::NotFound(format!(
                    "vm '{vm_name}' not running on {}",
                    self.identity.node_name
                )));
            };
            let Some(ref sock) = v.live_core_vmm_sock else {
                return Err(FabricError::Unsupported(format!(
                    "vm '{vm_name}' does not run on core.vmm; live resize unavailable"
                )));
            };
            (
                v.info.vm_id_hex.clone(),
                sock.clone(),
                v.info.unmodified.unwrap_or(false),
                v.guest_origin.as_ref().is_some_and(|origin| origin.elasticity == VcpuElasticityMode::OriginMaxVcpusCpuset),
            )
        };
        let vcpus = vcpus_of(&api_sock)?;
        if target_vcpus > vcpus {
            return Err(FabricError::InvalidState(format!("vm '{vm_name}' has {vcpus} vCPUs, and is to use {target_vcpus}")));
        }

        match call_worker(
            &api_sock,
            &CoreVmmWorkerReq::ResizeMemory {
                target_memory_bytes: target_mem,
            },
        )? {
            CoreVmmWorkerResp::Ack => {}
            CoreVmmWorkerResp::Error(m) => return Err(FabricError::Transport(m)),
            other => {
                return Err(FabricError::InvalidState(format!(
                    "unexpected ResizeMemory resp: {other:?}"
                )));
            }
        }
        self.record_size(&vid, |_, memory_bytes| *memory_bytes = target_mem).await?;

        #[cfg(unix)]
        if !unmodified {
            let count = target_vcpus;
            let request = if shares_time {
                GuestAgentReq::SetActiveVcpus { count }
            } else {
                GuestAgentReq::SetOnlineVcpus { count }
            };
            // The host gives before the guest uses more, and takes only once the guest uses less, so that a vCPU with work never waits for one without.
            let grows = {
                let guard = self.vms.lock().await;
                guard.get(&vid).is_some_and(|v| target_vcpus > v.info.vcpus)
            };
            if shares_time && grows {
                self.core_vmm_driver.set_active_vcpus(&vid, &api_sock, count).await?;
            }
            match self.send_guest_agent_rpc(&vid, &request).await? {
                GuestAgentResp::Ack => {}
                GuestAgentResp::Error { message } => {
                    return Err(FabricError::Transport(format!("{request:?} failed: {message}")));
                }
                other => {
                    return Err(FabricError::Transport(format!("unexpected answer to {request:?}: {other:?}")));
                }
            }
            if shares_time && !grows {
                self.core_vmm_driver.set_active_vcpus(&vid, &api_sock, count).await?;
            }
        }
        #[cfg(not(unix))]
        let _ = (unmodified, shares_time);

        self.record_size(&vid, |vcpus, _| *vcpus = target_vcpus).await
    }

    /// Have `change` set the vCPUs and the bytes of memory in the record of a microVM of this host, and in the one that it starts again from.
    async fn record_size(&self, vm_id_hex: &str, change: impl Fn(&mut u32, &mut u64)) -> FabricResult<DaemonVmInfo> {
        let updated = {
            let mut guard = self.vms.lock().await;
            let v = guard
                .get_mut(vm_id_hex)
                .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} disappeared")))?;
            change(&mut v.info.vcpus, &mut v.info.memory_bytes);
            v.info.clone()
        };
        let mut records = self.load_persistent_vm_records();
        if let Some(rec) = records.iter_mut().find(|r| Some(&r.vm_name) == updated.vm_name.as_ref()) {
            change(&mut rec.vcpus, &mut rec.memory_bytes);
            self.save_persistent_vm_records(&records)?;
        }
        Ok(updated)
    }
}

/// Match a requested native GPU backend (`cuda`, `metal`, etc.) against reported host GPUs.
pub(crate) fn host_matches_gpu_backend(gpus: &[String], backend: &str) -> bool {
    let want = backend.to_ascii_lowercase();
    gpus.iter().any(|g| {
        let gl = g.to_ascii_lowercase();
        if want == "cuda" {
            gl.contains("nvidia") || gl.contains("cuda")
        } else if want == "metal" {
            gl.contains("apple") || gl.contains("metal")
        } else {
            gl.contains(&want)
        }
    })
}

/// How many vCPUs the running VM of this worker has, those that it does not use included.
fn vcpus_of(api_sock: &Path) -> FabricResult<u32> {
    FabricDaemon::running_core_vmm_profile(api_sock)?
        .guest_cpu
        .map(|guest| guest.vcpus)
        .ok_or_else(|| FabricError::InvalidState("the worker runs no VM".into()))
}

impl FabricDaemon {
    /// Evaluate guest PSI / memory pressure for persistent `core.vmm` VMs and live-resize
    /// or auto-migrate to a larger peer after hysteresis + cooldown (`M22-3`).
    pub(crate) async fn reconcile_elastic_scaling_once(&self) {
        if std::env::var("FABRIC_AUTO_ELASTIC_SCALE")
            .is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
        {
            return;
        }
        let targets: Vec<(DaemonVmInfo, String, PathBuf, Option<GuestOrigin>)> = self
            .vms
            .lock()
            .await
            .values()
            .filter(|v| {
                v.live_core_vmm_sock.is_some()
                    && v.info.persistent == Some(true)
                    && !v.info.unmodified.unwrap_or(false)
            })
            .filter_map(|v| {
                Some((v.info.clone(), v.info.vm_name.clone()?, v.live_core_vmm_sock.clone()?, v.guest_origin.clone()))
            })
            .collect();
        if targets.is_empty() {
            return;
        }

        let local_meta = self.local_meta();
        let local_sample = HostHeadroomSample {
            node_name: local_meta.node_name.clone(),
            arch: local_meta.arch.clone(),
            cpu_cores: local_meta.cpu_cores.unwrap_or(2),
            mem_total_bytes: local_meta.mem_total_bytes.unwrap_or(8 << 30),
            mem_free_bytes: local_meta.mem_free_bytes.unwrap_or(4 << 30),
            psi_mem_bp: local_meta.psi_mem_some_avg10_bp.unwrap_or(0),
            is_local: true,
        };
        let policy = SizingPolicy::default();
        let (local_budget_vcpus, local_budget_mem) =
            crate::sizing::compute_active_host_budget(&local_sample, &policy);

        for (info, vm_name, api_sock, origin) in targets {
            let DaemonVmInfo { vm_id_hex, vcpus: cur_vcpus, memory_bytes: cur_mem, .. } = info;
            if self.is_vm_migrating(&vm_name) {
                continue;
            }
            // The microVM may keep what it has, and take what the owner of this host leaves.
            let left = self.local_room();
            let vcpus = match vcpus_of(&api_sock) {
                Ok(vcpus) => vcpus,
                Err(e) => {
                    eprintln!("fabricd: cannot tell how many vCPUs '{vm_name}' has: {e}");
                    continue;
                }
            };
            let local_budget_vcpus = local_budget_vcpus.min(cur_vcpus.saturating_add(whole_vcpus(left))).min(vcpus);
            let local_budget_mem = local_budget_mem.min(cur_mem.saturating_add(left.mem_bytes));
            #[cfg(unix)]
            let telem = tokio::time::timeout(
                Duration::from_secs(2),
                self.send_guest_agent_rpc(&vm_id_hex, &GuestAgentReq::Telemetry),
            )
            .await;
            #[cfg(unix)]
            let Ok(Ok(GuestAgentResp::Telemetry {
                mem_total_bytes,
                mem_available_bytes,
                psi_cpu_bp,
                psi_mem_bp,
                ..
            })) = telem
            else {
                continue;
            };
            #[cfg(not(unix))]
            let (mem_total_bytes, mem_available_bytes, psi_cpu_bp, psi_mem_bp) =
                (cur_mem, cur_mem, 0u32, 0u32);

            let best_peer = self.best_bigger_member(cur_vcpus, cur_mem, origin.as_ref()).await;

            let cooldown_active = self
                .elastic_last_migrate
                .lock()
                .await
                .get(&vm_name)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(120));

            let action = {
                let mut ticks_map = self.elastic_pressure_ticks.lock().await;
                let ticks = ticks_map.entry(vm_name.clone()).or_insert(0);
                crate::sizing::evaluate_elastic_scaling(
                    cur_vcpus,
                    cur_mem,
                    local_budget_vcpus,
                    local_budget_mem,
                    psi_cpu_bp,
                    psi_mem_bp,
                    mem_available_bytes,
                    mem_total_bytes,
                    ticks,
                    3,
                    cooldown_active,
                    best_peer
                        .as_ref()
                        .map(|(p, bv, bm)| (p.meta.node_name.as_str(), *bv, *bm)),
                )
            };

            match action {
                crate::sizing::ElasticScaleAction::None => {}
                crate::sizing::ElasticScaleAction::GrowLocal {
                    vcpus,
                    memory_bytes,
                }
                | crate::sizing::ElasticScaleAction::ShrinkLocal {
                    vcpus,
                    memory_bytes,
                } => {
                    if let Err(e) = self.vm_resize_live(&vm_name, vcpus, memory_bytes).await {
                        eprintln!("fabricd: elastic live resize for '{vm_name}' deferred: {e}");
                    }
                }
                crate::sizing::ElasticScaleAction::AutoMigrate {
                    target_node, ..
                } => {
                    if let Some((ref peer, _, _)) = best_peer {
                        if peer.meta.node_name == target_node {
                            self.elastic_last_migrate
                                .lock()
                                .await
                                .insert(vm_name.clone(), std::time::Instant::now());
                            if let Err(e) =
                                self.vm_migrate_live_core_vmm(&vm_id_hex, peer).await
                            {
                                eprintln!(
                                    "fabricd: elastic auto-migrate '{vm_name}' -> '{target_node}' deferred: {e}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Run `command` at the same time on every node named in `nodes`, or on all of them if it is empty or `all`.
    ///
    /// With process state it runs in a warm microVM with the root filesystem of `vm_id_hex`, as an offloaded command does, and not at all on a node without one. Without process state it runs in the process sandbox of each host.
    ///
    /// Fails with `Unsupported` before any node starts it if that root filesystem cannot be shared, and with `NotFound` if a name is that of no node.
    pub(crate) async fn exec_pool(
        &self,
        nodes: Vec<String>,
        command: VmCommand,
        sync_workspace: bool,
        timeout_secs: u64,
        vm_id_hex: Option<&str>,
    ) -> FabricResult<PoolOutcome> {
        if command.argv.is_empty() {
            return Err(FabricError::InvalidState(
                "pool exec requires a non-empty command".into(),
            ));
        }
        let pool = self.worker_pool().await?;
        let targets: Vec<PoolNode> = pool.select(&nodes)?.into_iter().cloned().collect();
        let workspace_manifest = match vm_id_hex {
            Some(id) if sync_workspace => Some(self.pack_workspace_to_share(id).await?),
            _ => None,
        };
        let source = match vm_id_hex {
            Some(id) if command.process.is_some() => self.offload_source(id).await?,
            _ => OffloadSource::default(),
        };
        let request = ExecRunPayload {
            command: command.argv,
            timeout_secs,
            workspace_manifest,
            source_vm_name: source.vm_name,
            rootfs_digest: source.rootfs.map(|(digest, _)| digest),
            rootfs_epoch: source.rootfs.map(|(_, epoch)| epoch),
            env: None,
            cwd: Some("/workspace".to_string()),
            gpu_native: None,
            exec_id: None,
            process: command.process,
            stdin: None,
            attestation: None,
        };

        // `WorkerPool::exec` is not for this: it makes a result of a node that refused, and its caller could then not run the command there itself.
        let mut running = tokio::task::JoinSet::new();
        for node in targets {
            let daemon = self.clone();
            let request = request.clone();
            running.spawn(async move {
                let outcome = daemon.run_on_node(node.host_id, &request).await;
                (node.info.node_name, outcome)
            });
        }
        let mut outcome = PoolOutcome::default();
        while let Some(joined) = running.join_next().await {
            let (node_name, ran) =
                joined.map_err(|e| FabricError::InvalidState(format!("pool command: {e}")))?;
            match ran {
                Ok(ran) => outcome.results.push(PoolExecNodeResult {
                    node_name: ran.executed_on_node,
                    exit_code: ran.exit_code,
                    stdout: ran.stdout,
                    stderr: ran.stderr,
                }),
                Err(FabricError::Unsupported(message)) => {
                    outcome.not_started.push(PoolNodeRefusal { node_name, message });
                }
                Err(e) => outcome.results.push(failed_node(node_name, e.to_string())),
            }
        }
        outcome.results.sort_by(|a, b| a.node_name.cmp(&b.node_name));
        outcome.not_started.sort_by(|a, b| a.node_name.cmp(&b.node_name));
        Ok(outcome)
    }
}

/// What the nodes made of a pool command.
#[derive(Debug, Default)]
pub(crate) struct PoolOutcome {
    pub(crate) results: Vec<PoolExecNodeResult>,
    /// Nodes that cannot run the command as asked and did not start it.
    pub(crate) not_started: Vec<PoolNodeRefusal>,
}

impl PoolOutcome {
    /// One result for each node, for a caller that does not tell a refusal from a failure.
    pub(crate) fn into_results(self) -> Vec<PoolExecNodeResult> {
        let refused = self.not_started.into_iter().map(|node| failed_node(node.node_name, node.message));
        let mut results = self.results;
        results.extend(refused);
        results.sort_by(|a, b| a.node_name.cmp(&b.node_name));
        results
    }
}

fn failed_node(node_name: String, message: String) -> PoolExecNodeResult {
    PoolExecNodeResult {
        node_name,
        exit_code: NO_RESULT,
        stdout: Vec::new(),
        stderr: message.into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::WorkspaceFileEntry;
    #[cfg(unix)]
    use crate::daemon::{DaemonConfig, guest_agent_limit, read_framed_bytes, tests::{enrolled_pair_on, track_fake_vm}};
    #[cfg(unix)]
    use crate::daemon_m21::tests::{SILICON, host_profile, origin_on};
    #[cfg(unix)]
    use crate::membership::tests::{OTHER_FABRIC, peer_like};
    #[cfg(unix)]
    use crate::workspace::LocalHostCapabilities;
    #[cfg(unix)]
    use fabric_schema::runtime::AttestationProfile;
    #[cfg(unix)]
    use fabric_vmm::core_vmm::requests::{receive_request, write_frame};

    #[test]
    fn set_cmdline_swap_mb_allows_128_gib() {
        let out = set_cmdline_swap_mb("console=ttyAMA0 fabric.swap_mb=2048", 128 * 1024 * 1024 * 1024);
        assert!(out.contains("fabric.swap_mb=131072"), "got {out}");
        assert!(!out.contains("fabric.swap_mb=2048"));
        let clamped = set_cmdline_swap_mb("quiet", 512 * 1024 * 1024 * 1024);
        assert!(clamped.contains("fabric.swap_mb=131072"), "got {clamped}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_microvm_is_sized_for_and_moved_to_hosts_of_its_fabric_only() {
        const GIB: u64 = 1 << 30;

        let tmp = tempfile::tempdir().unwrap();
        let host_caps = || LocalHostCapabilities {
            core_vmm_profile: Some(host_profile("linux", 4096, 1_000_000_000)),
            ..LocalHostCapabilities::probe()
        };
        let [a, _b] = &enrolled_pair_on(tmp.path(), [host_caps(), host_caps()]).await;
        let mut like = a.resolve_target_peer("b").await.unwrap();
        like.meta.runtimes = Some(vec!["core.vmm".into()]);
        (like.meta.guests, like.meta.psi_mem_some_avg10_bp) = (None, Some(0));
        a.peers.lock().await.clear();
        let hosts = [("member", 8, a.identity().fabric_id, 32), ("stranger", 7, OTHER_FABRIC, 64)];
        for (name, number, fabric, gib) in hosts {
            let mut host = peer_like(&like, name, number, fabric);
            host.meta.cpu_cores = Some(8);
            (host.meta.mem_total_bytes, host.meta.mem_free_bytes) = (Some(gib * GIB), Some(gib * GIB));
            a.add_peer(host).await;
        }

        let sizing = a.vm_sizing_compute_and_apply("app", false).await.unwrap();
        assert_eq!(sizing.eligible_failover_peers, ["member"]);
        let origin = origin_on(SILICON, VcpuElasticityMode::Fixed);
        let best = a.best_bigger_member(1, GIB, Some(&origin)).await;
        assert_eq!(best.map(|(peer, ..)| peer.meta.node_name).as_deref(), Some("member"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_resize_that_the_guest_does_not_finish_leaves_what_changed_in_the_record() {
        const GIB: u64 = 1 << 30;

        let tmp = tempfile::tempdir().unwrap();
        let [daemon, _peer] = &enrolled_pair_on(tmp.path(), [(); 2].map(|()| LocalHostCapabilities::probe())).await;
        // Nobody listens where the agent of the guest would.
        let vm = track_fake_vm(daemon, [1; 16], Some("app"), tmp.path().join("agent.sock")).await;
        let worker = tmp.path().join("worker.sock");
        let listener = std::os::unix::net::UnixListener::bind(&worker).unwrap();
        let served = std::thread::spawn(move || {
            [(); 2].map(|()| {
                let (mut stream, _) = listener.accept().unwrap();
                let (asked, _) = receive_request(&mut stream).unwrap();
                let answer = match asked {
                    CoreVmmWorkerReq::HostProfile => {
                        CoreVmmWorkerResp::HostProfile(Box::new(host_profile("linux", 4096, 1_000_000_000)))
                    }
                    _ => CoreVmmWorkerResp::Ack,
                };
                write_frame(&mut stream, &answer).unwrap();
                asked
            })
        });
        let before = {
            let mut vms = daemon.vms.lock().await;
            let running = vms.get_mut(&vm).unwrap();
            running.live_core_vmm_sock = Some(worker);
            // Tells the vCPUs of the record from those that the resize asks for.
            running.info.vcpus = 2;
            running.info.clone()
        };

        daemon.vm_resize_live("app", 1, GIB).await.unwrap_err();
        let [_, resized] = served.join().unwrap();
        assert!(matches!(resized, CoreVmmWorkerReq::ResizeMemory { target_memory_bytes: GIB }), "{resized:?}");
        let after = daemon.vms.lock().await.get(&vm).unwrap().info.clone();
        assert_eq!((after.vcpus, after.memory_bytes), (before.vcpus, GIB));
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_running_guest_has_as_long_to_take_a_connection_as_to_boot_and_a_ping_does_not_wait_for_it() {
        let tmp = tempfile::tempdir().unwrap();
        let vsock = tmp.path().join("guest.sock");
        let listener = tokio::net::UnixListener::bind(&vsock).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::time::sleep(guest_agent_limit() / 2).await;
                let mut connect = [0; b"CONNECT 5000\n".len()];
                stream.read_exact(&mut connect).await.unwrap();
                // The other end of a ping is gone by now.
                if stream.write_all(b"OK 1\n").await.is_ok() && read_framed_bytes(&mut stream).await.is_ok() {
                    write_framed_bytes(&mut stream, &minicbor::to_vec(&GuestAgentResp::Ack).unwrap()).await.unwrap();
                }
            }
        });
        FabricDaemon::ask_agent_at(&vsock, &GuestAgentReq::Ping).await.unwrap_err();
        let answer = FabricDaemon::ask_agent_at(&vsock, &GuestAgentReq::FsQuiesce).await.unwrap();
        assert!(matches!(answer, GuestAgentResp::Ack), "{answer:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_native_gpu_command_has_no_shims_and_its_workspace_is_synced() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            node_name: "gpu-test".into(),
            state_dir: tmp.path().join("state"),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: tmp.path().join("fabricd.sock"),
            bootstrap_peers: Vec::new(),
        };
        let host_caps = LocalHostCapabilities {
            gpus: vec!["NVIDIA".into()],
            ..LocalHostCapabilities::probe()
        };
        let warm_vms = Arc::new(crate::warm_vms::WithHostKernel);
        let daemon =
            FabricDaemon::start_on_host(cfg, None, Vec::new(), host_caps, warm_vms).await.unwrap();
        let data = b"hello-gpu".to_vec();
        let digest = daemon.cas.put_chunk(&data).await.unwrap();
        let manifest = WorkspaceBundleManifest {
            workspace_id: Some("ws-gpu".into()),
            root_digest: digest,
            files: vec![WorkspaceFileEntry {
                rel_path: "in.txt".into(),
                mode: 0o644,
                digest,
                size_bytes: data.len() as u64,
                owner: None,
            }],
            dirs: None,
            owner: None,
        };
        let req = ExecRunPayload {
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf '%s|%s' \"${LD_PRELOAD-unset}\" \"${LD_LIBRARY_PATH-unset}\" && cat in.txt > out.txt".into(),
            ],
            timeout_secs: 15,
            workspace_manifest: Some(manifest),
            source_vm_name: None,
            rootfs_digest: None,
            rootfs_epoch: None,
            env: Some(vec![
                ("LD_PRELOAD".into(), "/run/fabric/lib/libfabric_remexec.so".into()),
                ("LD_LIBRARY_PATH".into(), "/run/fabric/lib:/opt/cuda/lib64".into()),
            ]),
            cwd: Some("/workspace".into()),
            gpu_native: Some("cuda".into()),
            exec_id: None,
            process: None,
            stdin: None,
            attestation: Some(AttestationProfile::SignedArtifactOnly),
        };
        let out = daemon.run_exec_on_host(&req).await.unwrap();
        assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "unset|/opt/cuda/lib64");
        let updated = out.updated_workspace.expect("out.txt should sync back");
        assert!(updated.files.iter().any(|f| f.rel_path == "out.txt"));

        let sub_data = b"nested-gpu".to_vec();
        let sub_digest = daemon.cas.put_chunk(&sub_data).await.unwrap();
        let sub_manifest = WorkspaceBundleManifest {
            workspace_id: Some("ws-gpu-sub".into()),
            root_digest: sub_digest,
            files: vec![WorkspaceFileEntry {
                rel_path: "sub/in.txt".into(),
                mode: 0o644,
                digest: sub_digest,
                size_bytes: sub_data.len() as u64,
                owner: None,
            }],
            dirs: None,
            owner: None,
        };
        let sub_req = ExecRunPayload {
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "cat in.txt > sub_out.txt".into(),
            ],
            timeout_secs: 15,
            workspace_manifest: Some(sub_manifest),
            source_vm_name: None,
            rootfs_digest: None,
            rootfs_epoch: None,
            env: None,
            cwd: Some("/workspace/sub".into()),
            gpu_native: Some("cuda".into()),
            exec_id: None,
            process: None,
            stdin: None,
            attestation: Some(AttestationProfile::SignedArtifactOnly),
        };
        let sub_out = daemon.run_exec_on_host(&sub_req).await.unwrap();
        assert_eq!(
            sub_out.exit_code,
            0,
            "stderr={}",
            String::from_utf8_lossy(&sub_out.stderr)
        );
        let sub_updated = sub_out.updated_workspace.expect("sub/sub_out.txt should sync back");
        assert!(sub_updated.files.iter().any(|f| f.rel_path == "sub/sub_out.txt"));
        daemon.shutdown();
    }

    /// Share the directory `dir` at `at` through the FUSE server of the core VMM, with the options that Linux has for every virtio-fs: the kernel checks modes against the owners that the server reports.
    #[cfg(target_os = "linux")]
    struct SharedDir<'a>(&'a Path);

    #[cfg(target_os = "linux")]
    impl<'a> SharedDir<'a> {
        fn mount(dir: &Path, at: &'a Path) -> Self {
            use rustix::mount::{MountFlags, mount};
            use std::io::{Read, Write};
            use std::os::fd::AsRawFd;

            let mut fuse = fs::File::options().read(true).write(true).open("/dev/fuse").unwrap();
            let options = format!(
                "fd={},rootmode=40000,user_id=0,group_id=0,default_permissions,allow_other",
                fuse.as_raw_fd()
            );
            let options = std::ffi::CString::new(options).unwrap();
            mount("workspace", at, "fuse", MountFlags::empty(), options.as_c_str()).unwrap();
            let dir = fabric_vmm::core_vmm::host_tree::HostTree::open(dir, false).unwrap();
            let mut server = fabric_vmm::core_vmm::virtio::VirtioFsDevice::new("workspace", dir);
            std::thread::spawn(move || {
                // Holds the largest request, a write with its headers.
                let mut request = vec![0u8; 1 << 20];
                // Fails once the directory is no longer mounted.
                while let Ok(len) = fuse.read(&mut request) {
                    if let Some(reply) = server.handle_fuse(&request[..len]) {
                        // Fails if the caller was interrupted meanwhile.
                        let _ = fuse.write(&reply);
                    }
                }
            });
            Self(at)
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for SharedDir<'_> {
        fn drop(&mut self) {
            let _ = rustix::mount::unmount(self.0, rustix::mount::UnmountFlags::DETACH);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs root, to mount the workspace and to run commands as other users"]
    async fn a_user_without_privileges_reads_and_writes_the_workspace_that_a_peer_sent() {
        use crate::daemon::tests::{enrolled_pair, track_fake_vm};
        use fabric_schema::exec::ProcessAttributes;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;

        const WARM: &str = "warm";
        const USER: GuestOwner = GuestOwner { uid: 1000, gid: 1001 };
        const OTHER: GuestOwner = GuestOwner { uid: 2000, gid: 2001 };
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (on_a, on_b, mounted) =
            (tmp.path().join("ws-a"), b.warm_workspace(WARM), tmp.path().join("mounted"));
        for dir in [&on_a, &on_b, &mounted, &on_a.join("sub")] {
            fs::create_dir_all(dir).unwrap();
        }
        let owner_on_a = |rel: &str| OwnerStore::Recorded.get(&on_a.join(rel)).unwrap();
        for (rel, mode, owner) in [
            ("mine", 0o600, Some(USER)),
            ("theirs", 0o600, Some(OTHER)),
            ("nobodys", 0o600, None),
            ("sub/mine", 0o400, Some(USER)),
        ] {
            let path = on_a.join(rel);
            fs::write(&path, "one\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            if let Some(owner) = owner {
                OwnerStore::Recorded.set(&path, owner).unwrap();
            }
        }
        fs::set_permissions(on_a.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
        OwnerStore::Recorded.set(&on_a.join("sub"), USER).unwrap();
        fs::set_permissions(&on_a, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&on_b, fs::Permissions::from_mode(0o755)).unwrap();

        let mut vm_ids = Vec::new();
        for (daemon, dir) in [(a, &on_a), (b, &on_b)] {
            let id = track_fake_vm(daemon, [7; 16], None, tmp.path().join("unused.sock")).await;
            daemon.vms.lock().await.get_mut(&id).unwrap().workspace_dir = Some(dir.clone());
            vm_ids.push(id);
        }
        let sent = a.pack_local_workspace(&vm_ids[0]).await.unwrap();
        let process = ProcessAttributes { uid: USER.uid, gid: USER.gid, ..Default::default() };
        let spec = crate::offload::spec_of(Vec::new(), Vec::new(), None, Some(&process));
        let lent = b.lend_workspace_to_warm_vm(WARM, Some(&sent), &spec).await.unwrap();

        let shared = SharedDir::mount(&on_b, &mounted);
        let run = |user: GuestOwner, script: &str| {
            let out = std::process::Command::new("/bin/sh")
                .args(["-euc", script])
                .current_dir("/")
                .env("W", &mounted)
                .uid(user.uid)
                .gid(user.gid)
                .output()
                .unwrap();
            let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            (out.status.success(), text(&out.stdout), text(&out.stderr))
        };
        let (ok, read, errors) = run(
            USER,
            r#"cat "$W/mine" "$W/sub/mine" "$W/nobodys"
            echo two >> "$W/mine"
            echo new > "$W/new"
            echo new > "$W/sub/new"
            mkdir "$W/made"
            chmod 640 "$W/new""#,
        );
        assert!(ok, "{errors}");
        assert_eq!(read, "one\none\none\n");
        for denied in ["cat \"$W/theirs\"", "echo x >> \"$W/theirs\""] {
            let (ok, read, errors) = run(USER, denied);
            assert!(!ok && read.is_empty() && errors.contains("ermission denied"), "{denied}: {errors}");
        }
        for denied in ["cat \"$W/mine\"", "cat \"$W/new\"", "ls \"$W/sub\"", "echo x > \"$W/by-other\""] {
            let (ok, read, errors) = run(OTHER, denied);
            assert!(!ok && read.is_empty() && errors.contains("ermission denied"), "{denied}: {errors}");
        }
        assert_eq!(run(OTHER, "cat \"$W/theirs\"").1, "one\n");
        drop(shared);

        let changed = b.changed_workspace(&on_b, None, &lent).await.expect("a change");
        a.hydrate_local_workspace(&vm_ids[0], &changed).await.unwrap();
        assert_eq!(fs::read_to_string(on_a.join("mine")).unwrap(), "one\ntwo\n");
        assert_eq!(
            ["mine", "theirs", "new", "sub", "sub/new", "made", "nobodys", ""].map(owner_on_a),
            [Some(USER), Some(OTHER), Some(USER), Some(USER), Some(USER), Some(USER), None, None]
        );
    }
}
