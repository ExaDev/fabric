//! Milestone M19 daemon methods:
//! - Rootfs-matched warm peer microVMs for `remexec` (`M19-1`)
//! - Dynamic headroom-aware default VM right-sizing bounded across eligible failover peers (`M19-2`)

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp};
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};

use crate::daemon::{
    ExecBinaryOutcome, ExecBinaryPayload, ExecRunPayload, FabricDaemon, RemoteExecOutcome, VmCommand,
    hex_encode, outside_guest,
};
use crate::daemon_m17::SWAP_EXTENT_BYTES;
use crate::offload::{X86_WARM_KEY, warm_vm_name};
use crate::sizing::{ComputedVmSizing, HostHeadroomSample, SizingPolicy, compute_headroom_sizing};
use crate::workspace::{
    WorkspaceBundleManifest, WorkspaceFileEntry, collect_workspace_files,
    compute_workspace_root_digest, validate_safe_rel_path,
};

/// Warm non-persistent peer microVM cloned from a source VM's durable Layer 2 rootfs.
#[derive(Debug, Clone)]
pub(crate) struct WarmPeerVm {
    pub vm_id_hex: String,
    pub workspace_dir: PathBuf,
    pub rootfs_digest: Option<Digest32>,
    pub disk_path: PathBuf,
}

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

fn clone_disk_cow_or_copy(src: &Path, dst: &Path) -> FabricResult<()> {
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
    /// Collapse all warm peer microVMs under host memory/PSI pressure.
    pub(crate) async fn collapse_warm_peer_vms(&self) {
        let entries: Vec<(String, WarmPeerVm)> = {
            let mut map = self.warm_peer_vms.lock().await;
            std::mem::take(&mut *map).into_iter().collect()
        };
        for (_key, warm) in entries {
            let _ = self.stop_local_vm_internal(&warm.vm_id_hex, false).await;
            let _ = fs::remove_file(&warm.disk_path);
        }
    }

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

    async fn ensure_warm_peer_vm(
        &self,
        key: &str,
        disk_src: &Path,
        rootfs_digest: Option<Digest32>,
        _rootfs_epoch: u64,
    ) -> FabricResult<WarmPeerVm> {
        let _boot_guard = self.warm_peer_boot_lock.lock().await;
        if let Some(existing) = self.warm_peer_vms.lock().await.get(key).cloned() {
            let still_running = self.vms.lock().await.contains_key(&existing.vm_id_hex);
            let digest_ok = existing.rootfs_digest == rootfs_digest;
            if still_running && digest_ok {
                return Ok(existing);
            }
            self.warm_peer_vms.lock().await.remove(key);
            let _ = self.stop_local_vm_internal(&existing.vm_id_hex, false).await;
            let _ = fs::remove_file(&existing.disk_path);
        }

        let kernel = self
            .host_caps
            .default_kernel
            .clone()
            .ok_or_else(|| FabricError::NotFound("no local default_kernel for warm peer VM".into()))?;
        let initrd = self
            .host_caps
            .default_initrd
            .clone()
            .ok_or_else(|| FabricError::NotFound("no local default_initrd for warm peer VM".into()))?;
        let warm_name = warm_vm_name(key);
        let warm_disk = self
            .config
            .state_dir
            .join("disks")
            .join(format!("{warm_name}.ext4"));
        let src_owned = disk_src.to_path_buf();
        let dst_owned = warm_disk.clone();
        tokio::task::spawn_blocking(move || clone_disk_cow_or_copy(&src_owned, &dst_owned))
            .await
            .map_err(|e| FabricError::Transport(format!("warm disk clone join: {e}")))??;

        let ws_dir = self
            .config
            .state_dir
            .join("workspaces")
            .join(&warm_name);
        fs::create_dir_all(&ws_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir warm workspace: {e}")))?;

        let warm_vcpus = (self.host_caps.cpu_cores / 2).clamp(2, 16);
        let free_mem = crate::workspace::probe_mem_free_bytes();
        let warm_mem = (free_mem / 4).clamp(1024 * 1024 * 1024, 16 * 1024 * 1024 * 1024);
        let info = self
            .vm_boot_interactive(
                kernel,
                Some(initrd),
                "quiet".to_string(),
                warm_vcpus,
                warm_mem,
                None,
                Some(ws_dir.display().to_string()),
                Some(warm_name.clone()),
                false,
                Some(warm_name),
                Some(warm_disk.display().to_string()),
                false,
                false,
                false,
            )
            .await?;

        let mut ready = false;
        for _ in 0..80 {
            if self.vm_ping_local(&info.vm_id_hex).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        if !ready {
            let _ = self.stop_local_vm_internal(&info.vm_id_hex, false).await;
            let _ = fs::remove_file(&warm_disk);
            return Err(FabricError::Transport(format!(
                "warm peer VM '{key}' did not respond to guest ping within 20s"
            )));
        }

        let warm = WarmPeerVm {
            vm_id_hex: info.vm_id_hex,
            workspace_dir: ws_dir,
            rootfs_digest,
            disk_path: warm_disk,
        };
        self.warm_peer_vms
            .lock()
            .await
            .insert(key.to_string(), warm.clone());
        Ok(warm)
    }

    async fn hydrate_dir_recording_hashes(
        &self,
        dir: &Path,
        manifest: &WorkspaceBundleManifest,
    ) -> FabricResult<BTreeMap<String, (u32, [u8; 32])>> {
        let mut orig = BTreeMap::new();
        for entry in &manifest.files {
            let safe_rel = validate_safe_rel_path(&entry.rel_path)?;
            let target = dir.join(safe_rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| FabricError::Transport(format!("mkdir warm ws parent: {e}")))?;
            }
            let data = self.cas_get(entry.digest).await?;
            orig.insert(
                entry.rel_path.clone(),
                (entry.mode & 0o777, *blake3::hash(&data).as_bytes()),
            );
            fs::write(&target, &data)
                .map_err(|e| FabricError::Transport(format!("write warm ws file: {e}")))?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(
                    &target,
                    std::fs::Permissions::from_mode(entry.mode & 0o777),
                );
            }
        }
        Ok(orig)
    }

    async fn diff_dir_to_manifest(
        &self,
        dir: &Path,
        workspace_id: Option<String>,
        orig_hashes: &BTreeMap<String, (u32, [u8; 32])>,
    ) -> Option<WorkspaceBundleManifest> {
        let raw_files = collect_workspace_files(dir).ok()?;
        let mut changed = false;
        for (rel, mode, data) in &raw_files {
            let h = *blake3::hash(data).as_bytes();
            if orig_hashes.get(rel).copied() != Some((*mode & 0o777, h)) {
                changed = true;
                break;
            }
        }
        if !changed {
            return None;
        }
        let mut entries = Vec::with_capacity(raw_files.len());
        for (rel, mode, data) in raw_files {
            let (digest, _, _) = self.cas_put(&data).await.ok()?;
            entries.push(WorkspaceFileEntry {
                rel_path: rel,
                mode,
                digest,
                size_bytes: data.len() as u64,
            });
        }
        let root_digest = compute_workspace_root_digest(&entries);
        Some(WorkspaceBundleManifest {
            workspace_id,
            root_digest,
            files: entries,
        })
    }

    /// Run `command` in a mount namespace of its own in the microVM `vm_id_hex`.
    #[cfg(unix)]
    pub(crate) async fn exec_isolated(
        &self,
        vm_id_hex: &str,
        command: VmCommand,
        rootfs_epoch: u64,
    ) -> FabricResult<GuestAgentResp> {
        let request = command.clone().into_isolated_request(Vec::new(), rootfs_epoch);
        match self.send_guest_agent_rpc(vm_id_hex, &request).await {
            // An older guest agent may have only `Exec`. It would run a command with process state as root, so that one fails instead.
            Err(_) if !command.needs_process_support() => {
                self.send_guest_agent_rpc(vm_id_hex, &command.into_exec_request(Vec::new()))
                    .await
            }
            answer => answer,
        }
    }

    /// Execute a rootfs-matched command inside a warm peer microVM sharing `source_vm_name`'s
    /// durable Layer 2 rootfs (with `CLONE_NEWNS`/optional `overlayfs`+`pivot_root` isolation and
    /// `/workspace` round-trip sync).
    pub(crate) async fn execute_in_rootfs_matched_warm_peer_vm(
        &self,
        req: &ExecRunPayload,
    ) -> FabricResult<RemoteExecOutcome> {
        let Some(ref vm_name) = req.source_vm_name else {
            return self.run_exec_on_host(req).await;
        };
        if self.host_caps.default_kernel.is_none() || self.host_caps.default_initrd.is_none() {
            return self.run_exec_on_host(req).await;
        }

        let local_disk = self
            .config
            .state_dir
            .join("disks")
            .join(format!("{vm_name}.ext4"));
        let _ = self.reconstruct_durable_disk(vm_name).await?;
        if !local_disk.is_file() {
            return self.run_exec_on_host(req).await;
        }

        let epoch = req.rootfs_epoch.unwrap_or(1);
        let warm = self
            .ensure_warm_peer_vm(vm_name, &local_disk, req.rootfs_digest, epoch)
            .await
            .map_err(|e| FabricError::Unsupported(format!("no warm microVM: {e}")))?;

        let orig_hashes = if let Some(ref manifest) = req.workspace_manifest {
            self.hydrate_dir_recording_hashes(&warm.workspace_dir, manifest)
                .await?
        } else {
            BTreeMap::new()
        };

        let cwd = req.cwd.clone().or_else(|| Some("/workspace".to_string()));
        let env = req.env.clone().unwrap_or_default();

        #[cfg(unix)]
        let guest_res = {
            let command = VmCommand {
                argv: req.command.clone(),
                cwd,
                env,
                exec_id: req.exec_id,
                process: req.process.clone(),
                ..Default::default()
            };
            self.exec_isolated(&warm.vm_id_hex, command, epoch).await?
        };
        #[cfg(not(unix))]
        {
            let _ = (warm, cwd, env);
            self.run_exec_on_host(req).await
        }
        #[cfg(unix)]
        {
            let (exit_code, stdout, stderr) = match guest_res {
                GuestAgentResp::ExecResult {
                    exit_code,
                    stdout,
                    stderr,
                } => (exit_code, stdout, stderr),
                GuestAgentResp::Error { message } => {
                    return Err(FabricError::Transport(format!("warm peer vm exec: {message}")));
                }
                other => {
                    return Err(FabricError::Transport(format!(
                        "unexpected warm peer vm resp: {other:?}"
                    )));
                }
            };

            let updated_workspace = if req.workspace_manifest.is_some() {
                let ws_id = req
                    .workspace_manifest
                    .as_ref()
                    .and_then(|m| m.workspace_id.clone());
                self.diff_dir_to_manifest(&warm.workspace_dir, ws_id, &orig_hashes)
                    .await
            } else {
                None
            };

            Ok(RemoteExecOutcome {
                exit_code,
                stdout,
                stderr,
                executed_on_host_id: self.identity.host_id,
                executed_on_node: self.identity.node_name.clone(),
                updated_workspace,
                executed_in_peer_vm: Some(true),
                rootfs_digest_hex: req.rootfs_digest.map(|d| hex_encode(&d.0)),
            })
        }
    }

    /// Execute a foreign-ISA `x86_64` ELF inside a warm Linux KVM microVM when available,
    /// falling back to `run_local_exec_binary` unless the command has process state or an id.
    pub(crate) async fn execute_in_warm_x86_peer_vm(
        &self,
        req: &ExecBinaryPayload,
    ) -> FabricResult<ExecBinaryOutcome> {
        let ran = match self.warm_x86_peer_vm().await {
            Ok(warm) => self.run_binary_in_warm_vm(req, &warm).await,
            Err(e) => Err(FabricError::Unsupported(format!("no warm x86_64 microVM: {e}"))),
        };
        match ran {
            Err(_) if !req.needs_process_support() => self.run_local_exec_binary(req).await,
            ran => ran,
        }
    }

    async fn warm_x86_peer_vm(&self) -> FabricResult<WarmPeerVm> {
        let can_boot_vm = cfg!(all(target_os = "linux", target_arch = "x86_64"))
            && Path::new("/dev/kvm").exists()
            && self.host_caps.default_kernel.is_some()
            && self.host_caps.default_initrd.is_some();
        let rootfs = self.host_caps.default_rootfs.as_ref().filter(|_| can_boot_vm);
        let rootfs = rootfs.ok_or_else(|| {
            FabricError::NotFound("needs KVM on x86_64, a kernel, an initrd and a rootfs".into())
        })?;
        self.ensure_warm_peer_vm(X86_WARM_KEY, Path::new(rootfs), None, 0)
            .await
    }

    #[cfg(not(unix))]
    pub(crate) async fn run_binary_in_warm_vm(
        &self,
        _req: &ExecBinaryPayload,
        warm: &WarmPeerVm,
    ) -> FabricResult<ExecBinaryOutcome> {
        Err(FabricError::Unsupported(format!(
            "commands in microVM {} require Unix",
            warm.vm_id_hex
        )))
    }

    /// Run the binary of `req` in the microVM `warm`.
    #[cfg(unix)]
    pub(crate) async fn run_binary_in_warm_vm(
        &self,
        req: &ExecBinaryPayload,
        warm: &WarmPeerVm,
    ) -> FabricResult<ExecBinaryOutcome> {
        let orig_hashes = if let Some(ref manifest) = req.workspace_manifest {
            self.hydrate_dir_recording_hashes(&warm.workspace_dir, manifest)
                .await?
        } else {
            BTreeMap::new()
        };
        let bin_name = ".fabric-binfmt-exec";
        let host_bin = warm.workspace_dir.join(bin_name);
        fs::write(&host_bin, &req.binary_bytes)
            .map_err(|e| FabricError::Transport(format!("write warm x86 bin: {e}")))?;
        let _ = fs::set_permissions(&host_bin, std::fs::Permissions::from_mode(0o755));

        let mut argv = vec![format!("/workspace/{bin_name}")];
        argv.extend(req.argv.iter().skip(1).cloned());
        let command = VmCommand {
            argv,
            cwd: Some("/workspace".to_string()),
            env: req.env.clone(),
            exec_id: req.exec_id,
            process: req.process.clone(),
            ..Default::default()
        };
        let res = self
            .send_guest_agent_rpc(
                &warm.vm_id_hex,
                &command.into_isolated_request(req.stdin.clone(), 0),
            )
            .await;
        let _ = fs::remove_file(&host_bin);
        let (exit_code, stdout, stderr) = match res? {
            GuestAgentResp::ExecResult {
                exit_code,
                stdout,
                stderr,
            } => (exit_code, stdout, stderr),
            GuestAgentResp::Error { message } => {
                return Err(FabricError::Transport(format!("warm x86 vm exec: {message}")));
            }
            other => {
                return Err(FabricError::Transport(format!(
                    "unexpected warm x86 vm resp: {other:?}"
                )));
            }
        };
        let ws_id = req
            .workspace_manifest
            .as_ref()
            .and_then(|m| m.workspace_id.clone());
        let updated_workspace = self
            .diff_dir_to_manifest(&warm.workspace_dir, ws_id, &orig_hashes)
            .await;
        Ok(ExecBinaryOutcome {
            exit_code,
            stdout,
            stderr,
            executed_on_node: self.identity.node_name.clone(),
            updated_workspace,
        })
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
        let peers_raw = self.peers.lock().await;
        let peer_samples: Vec<HostHeadroomSample> = peers_raw
            .values()
            .map(|p| HostHeadroomSample {
                node_name: p.meta.node_name.clone(),
                arch: p.meta.arch.clone(),
                cpu_cores: p.meta.cpu_cores.unwrap_or(2),
                mem_total_bytes: p.meta.mem_total_bytes.unwrap_or(8 << 30),
                mem_free_bytes: p.meta.mem_free_bytes.unwrap_or(4 << 30),
                psi_mem_bp: p.meta.psi_mem_some_avg10_bp.unwrap_or(0),
                is_local: false,
            })
            .collect();
        drop(peers_raw);

        let committed_swap_bytes = (self.swap_extents.lock().await.len() as u64)
            .saturating_mul(SWAP_EXTENT_BYTES);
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
                let new_info = self
                    .vm_boot_interactive(
                        rec.kernel_path,
                        rec.initrd_path,
                        rec.cmdline,
                        rec.vcpus,
                        rec.memory_bytes,
                        None,
                        rec.workspace_dir,
                        rec.workspace_id,
                        rec.enable_rosetta,
                        Some(rec.vm_name),
                        rec.rootfs_image,
                        true,
                        rec.unmodified,
                        rec.enable_gpu,
                    )
                    .await?;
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

    /// Resize a running `core.vmm` VM's guest RAM (`virtio-mem`) and online vCPUs (`SetOnlineVcpus`)
    /// live without rebooting (`M22-3`).
    pub(crate) async fn vm_resize_live(
        &self,
        vm_name: &str,
        target_vcpus: u32,
        target_memory_bytes: u64,
    ) -> FabricResult<crate::daemon::DaemonVmInfo> {
        use fabric_vmm::core_vmm::driver::call_worker;
        use fabric_vmm::core_vmm::protocol::{CoreVmmWorkerReq, CoreVmmWorkerResp};

        let target_vcpus = target_vcpus.max(1);
        let align = crate::sizing::VIRTIO_MEM_ALIGN_BYTES;
        let target_mem = ((target_memory_bytes / align) * align).max(512 * 1024 * 1024);

        let (vid, api_sock, unmodified) = {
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
            )
        };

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

        if !unmodified {
            #[cfg(unix)]
            {
                match self
                    .send_guest_agent_rpc(
                        &vid,
                        &GuestAgentReq::SetOnlineVcpus {
                            count: target_vcpus,
                        },
                    )
                    .await
                {
                    Ok(GuestAgentResp::Ack) => {}
                    Ok(GuestAgentResp::Error { message }) => {
                        return Err(FabricError::Transport(format!(
                            "SetOnlineVcpus({target_vcpus}) failed: {message}"
                        )));
                    }
                    Ok(other) => {
                        return Err(FabricError::Transport(format!(
                            "unexpected SetOnlineVcpus resp: {other:?}"
                        )));
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        let updated = {
            let mut guard = self.vms.lock().await;
            let v = guard
                .get_mut(&vid)
                .ok_or_else(|| FabricError::NotFound(format!("vm '{vm_name}' disappeared")))?;
            v.info.vcpus = target_vcpus;
            v.info.memory_bytes = target_mem;
            v.info.clone()
        };

        let mut records = self.load_persistent_vm_records();
        if let Some(rec) = records.iter_mut().find(|r| r.vm_name == vm_name) {
            rec.vcpus = target_vcpus;
            rec.memory_bytes = target_mem;
            let _ = self.save_persistent_vm_records(&records);
        }
        Ok(updated)
    }

    /// Execute a command natively against the host GPU stack (CUDA/cuDNN/cuBLAS/NCCL/Metal),
    /// sandboxing inside `bwrap` on Linux when present and stripping `/run/fabric/lib` + `LD_PRELOAD`
    /// so guest shims never recurse (`M22-4`). Fails with `Unsupported` if the command has process
    /// state or an id, which only a guest agent applies.
    pub(crate) async fn execute_native_gpu_exec(
        &self,
        req: &ExecRunPayload,
    ) -> FabricResult<RemoteExecOutcome> {
        if req.needs_process_support() {
            return Err(outside_guest(&self.identity.node_name));
        }
        if req.command.is_empty() {
            return Err(FabricError::InvalidState(
                "native GPU exec requires a non-empty command".into(),
            ));
        }
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let ws_dir = self
            .config
            .state_dir
            .join("exec-work")
            .join(format!("gpu-{stamp}"));
        fs::create_dir_all(&ws_dir)
            .map_err(|e| FabricError::Transport(format!("mkdir gpu ws: {e}")))?;

        let orig_hashes = if let Some(ref manifest) = req.workspace_manifest {
            self.hydrate_dir_recording_hashes(&ws_dir, manifest).await?
        } else {
            BTreeMap::new()
        };

        let eff_cwd = req
            .cwd
            .as_deref()
            .filter(|c| !c.is_empty())
            .unwrap_or("/workspace");

        let mut filtered_env: BTreeMap<String, String> = std::env::vars().collect();
        if let Some(ref extra) = req.env {
            for (k, v) in extra {
                filtered_env.insert(k.clone(), v.clone());
            }
        }
        filtered_env.remove("LD_PRELOAD");
        filtered_env.remove("FABRIC_GPU_NATIVE");
        if let Some(ld) = filtered_env.get("LD_LIBRARY_PATH").cloned() {
            let cleaned = strip_fabric_lib_from_ld_path(&ld);
            if cleaned.is_empty() {
                filtered_env.remove("LD_LIBRARY_PATH");
            } else {
                filtered_env.insert("LD_LIBRARY_PATH".to_string(), cleaned);
            }
        }

        let use_bwrap = bwrap_usable();
        let mut cmd = if use_bwrap {
            let mut c = tokio::process::Command::new("/usr/bin/bwrap");
            c.args([
                "--ro-bind",
                "/",
                "/",
                "--dev-bind",
                "/dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                "--bind",
            ]);
            c.arg(&ws_dir);
            c.args(["/workspace", "--chdir", eff_cwd, "--"]);
            c.args(&req.command);
            c
        } else {
            let mut c = tokio::process::Command::new(&req.command[0]);
            if req.command.len() > 1 {
                c.args(&req.command[1..]);
            }
            let eff_dir = eff_cwd
                .strip_prefix("/workspace")
                .map(|r| r.trim_start_matches('/'))
                .filter(|r| !r.is_empty() && !r.contains(".."))
                .map(|r| ws_dir.join(r))
                .filter(|p| p.is_dir())
                .unwrap_or_else(|| ws_dir.clone());
            c.current_dir(eff_dir);
            c
        };
        cmd.env_clear();
        for (k, v) in filtered_env {
            cmd.env(k, v);
        }

        let timeout_dur = Duration::from_secs(req.timeout_secs.max(1));
        let out_res = tokio::time::timeout(timeout_dur, cmd.output()).await;
        let output = match out_res {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                let _ = fs::remove_dir_all(&ws_dir);
                return Err(FabricError::Transport(format!("native GPU exec failed: {e}")));
            }
            Err(_) => {
                let _ = fs::remove_dir_all(&ws_dir);
                return Err(FabricError::Transport(format!(
                    "native GPU exec timed out after {}s",
                    timeout_dur.as_secs()
                )));
            }
        };

        let updated_workspace = if req.workspace_manifest.is_some() {
            let ws_id = req
                .workspace_manifest
                .as_ref()
                .and_then(|m| m.workspace_id.clone());
            self.diff_dir_to_manifest(&ws_dir, ws_id, &orig_hashes).await
        } else {
            None
        };
        let _ = fs::remove_dir_all(&ws_dir);

        Ok(RemoteExecOutcome {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: output.stdout,
            stderr: output.stderr,
            executed_on_host_id: self.identity.host_id,
            executed_on_node: self.identity.node_name.clone(),
            updated_workspace,
            executed_in_peer_vm: Some(false),
            rootfs_digest_hex: None,
        })
    }
}

fn bwrap_usable() -> bool {
    if !cfg!(target_os = "linux")
        || !Path::new("/usr/bin/bwrap").is_file()
        || !Path::new("/workspace").is_dir()
    {
        return false;
    }
    static USABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *USABLE.get_or_init(|| {
        std::process::Command::new("/usr/bin/bwrap")
            .args(["--ro-bind", "/", "/", "/bin/true"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Remove any `/run/fabric/lib` entries from `LD_LIBRARY_PATH` so native GPU execution uses
/// real host driver/runtime libraries instead of guest forwarding shims.
pub fn strip_fabric_lib_from_ld_path(raw: &str) -> String {
    raw.split(':')
        .filter(|entry| !entry.is_empty() && !entry.contains("/run/fabric/lib"))
        .collect::<Vec<_>>()
        .join(":")
}

/// RAII counter tracking concurrent outbound `PeerFrameOp::ExecRun` offloads per peer.
pub(crate) struct InflightOffloadGuard {
    map: std::sync::Arc<std::sync::Mutex<BTreeMap<fabric_schema::identity::HostId, u32>>>,
    host_id: fabric_schema::identity::HostId,
}

impl InflightOffloadGuard {
    pub(crate) fn acquire(
        map: std::sync::Arc<std::sync::Mutex<BTreeMap<fabric_schema::identity::HostId, u32>>>,
        host_id: fabric_schema::identity::HostId,
    ) -> Self {
        if let Ok(mut g) = map.lock() {
            *g.entry(host_id).or_insert(0) += 1;
        }
        Self { map, host_id }
    }
}

impl Drop for InflightOffloadGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.map.lock() {
            if let Some(c) = g.get_mut(&self.host_id) {
                if *c <= 1 {
                    g.remove(&self.host_id);
                } else {
                    *c -= 1;
                }
            }
        }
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

impl FabricDaemon {
    /// Select the enrolled peer offering `backend` GPU compute with fewest in-flight offloads
    /// and highest free RAM (`M22-4`).
    pub(crate) async fn select_best_gpu_peer(
        &self,
        backend: &str,
    ) -> Option<crate::daemon::PeerEntry> {
        let inflight = self
            .inflight_offloads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut cands: Vec<crate::daemon::PeerEntry> = self
            .peers
            .lock()
            .await
            .values()
            .filter(|p| {
                p.meta
                    .gpus
                    .as_deref()
                    .is_some_and(|gs| host_matches_gpu_backend(gs, backend))
            })
            .cloned()
            .collect();
        cands.sort_by_key(|p| {
            let busy = inflight.get(&p.meta.host_id).copied().unwrap_or(0);
            let free = p.meta.mem_free_bytes.unwrap_or(0);
            (busy, std::cmp::Reverse(free))
        });
        cands.into_iter().next()
    }

    /// Refresh local underlay addresses, merging OS interface scans with read-only
    /// `linkd-fabric` direct-link discovery (`M22-1`).
    pub(crate) async fn refresh_local_underlays(&self) {
        let port = self.listen_addr.port();
        let mut found = crate::multipath::discover_local_underlays(
            self.identity.fabric_id,
            &self.identity.host_id,
            port,
            &self.advertise_addr,
        );

        #[cfg(unix)]
        {
            let disc = linkd_fabric::LinkdUnderlayDiscovery::new();
            if let Ok(paths) = disc
                .probe_local_underlays(self.identity.host_id, &self.identity.node_name)
                .await
            {
                crate::multipath::merge_discovered_underlays(
                    &mut found,
                    &paths,
                    self.identity.fabric_id,
                    &self.identity.host_id,
                    port,
                );
            }
        }

        found.sort_by(|a, b| (a.tier, &a.addr).cmp(&(b.tier, &b.addr)));
        if let Ok(mut guard) = self.local_underlays.write() {
            *guard = found;
        }
    }

    /// Proactively probe cooled-off or unproven direct LAN/Thunderbolt peer endpoints so
    /// traffic promotes off WAN automatically (`M22-1`).
    pub(crate) async fn probe_stale_direct_underlays_once(&self) {
        let peers: Vec<crate::daemon::PeerEntry> =
            self.peers.lock().await.values().cloned().collect();
        let Ok(hello_bytes) = minicbor::to_vec(self.local_meta()) else {
            return;
        };
        for peer in peers {
            let underlays = peer.meta.underlays.as_deref().unwrap_or(&[]);
            let stale = self
                .multipath
                .lock()
                .await
                .stale_higher_tier_candidates(underlays, &peer.meta.listen_addr);
            for addr in stale {
                let t0 = std::time::Instant::now();
                let res = tokio::time::timeout(
                    Duration::from_secs(3),
                    self.call_peer_addr_raw(
                        &addr,
                        crate::daemon::PeerFrameOp::PeerHello,
                        hello_bytes.clone(),
                        Some(peer.meta.host_id),
                    ),
                )
                .await;
                if matches!(res, Ok(Ok(_))) {
                    let rtt_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                    self.multipath.lock().await.record_success(&addr, rtt_us);
                } else {
                    self.multipath.lock().await.record_failure(&addr);
                }
            }
        }
    }

    /// Evaluate guest PSI / memory pressure for persistent `core.vmm` VMs and live-resize
    /// or auto-migrate to a larger peer after hysteresis + cooldown (`M22-3`).
    pub(crate) async fn reconcile_elastic_scaling_once(&self) {
        if std::env::var("FABRIC_AUTO_ELASTIC_SCALE")
            .is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
        {
            return;
        }
        let targets: Vec<(String, String, u32, u64)> = self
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
                v.info
                    .vm_name
                    .clone()
                    .map(|n| (v.info.vm_id_hex.clone(), n, v.info.vcpus, v.info.memory_bytes))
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
        let peers_snapshot: Vec<crate::daemon::PeerEntry> =
            self.peers.lock().await.values().cloned().collect();

        for (vm_id_hex, vm_name, cur_vcpus, cur_mem) in targets {
            if self.is_vm_migrating(&vm_name) {
                continue;
            }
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

            let best_peer: Option<(crate::daemon::PeerEntry, u32, u64)> = peers_snapshot
                .iter()
                .filter(|p| {
                    p.meta.arch == local_meta.arch
                        && p.meta.psi_mem_some_avg10_bp.unwrap_or(0)
                            < crate::sizing::MAX_HEALTHY_PSI_MEM_BP
                        && p.meta
                            .runtimes
                            .as_deref()
                            .is_some_and(|rts| rts.iter().any(|r| r == "core.vmm"))
                })
                .filter_map(|p| {
                    let ps = HostHeadroomSample {
                        node_name: p.meta.node_name.clone(),
                        arch: p.meta.arch.clone(),
                        cpu_cores: p.meta.cpu_cores.unwrap_or(2),
                        mem_total_bytes: p.meta.mem_total_bytes.unwrap_or(8 << 30),
                        mem_free_bytes: p.meta.mem_free_bytes.unwrap_or(4 << 30),
                        psi_mem_bp: p.meta.psi_mem_some_avg10_bp.unwrap_or(0),
                        is_local: false,
                    };
                    let (bv, bm) = crate::sizing::compute_active_host_budget(&ps, &policy);
                    (bv > cur_vcpus || bm > cur_mem).then_some((p.clone(), bv, bm))
                })
                .max_by_key(|(_, bv, bm)| (*bm, *bv));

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

    /// Build cluster-wide worker pool snapshot (`M22-6`).
    pub(crate) async fn build_pool_status(
        &self,
    ) -> (u32, u64, Vec<fabric_schema::guest_rpc::PoolNodeInfo>) {
        let local = self.local_meta();
        let mut nodes = vec![fabric_schema::guest_rpc::PoolNodeInfo {
            mesh_fqdn: format!("{}.fabric.internal", local.node_name),
            node_name: local.node_name,
            os: local.os,
            arch: local.arch,
            vcpus: local.cpu_cores.unwrap_or(2),
            mem_total_bytes: local.mem_total_bytes.unwrap_or(0),
            mem_free_bytes: local.mem_free_bytes.unwrap_or(0),
            gpus: local.gpus.unwrap_or_default(),
        }];
        for p in self.peers.lock().await.values() {
            let m = &p.meta;
            nodes.push(fabric_schema::guest_rpc::PoolNodeInfo {
                mesh_fqdn: format!("{}.fabric.internal", m.node_name),
                node_name: m.node_name.clone(),
                os: m.os.clone(),
                arch: m.arch.clone(),
                vcpus: m.cpu_cores.unwrap_or(2),
                mem_total_bytes: m.mem_total_bytes.unwrap_or(0),
                mem_free_bytes: m.mem_free_bytes.unwrap_or(0),
                gpus: m.gpus.clone().unwrap_or_default(),
            });
        }
        nodes.sort_by(|a, b| a.node_name.cmp(&b.node_name));
        let total_vcpus = nodes
            .iter()
            .fold(0u32, |acc, n| acc.saturating_add(n.vcpus));
        let total_mem_bytes = nodes
            .iter()
            .fold(0u64, |acc, n| acc.saturating_add(n.mem_total_bytes));
        (total_vcpus, total_mem_bytes, nodes)
    }

    /// Scatter-gather concurrent command execution across selected or all pool nodes (`M22-6`).
    pub(crate) async fn exec_pool(
        &self,
        nodes: Vec<String>,
        argv: Vec<String>,
        sync_workspace: bool,
        timeout_secs: u64,
        vm_id_hex: Option<&str>,
    ) -> FabricResult<Vec<fabric_schema::guest_rpc::PoolExecNodeResult>> {
        if argv.is_empty() {
            return Err(FabricError::InvalidState(
                "pool exec requires a non-empty command".into(),
            ));
        }
        let manifest = if sync_workspace {
            if let Some(vid) = vm_id_hex {
                Some(self.pack_local_workspace(vid).await?)
            } else {
                None
            }
        } else {
            None
        };
        let all_peers: Vec<crate::daemon::PeerEntry> =
            self.peers.lock().await.values().cloned().collect();
        let select_all = nodes.is_empty() || (nodes.len() == 1 && nodes[0] == "all");
        let want: std::collections::BTreeSet<String> = nodes.into_iter().collect();

        let mut join_set = tokio::task::JoinSet::new();
        if select_all || want.contains(&self.identity.node_name) {
            let d = self.clone();
            let cmd = argv.clone();
            let m = manifest.clone();
            join_set.spawn(async move {
                match d.run_local_sandboxed_exec(&cmd, timeout_secs, m.as_ref()).await {
                    Ok(out) => fabric_schema::guest_rpc::PoolExecNodeResult {
                        node_name: out.executed_on_node,
                        exit_code: out.exit_code,
                        stdout: out.stdout,
                        stderr: out.stderr,
                    },
                    Err(e) => fabric_schema::guest_rpc::PoolExecNodeResult {
                        node_name: d.identity.node_name.clone(),
                        exit_code: -1,
                        stdout: Vec::new(),
                        stderr: e.to_string().into_bytes(),
                    },
                }
            });
        }
        for peer in all_peers {
            if !select_all && !want.contains(&peer.meta.node_name) {
                continue;
            }
            let d = self.clone();
            let cmd = argv.clone();
            let m = manifest.clone();
            join_set.spawn(async move {
                let _inflight = InflightOffloadGuard::acquire(
                    std::sync::Arc::clone(&d.inflight_offloads),
                    peer.meta.host_id,
                );
                let payload = match minicbor::to_vec(ExecRunPayload {
                    command: cmd,
                    timeout_secs,
                    workspace_manifest: m,
                    source_vm_name: None,
                    rootfs_digest: None,
                    rootfs_epoch: None,
                    env: None,
                    cwd: Some("/workspace".to_string()),
                    gpu_native: None,
                    exec_id: None,
                    process: None,
                }) {
                    Ok(b) => b,
                    Err(e) => {
                        return fabric_schema::guest_rpc::PoolExecNodeResult {
                            node_name: peer.meta.node_name,
                            exit_code: -1,
                            stdout: Vec::new(),
                            stderr: format!("encode ExecRun: {e}").into_bytes(),
                        };
                    }
                };
                match d
                    .call_peer_addr(
                        &peer.connect_addr,
                        crate::daemon::PeerFrameOp::ExecRun,
                        payload,
                    )
                    .await
                {
                    Ok(reply) => match minicbor::decode::<RemoteExecOutcome>(&reply.payload) {
                        Ok(out) => fabric_schema::guest_rpc::PoolExecNodeResult {
                            node_name: out.executed_on_node,
                            exit_code: out.exit_code,
                            stdout: out.stdout,
                            stderr: out.stderr,
                        },
                        Err(e) => fabric_schema::guest_rpc::PoolExecNodeResult {
                            node_name: peer.meta.node_name,
                            exit_code: -1,
                            stdout: Vec::new(),
                            stderr: format!("decode ExecResult: {e}").into_bytes(),
                        },
                    },
                    Err(e) => fabric_schema::guest_rpc::PoolExecNodeResult {
                        node_name: peer.meta.node_name,
                        exit_code: -1,
                        stdout: Vec::new(),
                        stderr: e.to_string().into_bytes(),
                    },
                }
            });
        }

        let mut results = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            if let Ok(r) = joined {
                results.push(r);
            }
        }
        results.sort_by(|a, b| a.node_name.cmp(&b.node_name));
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::daemon::DaemonConfig;

    #[test]
    fn set_cmdline_swap_mb_allows_128_gib() {
        let out = set_cmdline_swap_mb("console=ttyAMA0 fabric.swap_mb=2048", 128 * 1024 * 1024 * 1024);
        assert!(out.contains("fabric.swap_mb=131072"), "got {out}");
        assert!(!out.contains("fabric.swap_mb=2048"));
        let clamped = set_cmdline_swap_mb("quiet", 512 * 1024 * 1024 * 1024);
        assert!(clamped.contains("fabric.swap_mb=131072"), "got {clamped}");
    }

    #[test]
    fn strip_fabric_lib_preserves_host_cuda_paths() {
        assert_eq!(
            strip_fabric_lib_from_ld_path("/run/fabric/lib:/usr/local/cuda/lib64:/usr/lib/aarch64-linux-gnu:/run/fabric/lib/extra"),
            "/usr/local/cuda/lib64:/usr/lib/aarch64-linux-gnu"
        );
        assert_eq!(strip_fabric_lib_from_ld_path("/run/fabric/lib"), "");
    }

    #[test]
    fn score_offload_peer_prefers_idle_high_ram_over_stalled_warm_peer() {
        let stalled = crate::daemon_m17::score_offload_peer(1, 8477, 14, 3 << 30);
        let idle = crate::daemon_m17::score_offload_peer(0, 0, 129, 12 << 30);
        assert!(idle < stalled, "idle={idle:?} should outrank stalled={stalled:?}");
        assert!(!crate::daemon_m17::should_collapse_warm_pool(12 << 30, 122 << 30, 129));
        assert!(crate::daemon_m17::should_collapse_warm_pool(2 << 30, 122 << 30, 129));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_native_gpu_exec_strips_shims_and_syncs_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            node_name: "gpu-test".into(),
            state_dir: tmp.path().join("state"),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: tmp.path().join("fabricd.sock"),
            bootstrap_peers: Vec::new(),
        };
        let daemon = FabricDaemon::start(cfg).await.unwrap();
        let data = b"hello-gpu".to_vec();
        let digest = daemon.cas.put_chunk(&data).unwrap();
        let manifest = WorkspaceBundleManifest {
            workspace_id: Some("ws-gpu".into()),
            root_digest: digest,
            files: vec![WorkspaceFileEntry {
                rel_path: "in.txt".into(),
                mode: 0o644,
                digest,
                size_bytes: data.len() as u64,
            }],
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
        };
        let out = daemon.execute_native_gpu_exec(&req).await.unwrap();
        assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "unset|/opt/cuda/lib64");
        let updated = out.updated_workspace.expect("out.txt should sync back");
        assert!(updated.files.iter().any(|f| f.rel_path == "out.txt"));

        let sub_data = b"nested-gpu".to_vec();
        let sub_digest = daemon.cas.put_chunk(&sub_data).unwrap();
        let sub_manifest = WorkspaceBundleManifest {
            workspace_id: Some("ws-gpu-sub".into()),
            root_digest: sub_digest,
            files: vec![WorkspaceFileEntry {
                rel_path: "sub/in.txt".into(),
                mode: 0o644,
                digest: sub_digest,
                size_bytes: sub_data.len() as u64,
            }],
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
        };
        let sub_out = daemon.execute_native_gpu_exec(&sub_req).await.unwrap();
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
}
