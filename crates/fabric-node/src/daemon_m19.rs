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
    ExecBinaryOutcome, ExecBinaryPayload, ExecRunPayload, FabricDaemon, RemoteExecOutcome,
    hex_encode,
};
use crate::daemon_m17::SWAP_EXTENT_BYTES;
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
    let swap_mb = (swap_bytes / (1024 * 1024)).clamp(512, 32_768);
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

    /// Flush parent VM guest caches and ensure the durable Layer 2 rootfs manifest is synced
    /// before offloading into a rootfs-matched peer microVM.
    pub(crate) async fn flush_and_sync_parent_rootfs(
        &self,
        vm_id_hex: &str,
        vm_name: &str,
    ) -> FabricResult<(Digest32, u64)> {
        #[cfg(unix)]
        {
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                self.send_guest_agent_rpc(
                    vm_id_hex,
                    &GuestAgentReq::Exec {
                        argv: vec!["/bin/sync".to_string()],
                        cwd: None,
                        env: Vec::new(),
                        stdin: Vec::new(),
                    },
                ),
            )
            .await;
        }
        #[cfg(not(unix))]
        let _ = vm_id_hex;

        let disk_path = self
            .config
            .state_dir
            .join("disks")
            .join(format!("{vm_name}.ext4"));
        let meta = fs::metadata(&disk_path)
            .map_err(|e| FabricError::NotFound(format!("stat {}: {e}", disk_path.display())))?;
        let sig_len = meta.len();
        let sig_mtime = meta.modified().ok();
        if let Some((old_len, old_mtime, digest, epoch)) =
            self.last_rootfs_sync_sig.lock().await.get(vm_name).cloned()
        {
            if old_len == sig_len && old_mtime == sig_mtime {
                return Ok((digest, epoch));
            }
        }
        let (digest, _blocks, epoch) = self.sync_durable_disk_once(vm_name).await?;
        self.last_rootfs_sync_sig
            .lock()
            .await
            .insert(vm_name.to_string(), (sig_len, sig_mtime, digest, epoch));
        Ok((digest, epoch))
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
        let warm_name = format!("warm-exec-{key}");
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

        let info = self
            .vm_boot_interactive(
                kernel,
                Some(initrd),
                "quiet".to_string(),
                2,
                512 * 1024 * 1024,
                None,
                Some(ws_dir.display().to_string()),
                Some(format!("warm-exec-{key}")),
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
            let digest = self.cas.put_chunk(&data).ok()?;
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

    /// Execute a rootfs-matched command inside a warm peer microVM sharing `source_vm_name`'s
    /// durable Layer 2 rootfs (with `CLONE_NEWNS`/optional `overlayfs`+`pivot_root` isolation and
    /// `/workspace` round-trip sync).
    pub(crate) async fn execute_in_rootfs_matched_warm_peer_vm(
        &self,
        req: &ExecRunPayload,
    ) -> FabricResult<RemoteExecOutcome> {
        let Some(ref vm_name) = req.source_vm_name else {
            return self
                .run_local_sandboxed_exec(&req.command, req.timeout_secs, req.workspace_manifest.as_ref())
                .await;
        };
        if self.host_caps.default_kernel.is_none() || self.host_caps.default_initrd.is_none() {
            return self
                .run_local_sandboxed_exec(&req.command, req.timeout_secs, req.workspace_manifest.as_ref())
                .await;
        }

        let local_disk = self
            .config
            .state_dir
            .join("disks")
            .join(format!("{vm_name}.ext4"));
        let _ = self.reconstruct_durable_disk(vm_name).await?;
        if !local_disk.is_file() {
            return self
                .run_local_sandboxed_exec(&req.command, req.timeout_secs, req.workspace_manifest.as_ref())
                .await;
        }

        let epoch = req.rootfs_epoch.unwrap_or(1);
        let warm = self
            .ensure_warm_peer_vm(vm_name, &local_disk, req.rootfs_digest, epoch)
            .await?;

        let orig_hashes = if let Some(ref manifest) = req.workspace_manifest {
            self.hydrate_dir_recording_hashes(&warm.workspace_dir, manifest)
                .await?
        } else {
            BTreeMap::new()
        };

        let cwd = req.cwd.clone().or_else(|| Some("/workspace".to_string()));
        let env = req.env.clone().unwrap_or_default();

        #[cfg(unix)]
        let guest_res = match self
            .send_guest_agent_rpc(
                &warm.vm_id_hex,
                &GuestAgentReq::ExecIsolated {
                    argv: req.command.clone(),
                    cwd: cwd.clone(),
                    env: env.clone(),
                    stdin: Vec::new(),
                    rootfs_epoch: epoch,
                },
            )
            .await
        {
            Ok(resp) => resp,
            Err(_) => {
                // Fall back to standard Exec if an older guest initrd lacks ExecIsolated.
                self.send_guest_agent_rpc(
                    &warm.vm_id_hex,
                    &GuestAgentReq::Exec {
                        argv: req.command.clone(),
                        cwd,
                        env,
                        stdin: Vec::new(),
                    },
                )
                .await?
            }
        };
        #[cfg(not(unix))]
        {
            self.run_local_sandboxed_exec(&req.command, req.timeout_secs, req.workspace_manifest.as_ref())
                .await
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
    /// falling back transparently to `run_local_exec_binary`.
    pub(crate) async fn execute_in_warm_x86_peer_vm(
        &self,
        req: &ExecBinaryPayload,
    ) -> FabricResult<ExecBinaryOutcome> {
        let can_boot_vm = cfg!(all(target_os = "linux", target_arch = "x86_64"))
            && Path::new("/dev/kvm").exists()
            && self.host_caps.default_kernel.is_some()
            && self.host_caps.default_initrd.is_some()
            && self.host_caps.default_rootfs.is_some();
        if !can_boot_vm {
            return self.run_local_exec_binary(req).await;
        }
        let Some(ref rootfs_str) = self.host_caps.default_rootfs else {
            return self.run_local_exec_binary(req).await;
        };
        let warm = match self
            .ensure_warm_peer_vm("x86_64", Path::new(rootfs_str), None, 0)
            .await
        {
            Ok(w) => w,
            Err(_) => return self.run_local_exec_binary(req).await,
        };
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
        #[cfg(unix)]
        let _ = fs::set_permissions(&host_bin, std::fs::Permissions::from_mode(0o755));

        let mut argv = vec![format!("/workspace/{bin_name}")];
        if req.argv.len() > 1 {
            argv.extend(req.argv[1..].iter().cloned());
        }
        #[cfg(unix)]
        let res = self
            .send_guest_agent_rpc(
                &warm.vm_id_hex,
                &GuestAgentReq::ExecIsolated {
                    argv,
                    cwd: Some("/workspace".to_string()),
                    env: req.env.clone(),
                    stdin: req.stdin.clone(),
                    rootfs_epoch: 0,
                },
            )
            .await;
        let _ = fs::remove_file(&host_bin);
        #[cfg(unix)]
        if let Ok(GuestAgentResp::ExecResult {
            exit_code,
            stdout,
            stderr,
        }) = res
        {
            let ws_id = req
                .workspace_manifest
                .as_ref()
                .and_then(|m| m.workspace_id.clone());
            let updated_workspace = self
                .diff_dir_to_manifest(&warm.workspace_dir, ws_id, &orig_hashes)
                .await;
            return Ok(ExecBinaryOutcome {
                exit_code,
                stdout,
                stderr,
                executed_on_node: self.identity.node_name.clone(),
                updated_workspace,
            });
        }
        self.run_local_exec_binary(req).await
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
            if old_vcpus != sizing.vcpus
                || old_mem != sizing.memory_bytes
                || old_cmdline != rec.cmdline
            {
                let _ = self.flush_and_sync_parent_rootfs(&vid, vm_name).await;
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
}
