//! Milestone M19 daemon methods:
//! - Rootfs-matched warm peer microVMs for `remexec` (`M19-1`)
//! - Dynamic headroom-aware default VM right-sizing bounded across eligible failover peers (`M19-2`)

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fabric_schema::exec::ProcessAttributes;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, PoolExecNodeResult, PoolNodeRefusal};
#[cfg(unix)]
use fabric_schema::guest_rpc::{GuestFleetResp, ROOTFS_IMAGE_READ_BYTES};
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::daemon::{
    ExecBinaryOutcome, ExecBinaryPayload, ExecRunPayload, FabricDaemon, PeerEntry, RemoteExecOutcome,
    VmCommand, hex_encode,
};
#[cfg(unix)]
use crate::daemon::write_framed_bytes;
use crate::offload::{OffloadSource, X86_WARM_KEY, warm_vm_name};
use crate::sizing::{ComputedVmSizing, HostHeadroomSample, SizingPolicy, compute_headroom_sizing};
use crate::workspace::{LentWorkspace, WorkspaceBundleManifest, owner_store};
use fabric_vmm::guest_owner::{GuestOwner, OwnerStore};

/// The epoch of a snapshot, and its disk.
pub(crate) type SnapshotDisk = (u64, Arc<fs::File>);

/// Warm non-persistent peer microVM cloned from a source VM's durable Layer 2 rootfs.
#[derive(Debug, Clone)]
pub(crate) struct WarmPeerVm {
    pub vm_id_hex: String,
    pub workspace_dir: PathBuf,
    /// Digest and epoch of the snapshot that its commands see, or `None` for a root file system that did not come from the store.
    pub rootfs: Option<(Digest32, u64)>,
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

    /// The warm microVM `key`, whose commands see at least `disk_src`, the disk of the snapshot `rootfs`. The caller holds `warm_peer_boot_lock` since before the disk had this content.
    async fn ensure_warm_peer_vm(
        &self,
        key: &str,
        disk_src: &Path,
        rootfs: Option<(Digest32, u64)>,
    ) -> FabricResult<WarmPeerVm> {
        let existing = self.warm_peer_vms.lock().await.get(key).cloned();
        if let Some(mut existing) = existing {
            let still_running = self.vms.lock().await.contains_key(&existing.vm_id_hex);
            if still_running && existing.rootfs == rootfs {
                return Ok(existing);
            }
            let epoch_of = |rootfs: Option<(Digest32, u64)>| rootfs.map(|(_, epoch)| epoch);
            if let Some(later) = rootfs.filter(|_| epoch_of(rootfs) > epoch_of(existing.rootfs)) {
                if still_running {
                    match self.advance_warm_rootfs(&existing, disk_src, later).await {
                        Ok(()) => {
                            existing.rootfs = Some(later);
                            self.warm_peer_vms
                                .lock()
                                .await
                                .insert(key.to_string(), existing.clone());
                            return Ok(existing);
                        }
                        // The kernel of the guest may be older than the barrier. A command never runs on the earlier snapshot, so the microVM starts again on the later one.
                        Err(e) => eprintln!("fabricd: restart the warm microVM '{key}': {e}"),
                    }
                }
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
            rootfs,
            disk_path: warm_disk,
        };
        self.warm_peer_vms
            .lock()
            .await
            .insert(key.to_string(), warm.clone());
        Ok(warm)
    }

    /// Make `disk`, that of the snapshot `rootfs`, what the commands of the microVM `warm` see from now on. When this fails they may see either snapshot.
    #[cfg(unix)]
    async fn advance_warm_rootfs(
        &self,
        warm: &WarmPeerVm,
        disk: &Path,
        (digest, epoch): (Digest32, u64),
    ) -> FabricResult<()> {
        /// The guest reads the superblock and the journal, so this waits only for one that is stuck.
        const LIMIT: Duration = Duration::from_secs(60);
        let image = warm.disk_path.with_extension(format!("epoch-{epoch}"));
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
            .insert(warm.vm_id_hex.clone(), (epoch, Arc::new(image)));
        let request = GuestAgentReq::AdvanceRootfs { epoch, digest };
        let answer = tokio::time::timeout(LIMIT, self.send_guest_agent_rpc(&warm.vm_id_hex, &request))
            .await
            .map_err(|_| FabricError::Transport("the guest does not finish".into()))??;
        match answer {
            GuestAgentResp::RootfsAdvanced { epoch: visible } if visible >= epoch => Ok(()),
            other => Err(FabricError::Transport(format!("advance to epoch {epoch}: {other:?}"))),
        }
    }

    #[cfg(not(unix))]
    async fn advance_warm_rootfs(
        &self,
        _warm: &WarmPeerVm,
        _disk: &Path,
        _rootfs: (Digest32, u64),
    ) -> FabricResult<()> {
        Err(FabricError::Unsupported("microVMs require Unix".into()))
    }

    /// Answer the reads of a guest that asked for `GuestFleetReq::RootfsImage`. A guest gets only the disk that this host offered to that same microVM.
    #[cfg(unix)]
    pub(crate) async fn serve_rootfs_image(
        &self,
        vm_id_hex: Option<&str>,
        epoch: u64,
        stream: &mut tokio::net::UnixStream,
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

    /// The same for a command with the state `process` in the microVM `warm`. Its user owns what has no owner in the manifest, the root of the workspace included.
    async fn lend_workspace_to_warm_vm(
        &self,
        warm: &WarmPeerVm,
        manifest: Option<&WorkspaceBundleManifest>,
        process: Option<&ProcessAttributes>,
    ) -> FabricResult<LentWorkspace> {
        let live_ch = self.vms.lock().await.get(&warm.vm_id_hex).is_some_and(|vm| vm.live_ch);
        let user = process.map_or(GuestOwner::ROOT, |p| GuestOwner { uid: p.uid, gid: p.gid });
        self.lend_workspace(&warm.workspace_dir, owner_store(live_ch), manifest, Some(user)).await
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

    /// Run `command` in a mount namespace of its own in the microVM `vm_id_hex`. After an error it is unknown whether the command ran, so nothing may run it again.
    #[cfg(unix)]
    pub(crate) async fn exec_isolated(
        &self,
        vm_id_hex: &str,
        command: VmCommand,
        stdin: Vec<u8>,
        rootfs_epoch: u64,
    ) -> FabricResult<GuestAgentResp> {
        let request = command.into_isolated_request(stdin, rootfs_epoch);
        self.send_guest_agent_rpc(vm_id_hex, &request).await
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
        let refused = |why: &str| {
            let node = &self.identity.node_name;
            FabricError::Unsupported(format!("{node} has no warm microVM for '{vm_name}': {why}"))
        };
        if self.host_caps.default_kernel.is_none() || self.host_caps.default_initrd.is_none() {
            return Err(refused("it has no kernel or no initrd"));
        }

        let local_disk = self
            .config
            .state_dir
            .join("disks")
            .join(format!("{vm_name}.ext4"));
        let boot = self.warm_peer_boot_lock.lock().await;
        let _ = self.reconstruct_durable_disk(vm_name).await?;
        if !local_disk.is_file() {
            return Err(refused("the store has no root filesystem of it"));
        }
        let stored = match self.disk_store.get_root(vm_name)? {
            Some(root) => Some((root.digest()?, root.epoch)),
            None => None,
        };
        if let (Some(digest), Some(epoch)) = (req.rootfs_digest, req.rootfs_epoch) {
            // The session may have written since, and a command may see that.
            let is_there = stored.is_some_and(|there| there == (digest, epoch) || there.1 > epoch);
            if !is_there {
                let there = stored.map(|(_, epoch)| epoch);
                return Err(refused(&format!("the store has epoch {there:?} of it and not {epoch}")));
            }
        }
        let warm = self
            .ensure_warm_peer_vm(vm_name, &local_disk, stored)
            .await
            .map_err(|e| FabricError::Unsupported(format!("no warm microVM: {e}")))?;
        drop(boot);
        let epoch = warm.rootfs.map_or(0, |(_, epoch)| epoch);

        let lent = self
            .lend_workspace_to_warm_vm(&warm, req.workspace_manifest.as_ref(), req.process.as_ref())
            .await?;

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
            let stdin = req.stdin.clone().unwrap_or_default();
            self.exec_isolated(&warm.vm_id_hex, command, stdin, epoch).await?
        };
        #[cfg(not(unix))]
        {
            let _ = (warm, cwd, env);
            Err(refused("commands in a microVM require Unix"))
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
                self.changed_workspace(&warm.workspace_dir, ws_id, &lent)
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
                rootfs_digest_hex: warm.rootfs.map(|(digest, _)| hex_encode(&digest.0)),
            })
        }
    }

    /// Run a binary for `x86_64` in the warm Linux microVM for it, or in the process sandbox of a host that has no such microVM. A binary with process state or an id runs only in the microVM.
    pub(crate) async fn execute_in_warm_x86_peer_vm(
        &self,
        req: &ExecBinaryPayload,
    ) -> FabricResult<ExecBinaryOutcome> {
        match self.warm_x86_peer_vm().await {
            // The binary may have started there, so no error of it may start it again.
            Ok(warm) => self.run_binary_in_warm_vm(req, &warm).await,
            Err(_) if !req.needs_process_support() => self.run_local_exec_binary(req).await,
            Err(e) => Err(FabricError::Unsupported(format!("no warm x86_64 microVM: {e}"))),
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
        let _boot = self.warm_peer_boot_lock.lock().await;
        self.ensure_warm_peer_vm(X86_WARM_KEY, Path::new(rootfs), None).await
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
        let lent = self
            .lend_workspace_to_warm_vm(warm, req.workspace_manifest.as_ref(), req.process.as_ref())
            .await?;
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
            .changed_workspace(&warm.workspace_dir, ws_id, &lent)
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

    /// Run `command` at the same time on every node named in `nodes`, or on all of them if it is empty or `all`.
    ///
    /// With process state it runs in a warm microVM with the root filesystem of `vm_id_hex`, as an offloaded command does, and not at all on a node without one. Without process state it runs in the process sandbox of each host.
    ///
    /// Fails with `Unsupported` before any node starts it if that root filesystem cannot be shared.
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
        let workspace_manifest = match vm_id_hex {
            Some(id) if sync_workspace => Some(self.pack_local_workspace(id).await?),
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

        let select_all = nodes.is_empty() || (nodes.len() == 1 && nodes[0] == "all");
        let wanted = |name: &String| select_all || nodes.contains(name);
        let mut targets: Vec<Option<PeerEntry>> = Vec::new();
        if wanted(&self.identity.node_name) {
            targets.push(None);
        }
        let peers = self.peers.lock().await;
        targets.extend(peers.values().filter(|p| wanted(&p.meta.node_name)).cloned().map(Some));
        drop(peers);

        let mut running = tokio::task::JoinSet::new();
        for peer in targets {
            let daemon = self.clone();
            let request = request.clone();
            running.spawn(async move {
                let outcome = daemon.run_on(peer.as_ref(), &request).await;
                let node = peer.map_or_else(|| daemon.identity.node_name.clone(), |p| p.meta.node_name);
                (node, outcome)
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
        exit_code: -1,
        stdout: Vec::new(),
        stderr: message.into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::WorkspaceFileEntry;
    #[cfg(unix)]
    use crate::daemon::DaemonConfig;
    #[cfg(unix)]
    use crate::workspace::LocalHostCapabilities;
    #[cfg(unix)]
    use fabric_schema::runtime::AttestationProfile;

    #[test]
    fn set_cmdline_swap_mb_allows_128_gib() {
        let out = set_cmdline_swap_mb("console=ttyAMA0 fabric.swap_mb=2048", 128 * 1024 * 1024 * 1024);
        assert!(out.contains("fabric.swap_mb=131072"), "got {out}");
        assert!(!out.contains("fabric.swap_mb=2048"));
        let clamped = set_cmdline_swap_mb("quiet", 512 * 1024 * 1024 * 1024);
        assert!(clamped.contains("fabric.swap_mb=131072"), "got {clamped}");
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
        let daemon = FabricDaemon::start_on_host(cfg, None, Vec::new(), host_caps).await.unwrap();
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
        use std::os::unix::process::CommandExt;

        const USER: GuestOwner = GuestOwner { uid: 1000, gid: 1001 };
        const OTHER: GuestOwner = GuestOwner { uid: 2000, gid: 2001 };
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (on_a, on_b, mounted) =
            (tmp.path().join("ws-a"), tmp.path().join("ws-b"), tmp.path().join("mounted"));
        for dir in [&on_a, &on_b, &mounted, &on_a.join("sub")] {
            fs::create_dir(dir).unwrap();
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
        let warm = WarmPeerVm {
            vm_id_hex: vm_ids[1].clone(),
            workspace_dir: on_b.clone(),
            rootfs: None,
            disk_path: PathBuf::new(),
        };
        let sent = a.pack_local_workspace(&vm_ids[0]).await.unwrap();
        let process = ProcessAttributes { uid: USER.uid, gid: USER.gid, ..Default::default() };
        let lent = b.lend_workspace_to_warm_vm(&warm, Some(&sent), Some(&process)).await.unwrap();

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
