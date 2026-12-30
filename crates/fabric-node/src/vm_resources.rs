//! What a running VM is given after it has booted.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fabric_macos_ffi::vz_driver::{LiveVzVmHandle, SharedDir};
use fabric_schema::guest_rpc::{GuestBind, GuestNetwork, SecretFile, BINDS_TAG};
#[cfg(unix)]
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp};
use fabric_traits::{FabricError, FabricResult};

use crate::daemon::{BindState, FabricDaemon, HeldBind, TrackedDaemonVm, VmLocation};

/// The fields of `VmAttachBind`, except for the VM.
pub(crate) struct BindRequest {
    pub(crate) source: PathBuf,
    pub(crate) target: String,
    pub(crate) read_only: bool,
    pub(crate) root: Option<String>,
}

/// The program that runs a VM and can show it more of its host.
enum VmmHandle {
    CoreVmm(PathBuf),
    CloudHypervisor([u8; 16]),
    Vz(Arc<LiveVzVmHandle>),
}

impl VmmHandle {
    fn of(vm: &TrackedDaemonVm) -> FabricResult<Self> {
        if let Some(socket) = &vm.live_core_vmm_sock {
            Ok(Self::CoreVmm(socket.clone()))
        } else if let Some(handle) = &vm.live_vz {
            Ok(Self::Vz(Arc::clone(handle)))
        } else if vm.live_ch {
            Ok(Self::CloudHypervisor(vm.vm_id))
        } else {
            Err(FabricError::Unsupported(format!("vm {} does not run a guest", vm.info.vm_id_hex)))
        }
    }
}

/// Name of a file in the directory that stands for it where only a directory can be shown.
const LINKED_FILE: &str = "file";

impl FabricDaemon {
    /// Replace the secrets of the VM `vm_id_hex` of this host with `secrets`.
    pub(crate) async fn vm_replace_secrets(
        &self,
        vm_id_hex: &str,
        secrets: Vec<SecretFile>,
    ) -> FabricResult<()> {
        let vm_id_hex = match self.resolve_vm_owner(vm_id_hex).await? {
            VmLocation::Local(id) => id,
            // A peer frame is signed but not encrypted.
            VmLocation::Remote(route) => {
                return Err(FabricError::Unsupported(format!(
                    "secrets are not sent to vm {} on {}, because the link between hosts is not encrypted",
                    route.info.vm_id_hex, route.owner_node
                )))
            }
        };
        #[cfg(unix)]
        {
            self.tell_guest(&vm_id_hex, &GuestAgentReq::ReplaceSecrets { secrets })
                .await
        }
        #[cfg(not(unix))]
        {
            let _ = (vm_id_hex, secrets);
            Err(FabricError::Unsupported("AF_VSOCK requires Unix".into()))
        }
    }

    /// Mount what `bind` names in the VM `vm_id_hex` of this host.
    pub(crate) async fn vm_attach_bind(&self, vm_id_hex: &str, bind: BindRequest) -> FabricResult<()> {
        let vm_id_hex = self.vm_with_the_files_of_this_host(vm_id_hex).await?;
        if !bind.source.is_absolute() {
            return Err(FabricError::InvalidState(format!("{} is not an absolute path", bind.source.display())));
        }
        let source = fs::canonicalize(&bind.source)
            .map_err(|e| FabricError::NotFound(format!("{}: {e}", bind.source.display())))?;
        let (vmm, name) = self.reserve_bind(&vm_id_hex, &bind.target, bind.root.as_deref()).await?;
        let read_only = bind.read_only;
        let (tag, entry) = match self.show(&vm_id_hex, &vmm, &name, &source, read_only).await {
            Ok(shown) => shown,
            Err(e) => {
                self.set_bind_state(&vm_id_hex, &name, None).await;
                return Err(e);
            }
        };
        let bind = GuestBind { tag, entry, target: bind.target, root: bind.root, read_only };
        let mounted = self.mount_in_guest(&vm_id_hex, bind).await;
        let state = if mounted.is_ok() {
            Some(BindState::Mounted)
        } else if let Err(e) = self.withdraw(&vm_id_hex, &vmm, &name).await {
            // The VM still has a device of this host, so it stays here.
            eprintln!("fabricd: vm {vm_id_hex} still has {name}: {e}");
            Some(BindState::Unmounted)
        } else {
            None
        };
        self.set_bind_state(&vm_id_hex, &name, state).await;
        mounted
    }

    /// Take away what was mounted last at `target` in `root` of the VM `vm_id_hex` of this host. After a failure it can be tried again.
    pub(crate) async fn vm_detach_bind(
        &self,
        vm_id_hex: &str,
        target: &str,
        root: Option<&str>,
    ) -> FabricResult<()> {
        let vm_id_hex = self.vm_with_the_files_of_this_host(vm_id_hex).await?;
        let (vmm, bind) = {
            let vms = self.vms.lock().await;
            let vm = vms
                .get(&vm_id_hex)
                .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
            let is_it = |bind: &&HeldBind| {
                bind.target == target && bind.root.as_deref() == root && bind.state != BindState::Attaching
            };
            let bind = vm.binds.held.iter().rev().find(is_it).ok_or_else(|| {
                FabricError::NotFound(format!("nothing of this host is bound to {target} of vm {vm_id_hex}"))
            })?;
            (VmmHandle::of(vm)?, bind.clone())
        };
        if bind.state == BindState::Mounted {
            self.unmount_in_guest(&vm_id_hex, bind.target, bind.root).await?;
            self.set_bind_state(&vm_id_hex, &bind.name, Some(BindState::Unmounted)).await;
        }
        self.withdraw(&vm_id_hex, &vmm, &bind.name).await?;
        self.set_bind_state(&vm_id_hex, &bind.name, None).await;
        Ok(())
    }

    /// The full id of the VM `vm_id_hex`, which has to run here to be given files of this host.
    async fn vm_with_the_files_of_this_host(&self, vm_id_hex: &str) -> FabricResult<String> {
        match self.resolve_vm_owner(vm_id_hex).await? {
            VmLocation::Local(id) => {
                self.sleep.refuse_fenced(&id)?;
                Ok(id)
            }
            VmLocation::Remote(route) => Err(FabricError::Unsupported(format!(
                "vm {} runs on {}, which does not have the files of this host",
                route.info.vm_id_hex, route.owner_node
            ))),
        }
    }

    /// Record how far the bind `name` of a VM is, or with `None` that it is gone. The VM can have stopped, and its binds with it.
    async fn set_bind_state(&self, vm_id_hex: &str, name: &str, state: Option<BindState>) {
        if let Some(vm) = self.vms.lock().await.get_mut(vm_id_hex) {
            match state {
                Some(state) => {
                    vm.binds.held.iter_mut().filter(|bind| bind.name == name).for_each(|bind| bind.state = state);
                }
                None => vm.binds.held.retain(|bind| bind.name != name),
            }
        }
    }

    /// Record a bind of a VM, which keeps it on this host, and choose the name of the bind.
    async fn reserve_bind(
        &self,
        vm_id_hex: &str,
        target: &str,
        root: Option<&str>,
    ) -> FabricResult<(VmmHandle, String)> {
        let mut vms = self.vms.lock().await;
        let vm = vms
            .get_mut(vm_id_hex)
            .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        let vmm = VmmHandle::of(vm)?;
        // Whoever copies the VM to another host has not seen this bind yet.
        for vm_name in [Some(vm_id_hex), vm.info.vm_name.as_deref()].into_iter().flatten() {
            let has_standby = self.shadow_sessions.lock().await.get(vm_name).is_some_and(|session| {
                session.role == "active" && session.degraded_reason.is_none()
            });
            if has_standby || self.is_vm_migrating(vm_name) {
                return Err(FabricError::InvalidState(format!(
                    "vm {vm_name} is being copied to another host, which does not have the files of this one"
                )));
            }
        }
        let name = format!("bind{}", vm.binds.tried);
        vm.binds.tried += 1;
        vm.binds.held.push(HeldBind {
            name: name.clone(),
            target: target.to_owned(),
            root: root.map(str::to_owned),
            state: BindState::Attaching,
        });
        Ok((vmm, name))
    }

    /// Fail if the VM `vm_id_hex` has something of this host that no other host has.
    pub(crate) async fn check_can_leave_this_host(&self, vm_id_hex: &str) -> FabricResult<()> {
        let (vm_id, binds) = match self.vms.lock().await.get(vm_id_hex) {
            Some(vm) => (vm.vm_id, vm.binds.held.len()),
            None => return Ok(()),
        };
        let stays = |why: String| {
            Err(FabricError::InvalidState(format!("vm {vm_id_hex} stays on this host, because {why}")))
        };
        if binds > 0 {
            return stays(format!("{binds} of its files or directories are bound to it"));
        }
        if self.slots.cloud_hypervisor().has_pod_network(vm_id).await {
            return stays("it stands for a network namespace of it".into());
        }
        Ok(())
    }

    /// Have the VMM show `source` to its guest under `name`. Returns the tag of the device and the entry below it.
    async fn show(
        &self,
        vm_id_hex: &str,
        vmm: &VmmHandle,
        name: &str,
        source: &Path,
        read_only: bool,
    ) -> FabricResult<(String, String)> {
        let (tag, entry) = match vmm {
            VmmHandle::CoreVmm(socket) => {
                self.core_vmm_driver.attach_share(socket, name.into(), source, read_only).await?;
                (BINDS_TAG, name.to_owned())
            }
            VmmHandle::CloudHypervisor(vm_id) => {
                let entry = self.slots.cloud_hypervisor().attach_bind(*vm_id, name, source, read_only).await?;
                (name, entry.to_owned())
            }
            VmmHandle::Vz(handle) => {
                let (dir, entry) = if source.is_dir() {
                    (source.to_path_buf(), name.to_owned())
                } else {
                    (self.link_file(vm_id_hex, name, source)?, format!("{name}/{LINKED_FILE}"))
                };
                let (handle, name) = (Arc::clone(handle), name.to_owned());
                let attach = move || handle.attach_dir(&name, SharedDir { source: dir, read_only });
                run_blocking(attach).await?;
                (BINDS_TAG, entry)
            }
        };
        Ok((tag.to_owned(), entry))
    }

    /// Have the VMM no longer show its guest what it does as `name`.
    async fn withdraw(&self, vm_id_hex: &str, vmm: &VmmHandle, name: &str) -> FabricResult<()> {
        match vmm {
            VmmHandle::CoreVmm(socket) => self.core_vmm_driver.detach_share(socket, name.into()).await,
            VmmHandle::CloudHypervisor(vm_id) => self.slots.cloud_hypervisor().detach_bind(*vm_id, name).await,
            VmmHandle::Vz(handle) => {
                let (handle, shown) = (Arc::clone(handle), name.to_owned());
                run_blocking(move || handle.detach_dir(&shown)).await?;
                remove_links(&self.linked_files_dir(vm_id_hex).join(name))
            }
        }
    }

    /// Have the guest of the VM `vm_id_hex` of this host take over `network`.
    pub(crate) async fn configure_guest_network(&self, vm_id_hex: &str, network: GuestNetwork) -> FabricResult<()> {
        #[cfg(unix)]
        {
            self.tell_guest(vm_id_hex, &GuestAgentReq::ConfigureNetwork { network }).await
        }
        #[cfg(not(unix))]
        {
            let _ = (vm_id_hex, network);
            Err(FabricError::Unsupported("AF_VSOCK requires Unix".into()))
        }
    }

    #[cfg(unix)]
    async fn unmount_in_guest(&self, vm_id_hex: &str, target: String, root: Option<String>) -> FabricResult<()> {
        self.tell_guest(vm_id_hex, &GuestAgentReq::DetachBind { target, root }).await
    }

    #[cfg(not(unix))]
    async fn unmount_in_guest(&self, _vm_id_hex: &str, _target: String, _root: Option<String>) -> FabricResult<()> {
        Err(FabricError::Unsupported("AF_VSOCK requires Unix".into()))
    }

    #[cfg(unix)]
    async fn mount_in_guest(&self, vm_id_hex: &str, bind: GuestBind) -> FabricResult<()> {
        self.tell_guest(vm_id_hex, &GuestAgentReq::AttachBind { bind }).await
    }

    #[cfg(not(unix))]
    async fn mount_in_guest(&self, _vm_id_hex: &str, _bind: GuestBind) -> FabricResult<()> {
        Err(FabricError::Unsupported("AF_VSOCK requires Unix".into()))
    }

    fn linked_files_dir(&self, vm_id_hex: &str) -> PathBuf {
        self.config.state_dir.join("vz").join(format!("{vm_id_hex}-files"))
    }

    /// Make a directory with nothing but the file `source`, for a VMM that shows directories only. The file is linked, so the guest changes the file itself, and both have to be on one file system.
    fn link_file(&self, vm_id_hex: &str, name: &str, source: &Path) -> FabricResult<PathBuf> {
        let dir = self.linked_files_dir(vm_id_hex).join(name);
        fs::create_dir_all(&dir)
            .and_then(|()| fs::hard_link(source, dir.join(LINKED_FILE)))
            .map_err(|e| {
                FabricError::Unsupported(format!(
                    "link {} into {}, as Virtualization.framework shows directories only: {e}",
                    source.display(),
                    dir.display()
                ))
            })?;
        Ok(dir)
    }

    /// Remove the links that [`Self::link_file`] made for a VM. The files stay where they are linked from.
    pub(crate) fn remove_linked_files(&self, vm_id_hex: &str) -> FabricResult<()> {
        remove_links(&self.linked_files_dir(vm_id_hex))
    }

    /// Send the guest agent of a local VM a request that it answers with `Ack`.
    #[cfg(unix)]
    pub(crate) async fn tell_guest(&self, vm_id_hex: &str, request: &GuestAgentReq) -> FabricResult<()> {
        match self.send_guest_agent_rpc(vm_id_hex, request).await? {
            GuestAgentResp::Ack => Ok(()),
            GuestAgentResp::Error { message } => Err(FabricError::Transport(message)),
            other => Err(FabricError::Transport(format!(
                "unexpected answer of the guest: {other:?}"
            ))),
        }
    }
}

/// Remove a directory with links to files, if it is there. The files stay where they are linked from.
fn remove_links(dir: &Path) -> FabricResult<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(FabricError::Transport(format!("remove the linked files in {}: {e}", dir.display())))
        }
        _ => Ok(()),
    }
}

/// Run a call that waits for the VMM where that is allowed.
async fn run_blocking(call: impl FnOnce() -> Result<(), String> + Send + 'static) -> FabricResult<()> {
    tokio::task::spawn_blocking(call)
        .await
        .map_err(|e| FabricError::Transport(format!("call the VMM: {e}")))?
        .map_err(FabricError::Transport)
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;

    use fabric_schema::guest_rpc::{GuestExecId, GuestNeighbour};
    use fabric_schema::runtime::VcpuElasticityMode;
    use fabric_vmm::core_vmm::requests::{receive_request, write_frame};
    use fabric_vmm::core_vmm::{CoreVmmWorkerReq, CoreVmmWorkerResp};

    use crate::daemon::tests::{enrolled_pair, enrolled_pair_on, serve_fake_guest, track_fake_vm};
    use crate::daemon::{send_daemon_request, DaemonControlReq, DaemonControlResp, RemoteVmRoute};
    use crate::daemon_m21::tests::{SILICON, host_profile, origin_on};
    use crate::workspace::LocalHostCapabilities;

    fn token() -> Vec<SecretFile> {
        vec![SecretFile {
            name: "token".into(),
            value: b"not-for-peers".to_vec(),
        }]
    }

    #[tokio::test]
    async fn secrets_reach_a_guest_of_this_host_and_never_a_peer() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, peer] = &enrolled_pair(tmp.path()).await;
        let vsock = tmp.path().join("guest.sock");
        let mut guest = serve_fake_guest(&vsock, GuestExecId([7; 16]));
        let vm_id_hex = track_fake_vm(owner, [0xcd; 16], None, vsock).await;
        let request = DaemonControlReq::VmReplaceSecrets {
            vm_id_hex: vm_id_hex.clone(),
            secrets: token(),
        };

        let answer = send_daemon_request(owner.socket_path(), &request).await.unwrap();
        assert_eq!(answer, DaemonControlResp::Ack);
        let expected = GuestAgentReq::ReplaceSecrets { secrets: token() };
        assert_eq!(guest.recv().await.unwrap(), expected);

        let info = owner.vms.lock().await[&vm_id_hex].info.clone();
        let route = RemoteVmRoute {
            owner_node: "a".into(),
            connect_addr: owner.listen_addr().to_string(),
            info,
        };
        peer.remote_vms.lock().await.insert(vm_id_hex, route);
        let answer = send_daemon_request(peer.socket_path(), &request).await.unwrap();
        assert!(
            matches!(&answer, DaemonControlResp::Error { message } if message.contains("not encrypted")),
            "{answer:?}"
        );
        assert!(guest.try_recv().is_err(), "the guest was sent the secrets of a peer's request");
    }

    #[tokio::test]
    async fn a_guest_is_given_its_network_and_its_refusal_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, _] = &enrolled_pair(tmp.path()).await;
        let vsock = tmp.path().join("guest.sock");
        let mut guest = serve_fake_guest(&vsock, GuestExecId([7; 16]));
        let vm_id_hex = track_fake_vm(owner, [0xcd; 16], None, vsock).await;
        owner.configure_guest_network(&vm_id_hex, GuestNetwork::default()).await.unwrap_err();
        assert!(matches!(guest.recv().await.unwrap(), GuestAgentReq::ConfigureNetwork { .. }));
        let network = GuestNetwork { neighbours: vec![neighbour()], ..GuestNetwork::default() };
        owner.configure_guest_network(&vm_id_hex, network.clone()).await.unwrap();
        assert_eq!(guest.recv().await.unwrap(), GuestAgentReq::ConfigureNetwork { network });
    }

    /// Making a network namespace takes root.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "takes root"]
    async fn a_vm_that_stands_for_a_network_namespace_cannot_leave_this_host() {
        use crate::vm_slots::{SlotContent, SlotKind};

        let tmp = tempfile::tempdir().unwrap();
        let [owner, _] = &enrolled_pair(tmp.path()).await;
        let vmm = owner.slots.cloud_hypervisor();
        let content = SlotContent::Received { vm_name: "pod".into() };
        let vm_id = owner.slots.claim(SlotKind::CloudHypervisor, &content, 1, 1 << 27).await.unwrap();
        let vm_id_hex = track_fake_vm(owner, vm_id, None, tmp.path().join("guest.sock")).await;
        owner.check_can_leave_this_host(&vm_id_hex).await.unwrap();

        let name = format!("fabric-stays-{}", std::process::id());
        let namespace = |action: &str| {
            let done = std::process::Command::new("ip").args(["netns", action, &name]).status();
            assert!(done.unwrap().success());
        };
        namespace("add");
        let attached = vmm.attach_pod_network(vm_id, &Path::new("/run/netns").join(&name)).await;
        let refused = owner.check_can_leave_this_host(&vm_id_hex).await;
        owner.slots.release(vm_id).await.unwrap();
        namespace("delete");
        assert_eq!(attached.unwrap().taps, []);
        assert!(refused.unwrap_err().to_string().contains("network namespace"));
    }

    fn neighbour() -> GuestNeighbour {
        GuestNeighbour { address: [10, 1, 0, 1].into(), interface: "eth0".into(), mac: "02:00:00:00:00:09".into() }
    }

    /// Answer the requests to a worker of `core.vmm` on `socket` with `Ack`, passing each one on.
    pub(crate) fn serve_fake_worker(socket: &Path) -> std::sync::mpsc::Receiver<CoreVmmWorkerReq> {
        serve_fake_worker_with(socket, |_| CoreVmmWorkerResp::Ack)
    }

    /// The same as [`serve_fake_worker`], with the answers of `answer`.
    pub(crate) fn serve_fake_worker_with(
        socket: &Path,
        answer: fn(&CoreVmmWorkerReq) -> CoreVmmWorkerResp,
    ) -> std::sync::mpsc::Receiver<CoreVmmWorkerReq> {
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        let (seen, requests) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (request, _) = receive_request(&mut stream).unwrap();
                write_frame(&mut stream, &answer(&request)).unwrap();
                if seen.send(request).is_err() {
                    return;
                }
            }
        });
        requests
    }

    #[tokio::test]
    async fn a_guest_moves_by_what_it_was_given_and_not_by_what_its_host_has() {
        let tmp = tempfile::tempdir().unwrap();
        let host_caps = || LocalHostCapabilities {
            core_vmm_profile: Some(host_profile("linux", 4096, 25_000_000)),
            ..LocalHostCapabilities::probe()
        };
        let [owner, _peer] = &enrolled_pair_on(tmp.path(), [host_caps(), host_caps()]).await;
        let vm_id_hex = track_fake_vm(owner, [0xcd; 16], Some("wide"), tmp.path().join("guest.sock")).await;
        let socket = tmp.path().join("worker.sock");
        let _worker = serve_fake_worker_with(&socket, |request| match request {
            CoreVmmWorkerReq::HostProfile => {
                let mut profile = host_profile("linux", 4096, 25_000_000);
                profile.guest_cpu.as_mut().unwrap().vcpus = 9;
                CoreVmmWorkerResp::HostProfile(Box::new(profile))
            }
            _ => CoreVmmWorkerResp::Ack,
        });
        {
            let mut vms = owner.vms.lock().await;
            let vm = vms.get_mut(&vm_id_hex).unwrap();
            vm.live_core_vmm_sock = Some(socket);
            vm.guest_origin = Some(origin_on(SILICON, VcpuElasticityMode::Fixed));
        }
        let peer = owner.peer_entries().await.remove(0);
        let refused = owner.vm_migrate_live_core_vmm(&vm_id_hex, &peer).await.unwrap_err();
        assert!(refused.to_string().contains("9 vCPUs"), "{refused}");
    }

    #[tokio::test]
    async fn a_bind_is_shown_by_the_vmm_and_mounted_by_the_guest_and_keeps_the_vm_here() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, peer] = &enrolled_pair(tmp.path()).await;
        let vsock = tmp.path().join("guest.sock");
        let mut guest = serve_fake_guest(&vsock, GuestExecId([7; 16]));
        let vm_id_hex = track_fake_vm(owner, [0xcd; 16], Some("bound"), vsock).await;
        let source = tmp.path().canonicalize().unwrap().join("source");
        fs::create_dir(&source).unwrap();
        let attach = |vm_id_hex: &str, source: &Path, target: &str| DaemonControlReq::VmAttachBind {
            vm_id_hex: vm_id_hex.into(),
            source: source.to_str().unwrap().into(),
            target: target.into(),
            read_only: true,
            root: Some("/image".into()),
        };
        let refusal = |answer: DaemonControlResp| match answer {
            DaemonControlResp::Error { message } => message,
            other => panic!("not refused: {other:?}"),
        };
        let ask = |request| async move { send_daemon_request(owner.socket_path(), &request).await.unwrap() };

        let refused = refusal(ask(attach(&vm_id_hex, &source, "/data")).await);
        assert!(refused.contains("does not run a guest"), "{refused}");

        let socket = tmp.path().join("worker.sock");
        let worker = serve_fake_worker(&socket);
        owner.vms.lock().await.get_mut(&vm_id_hex).unwrap().live_core_vmm_sock = Some(socket);
        for (source, why) in [(Path::new("relative"), "absolute"), (&source.join("absent"), "absent")] {
            let refused = refusal(ask(attach(&vm_id_hex, source, "/data")).await);
            assert!(refused.contains(why), "{refused}");
        }

        // What the guest does not mount is not shown any longer, and does not keep the VM here.
        refusal(ask(attach(&vm_id_hex, &source, "/refused")).await);
        let shown = worker.recv().unwrap();
        assert!(matches!(&shown, CoreVmmWorkerReq::AttachShare { name, .. } if name == "bind0"), "{shown:?}");
        let withdrawn = worker.recv().unwrap();
        assert!(matches!(&withdrawn, CoreVmmWorkerReq::DetachShare { name } if name == "bind0"), "{withdrawn:?}");
        guest.recv().await.unwrap();
        owner.check_can_leave_this_host(&vm_id_hex).await.unwrap();

        assert_eq!(ask(attach(&vm_id_hex, &source, "/data")).await, DaemonControlResp::Ack);
        let CoreVmmWorkerReq::AttachShare { name, source: shown, read_only } = worker.recv().unwrap() else {
            panic!("the VMM was not asked to show the source")
        };
        assert_eq!((name.as_str(), Path::new(&shown), read_only), ("bind1", source.as_path(), true));
        let expected = GuestBind {
            tag: BINDS_TAG.into(),
            entry: "bind1".into(),
            target: "/data".into(),
            root: Some("/image".into()),
            read_only: true,
        };
        assert_eq!(guest.recv().await.unwrap(), GuestAgentReq::AttachBind { bind: expected });

        let info = owner.vms.lock().await[&vm_id_hex].info.clone();
        let route = RemoteVmRoute {
            owner_node: "a".into(),
            connect_addr: owner.listen_addr().to_string(),
            info,
        };
        peer.remote_vms.lock().await.insert(vm_id_hex.clone(), route);
        let request = attach(&vm_id_hex, &source, "/data");
        let refused = refusal(send_daemon_request(peer.socket_path(), &request).await.unwrap());
        assert!(refused.contains("does not have the files"), "{refused}");
        let migrate = DaemonControlReq::VmMigrate { vm_id_hex: vm_id_hex.clone(), target_peer: "b".into() };
        for daemon in [owner, peer] {
            let refused = refusal(send_daemon_request(daemon.socket_path(), &migrate).await.unwrap());
            assert!(refused.contains("stays on this host"), "{refused}");
        }
        let refused = owner.vm_shadow_enable("bound", "b", 250, true, false).await.unwrap_err();
        assert!(refused.to_string().contains("stays on this host"), "{refused}");
        assert!(owner.vms.lock().await.contains_key(&vm_id_hex));
    }

    #[tokio::test]
    async fn a_refused_bind_that_the_vmm_does_not_take_back_keeps_the_vm_here() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, _] = &enrolled_pair(tmp.path()).await;
        let vsock = tmp.path().join("guest.sock");
        let _guest = serve_fake_guest(&vsock, GuestExecId([7; 16]));
        let vm_id_hex = track_fake_vm(owner, [0xcd; 16], None, vsock).await;
        let socket = tmp.path().join("worker.sock");
        let worker = serve_fake_worker_with(&socket, |request| match request {
            CoreVmmWorkerReq::DetachShare { .. } => CoreVmmWorkerResp::Error("in use".into()),
            _ => CoreVmmWorkerResp::Ack,
        });
        owner.vms.lock().await.get_mut(&vm_id_hex).unwrap().live_core_vmm_sock = Some(socket);
        let bind = BindRequest {
            source: tmp.path().into(),
            target: "/refused".into(),
            read_only: true,
            root: None,
        };
        owner.vm_attach_bind(&vm_id_hex, bind).await.unwrap_err();
        assert!(matches!(worker.recv().unwrap(), CoreVmmWorkerReq::AttachShare { .. }));
        assert!(matches!(worker.recv().unwrap(), CoreVmmWorkerReq::DetachShare { .. }));
        let refused = owner.check_can_leave_this_host(&vm_id_hex).await.unwrap_err();
        assert!(refused.to_string().contains("stays on this host"), "{refused}");
    }

    #[tokio::test]
    async fn a_vm_whose_last_bind_was_detached_can_leave_this_host() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, _] = &enrolled_pair(tmp.path()).await;
        let vsock = tmp.path().join("guest.sock");
        let mut guest = serve_fake_guest(&vsock, GuestExecId([7; 16]));
        let vm_id_hex = track_fake_vm(owner, [0xcd; 16], None, vsock).await;
        let socket = tmp.path().join("worker.sock");
        let worker = serve_fake_worker(&socket);
        owner.vms.lock().await.get_mut(&vm_id_hex).unwrap().live_core_vmm_sock = Some(socket.clone());
        let ask = |request| async move { send_daemon_request(owner.socket_path(), &request).await.unwrap() };
        let detach = |target: &str, root: Option<&str>| DaemonControlReq::VmDetachBind {
            vm_id_hex: vm_id_hex.clone(),
            target: target.into(),
            root: root.map(Into::into),
        };
        for (target, root) in [("/data", Some("/one")), ("/data", Some("/two")), ("/data", Some("/one")), ("/busy", None), ("/late", None)] {
            let attach = DaemonControlReq::VmAttachBind {
                vm_id_hex: vm_id_hex.clone(),
                source: tmp.path().to_str().unwrap().into(),
                target: target.into(),
                read_only: false,
                root: root.map(Into::into),
            };
            assert_eq!(ask(attach).await, DaemonControlResp::Ack);
            worker.recv().unwrap();
            guest.recv().await.unwrap();
        }

        for (target, root) in [("/data", None), ("/other", Some("/one"))] {
            let answer = ask(detach(target, root)).await;
            assert!(matches!(&answer, DaemonControlResp::Error { message } if message.contains("nothing")), "{answer:?}");
        }
        // The last one at a target goes first.
        for (root, name) in [("/one", "bind2"), ("/one", "bind0"), ("/two", "bind1")] {
            assert_eq!(ask(detach("/data", Some(root))).await, DaemonControlResp::Ack);
            let expected = GuestAgentReq::DetachBind { target: "/data".into(), root: Some(root.into()) };
            assert_eq!(guest.recv().await.unwrap(), expected);
            let withdrawn = worker.recv().unwrap();
            assert!(matches!(&withdrawn, CoreVmmWorkerReq::DetachShare { name: shown } if shown == name), "{withdrawn:?}");
            assert!(owner.check_can_leave_this_host(&vm_id_hex).await.is_err());
        }

        // What the guest keeps is shown to it for as long.
        assert!(matches!(ask(detach("/busy", None)).await, DaemonControlResp::Error { .. }));
        guest.recv().await.unwrap();
        assert!(worker.try_recv().is_err(), "the VMM stopped showing what the guest has mounted");
        owner.set_bind_state(&vm_id_hex, "bind3", Some(BindState::Attaching)).await;
        assert!(matches!(ask(detach("/busy", None)).await, DaemonControlResp::Error { .. }));
        assert!(guest.try_recv().is_err(), "the guest was asked for what it does not have yet");

        // The guest is not asked twice for one that the VMM failed to withdraw.
        owner.vms.lock().await.get_mut(&vm_id_hex).unwrap().live_core_vmm_sock = Some(tmp.path().join("gone"));
        assert!(matches!(ask(detach("/late", None)).await, DaemonControlResp::Error { .. }));
        guest.recv().await.unwrap();
        owner.vms.lock().await.get_mut(&vm_id_hex).unwrap().live_core_vmm_sock = Some(socket);
        owner.set_bind_state(&vm_id_hex, "bind3", Some(BindState::Unmounted)).await;
        for (target, name) in [("/late", "bind4"), ("/busy", "bind3")] {
            assert!(owner.check_can_leave_this_host(&vm_id_hex).await.is_err());
            assert_eq!(ask(detach(target, None)).await, DaemonControlResp::Ack);
            let withdrawn = worker.recv().unwrap();
            assert!(matches!(&withdrawn, CoreVmmWorkerReq::DetachShare { name: shown } if shown == name), "{withdrawn:?}");
        }
        assert!(guest.try_recv().is_err(), "the guest was asked again");
        owner.check_can_leave_this_host(&vm_id_hex).await.unwrap();
    }

    #[tokio::test]
    async fn a_vm_that_is_being_copied_to_another_host_is_given_no_bind() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, _] = &enrolled_pair(tmp.path()).await;
        let vm_id_hex = track_fake_vm(owner, [0xcd; 16], Some("moving"), tmp.path().join("none")).await;
        owner.vms.lock().await.get_mut(&vm_id_hex).unwrap().live_core_vmm_sock = Some("none".into());
        let copy = owner.begin_vm_migration_guard("moving").unwrap();
        assert!(owner.reserve_bind(&vm_id_hex, "/data", None).await.is_err());
        drop(copy);
        assert_eq!(owner.reserve_bind(&vm_id_hex, "/data", None).await.unwrap().1, "bind0");
    }

    #[tokio::test]
    async fn a_linked_file_is_the_file_itself_and_outlives_its_link() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, _] = &enrolled_pair(tmp.path()).await;
        let source = tmp.path().join("source");
        fs::write(&source, "one").unwrap();
        let dir = owner.link_file("vm", "bind0", &source).unwrap();
        fs::write(dir.join(LINKED_FILE), "two").unwrap();
        assert_eq!(fs::read_to_string(&source).unwrap(), "two");
        owner.remove_linked_files("vm").unwrap();
        assert!(!dir.exists() && source.exists());
        owner.remove_linked_files("vm").unwrap();
    }

    #[test]
    fn a_secret_is_not_in_the_debug_form_of_a_request() {
        let request = DaemonControlReq::VmReplaceSecrets {
            vm_id_hex: "vm".into(),
            secrets: token(),
        };
        let shown = format!("{request:?}");
        assert!(shown.contains("token") && shown.contains("13"), "{shown}");
        let digits = format!("{:?}", token()[0].value);
        assert!(!shown.contains("not-for-peers") && !shown.contains(digits.trim_matches(['[', ']'])));
    }
}
