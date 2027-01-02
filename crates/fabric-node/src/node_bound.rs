//! Moves of `core.kvm` sessions to other hosts, and the devices that this host passes through to them (Architecture Section 6.3).
//!
//! A move carries every part of a session, and the session ends here only once all of them have arrived:
//!
//! - The VMM itself carries the state of the VM and of its devices, with its snapshot and restore. It can also send a VM by itself, but the configuration that it then sends keeps the paths of this host, which the other host does not have.
//! - Rounds of changed pages carry the memory, while the VM runs.
//! - `fabricd` carries the changed blocks of the disk, the files of the workspace, the memory in swap, and the address.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::node_bound::{KvmNodeBoundHandler, SessionMover};
use tokio::sync::mpsc;

use crate::daemon::{FabricDaemon, hex_encode};

/// How long a guest has to let go of a device.
const UNPLUG_TIMEOUT: Duration = Duration::from_secs(30);

/// The size of the disk image at `path`, or 0 when there is none, as for a VM whose root is not a file of this host.
pub(crate) fn size_of_disk(path: &Path) -> FabricResult<u64> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(metadata.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(FabricError::Transport(format!("size of the disk {}: {e}", path.display()))),
    }
}

#[async_trait]
impl SessionMover for FabricDaemon {
    async fn move_session(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<()> {
        let vm_id = self.slots.kvm_vm(session_id).await?;
        self.vm_migrate_local_live(&hex_encode(&vm_id), &hex_encode(&target_host.0)).await?;
        Ok(())
    }

    async fn suspend_standby(&self, session_id: [u8; 16]) -> FabricResult<()> {
        let vm_id = self.slots.kvm_vm(session_id).await?;
        let vm_id_hex = hex_encode(&vm_id);
        let vm = self.vms.lock().await.get(&vm_id_hex).map(|vm| vm.info.vm_name.clone());
        let Some(vm_name) = vm else {
            // Its VMM has a slot here, but nothing has started it.
            return Ok(());
        };
        let vm_name = vm_name.unwrap_or(vm_id_hex);
        let standby = {
            let sessions = self.shadow_sessions.lock().await;
            sessions.get(&vm_name).filter(|st| st.is_renewed(&st.mig_id)).map(|st| SuspendedStandby {
                peer: st.shadow_peer.clone(),
                epoch_ms: st.epoch_ms,
                writable_layer2: st.writable_layer2,
                bmc_pdu_fence: st.bmc_pdu_fence,
            })
        };
        self.disarm_active_shadow_session(&vm_name, "node-bound-lease").await?;
        if let Some(standby) = standby {
            self.suspended_standbys().insert(vm_id, standby);
        }
        Ok(())
    }

    async fn resume_standby(&self, session_id: [u8; 16]) {
        let Ok(vm_id) = self.slots.kvm_vm(session_id).await else {
            // The VM has ended, and its standby with it.
            return;
        };
        let Some(standby) = self.forget_suspended_standby(vm_id) else { return };
        let daemon = self.clone();
        tokio::spawn(async move {
            let vm = hex_encode(&vm_id);
            let SuspendedStandby { peer, epoch_ms, writable_layer2, bmc_pdu_fence } = standby;
            if let Err(e) = daemon.vm_shadow_enable(&vm, &peer, epoch_ms, writable_layer2, bmc_pdu_fence).await {
                eprintln!("fabricd: microVM {vm} has no standby after it yielded its devices: {e}");
            }
        });
    }
}

/// What an operator asked for in a session that a device has suspended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SuspendedStandby {
    peer: String,
    epoch_ms: u64,
    writable_layer2: bool,
    bmc_pdu_fence: bool,
}

impl FabricDaemon {
    fn suspended_standbys(&self) -> MutexGuard<'_, BTreeMap<[u8; 16], SuspendedStandby>> {
        // Every change to the map is one insertion or removal, so a panic leaves none half done.
        self.suspended_standbys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The standby that a device of the VM `vm_id` suspended, which nothing brings back after this.
    pub(crate) fn forget_suspended_standby(&self, vm_id: [u8; 16]) -> Option<SuspendedStandby> {
        self.suspended_standbys().remove(&vm_id)
    }

    /// Passes devices of this host through to its `core.kvm` sessions, and moves the sessions that hold none.
    ///
    /// Its requests to yield a device fail, because no guest takes them.
    pub fn node_bound(&self) -> KvmNodeBoundHandler {
        let (yields, _) = mpsc::unbounded_channel();
        KvmNodeBoundHandler::new(Arc::clone(self.slots.kvm()), Arc::new(self.clone()), yields, UNPLUG_TIMEOUT)
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use fabric_schema::clock::BootTime;
    use fabric_schema::lease::Digest32;
    use fabric_schema::runtime::VcpuElasticityMode;
    use fabric_traits::NodeBoundHandler;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    use super::*;
    use crate::daemon::tests::{enrolled_pair, enrolled_pair_on, track_fake_vm};
    use crate::daemon::{PeerFrameOp, RemoteVmMigrateReq, sign_peer_frame};
    use crate::daemon_m20::{LiveMigCutoverReq, LiveMigStaging, ShadowSessionState};
    use crate::daemon_m21::tests::{SILICON, host_profile, origin_on};
    use crate::daemon_m21::{CoreVmmMigCutoverReq, CoreVmmMigStaging};
    use crate::membership::tests::{OTHER_FABRIC, peer_like};
    use crate::vm_slots::{SlotContent, SlotKind};
    use crate::peer_paths::tests::all_near;
    use crate::workspace::{LocalHostCapabilities, WorkspaceBundleManifest, WorkspaceFileEntry};

    const GPU: &str = "0000:41:00.0";

    /// The path of the API socket has to fit in a socket address, which the default directory of macOS leaves no room for.
    pub(crate) fn short_dir() -> tempfile::TempDir {
        tempfile::tempdir_in("/tmp").unwrap()
    }

    /// The slot of a VM of `daemon` that no VMM runs.
    async fn slot(daemon: &FabricDaemon) -> [u8; 16] {
        let content = SlotContent::Received { vm_name: "app".into() };
        daemon.slots.claim(SlotKind::CloudHypervisor, &content, 1, 1 << 30).await.unwrap()
    }

    /// The VM `app` of `daemon` and its session. Its VMM plugs in every device, and has let go of it when asked.
    pub(crate) async fn app(daemon: &FabricDaemon) -> (String, [u8; 16]) {
        app_with_info(daemon, "{}").await
    }

    /// The same as [`app`], with `info` as the answer of its VMM to every question.
    async fn app_with_info(daemon: &FabricDaemon, info: &'static str) -> (String, [u8; 16]) {
        let vm = slot(daemon).await;
        let dir = daemon.slots.cloud_hypervisor().slot_dir(vm).await.unwrap();
        let api = UnixListener::bind(dir.join("ch-api.sock")).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = api.accept().await.unwrap();
                let mut request = Vec::new();
                let is_whole = |request: &[u8]| {
                    // A question has no body.
                    let end: &[u8] = if request.starts_with(b"GET ") { b"\r\n\r\n" } else { b"}" };
                    request.ends_with(end)
                };
                while !is_whole(&request) {
                    stream.read_buf(&mut request).await.unwrap();
                }
                let length = info.len();
                let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{info}");
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let id = track_fake_vm(daemon, vm, Some("app"), dir.join("vsock.sock")).await;
        (id, daemon.slots.kvm_session(vm).await.unwrap())
    }

    async fn is_here(daemon: &FabricDaemon, vm: &str, session: [u8; 16]) -> bool {
        daemon.vms.lock().await.contains_key(vm) && daemon.slots.kvm_vm(session).await.is_ok()
    }

    #[tokio::test]
    async fn a_vm_that_holds_a_device_does_not_move() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (vm, session) = app(a).await;
        let devices = a.node_bound();
        devices.vfio_hotplug(session, GPU, true).await.unwrap();

        let asked_by_peer = RemoteVmMigrateReq { vm_id_hex: vm.clone(), target_peer: "b".into() };
        let asked_by_peer = minicbor::to_vec(asked_by_peer).unwrap();
        let frame = sign_peer_frame(b.identity(), 1, PeerFrameOp::VmMigrateRemote, asked_by_peer);
        for refused in [
            a.vm_migrate(&vm, "b").await.map(drop),
            a.handle_peer_envelope(frame).await.map(drop),
            devices.evacuate_to_host(session, b.identity().host_id).await,
            // It would lose the device in the same way if it stopped to start on a connection.
            a.vm_dormant(&vm).await,
        ] {
            let names_device = matches!(&refused, Err(FabricError::HeldNodeBound(why)) if why.contains(GPU));
            assert!(names_device, "{refused:?}");
        }
        assert!(is_here(a, &vm, session).await);
        // Another handler of the same host knows of it too.
        assert!(a.node_bound().block_dormant_if_held(session).await.unwrap());
    }

    #[tokio::test]
    async fn a_session_that_cannot_move_stays() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (vm, session) = app(a).await;

        // The VMM of this VM answers nothing that a live move needs, and the mover is only asked to move it live.
        let failed = a.node_bound().evacuate_to_host(session, b.identity().host_id).await;
        assert!(matches!(failed, Err(FabricError::Unsupported(_))), "{failed:?}");
        let nobody = a.node_bound().evacuate_to_host(session, HostId([9; 32])).await;
        assert!(matches!(nobody, Err(FabricError::NotFound(_))), "{nobody:?}");
        assert!(is_here(a, &vm, session).await);
    }

    #[tokio::test]
    async fn no_guest_takes_a_request_to_yield_a_device() {
        let tmp = short_dir();
        let [a, _] = &enrolled_pair(tmp.path()).await;
        let sent = a.node_bound().emit_resource_yield("gpu/0", "idle").await;
        assert!(matches!(sent, Err(FabricError::InvalidState(_))), "{sent:?}");
    }

    /// The VM `app` that `source_host` moves to `daemon`, of which nothing has arrived yet.
    pub(crate) async fn staged_app(daemon: &FabricDaemon, source_host: HostId, for_shadow: bool) -> LiveMigStaging {
        let vm = slot(daemon).await;
        let dir = daemon.slots.cloud_hypervisor().slot_dir(vm).await.unwrap();
        LiveMigStaging {
            source_host,
            for_shadow,
            dst_vm_id: vm,
            room: daemon.admit_guest(None, 1, 4096).await.unwrap(),
            dst_vm_id_hex: hex_encode(&vm),
            vm_name: "app".into(),
            vcpus: 1,
            memory_bytes: 4096,
            disk_size: 0,
            workspace_id: None,
            persistent: false,
            enable_gpu: false,
            snap_dir: dir.join("snapshot"),
            disk_path: None,
            workspace_dir: dir.join("workspace"),
            virtiofs_socks: Vec::new(),
            net_taps: Vec::new(),
            vsock_socket: dir.join("vsock.sock"),
            fleet_socket: dir.join("fleet.sock"),
            fleet_listener: None,
            serial_log: dir.join("serial.log"),
        }
    }

    /// The same as [`staged_app`], of a VM that `core.vmm` runs.
    pub(crate) async fn staged_core_vmm_app(daemon: &FabricDaemon, source_host: HostId, for_shadow: bool) -> CoreVmmMigStaging {
        let dir = daemon.config.state_dir.join("slot");
        CoreVmmMigStaging {
            source_host,
            dst_vm_id: [5; 16],
            room: daemon.admit_guest(None, 1, 4096).await.unwrap(),
            dst_vm_id_hex: hex_encode(&[5; 16]),
            vm_name: "app".into(),
            vcpus: 1,
            memory_bytes: 4096,
            disk_size: 0,
            workspace_id: None,
            persistent: false,
            unmodified: false,
            enable_gpu: false,
            cmdline: String::new(),
            snap_dir: dir.join("snapshot"),
            api_socket: dir.join("api.sock"),
            disk_path: None,
            workspace_dir: dir.join("workspace"),
            vsock_socket: dir.join("vsock.sock"),
            net_socket: dir.join("net.sock"),
            fleet_socket: None,
            fleet_listener: None,
            serial_log: dir.join("serial.log"),
            last_request_boot_ms: BootTime::now().as_millis(),
            for_shadow,
            origin: origin_on("a", VcpuElasticityMode::Fixed),
        }
    }

    /// A workspace with one file, of which no host has the bytes.
    fn lost_workspace() -> WorkspaceBundleManifest {
        let file = WorkspaceFileEntry {
            rel_path: "file".into(),
            mode: 0o644,
            digest: Digest32([0xab; 32]),
            size_bytes: 4,
            owner: None,
        };
        WorkspaceBundleManifest::new(None, None, Some(Vec::new()), vec![file])
    }

    #[tokio::test]
    async fn a_vm_whose_workspace_does_not_arrive_does_not_start_here() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let staging = staged_app(b, a.identity().host_id, false).await;
        let vm = staging.dst_vm_id;
        b.live_mig_staging.lock().await.insert("move".into(), staging);
        let cutover = LiveMigCutoverReq {
            mig_id: "move".into(),
            final_ram_pages: Vec::new(),
            dirty_disk_blocks: Vec::new(),
            config_json: b"{}".to_vec(),
            state_json: b"{}".to_vec(),
            workspace_manifest: Some(lost_workspace()),
            checkpoint_digest: Digest32([0; 32]),
            gpu: None,
        };
        let cutover = minicbor::to_vec(cutover).unwrap();
        let frame = sign_peer_frame(a.identity(), 1, PeerFrameOp::LiveMigCutover, cutover);
        let refused = b.handle_peer_envelope(frame).await.map(drop).unwrap_err();
        assert!(refused.to_string().contains(&"ab".repeat(32)), "{refused}");
        assert!(b.vms.lock().await.is_empty());
        // The slot has gone with it.
        assert!(matches!(b.slots.release(vm).await, Err(FabricError::NotFound(_))));
    }

    #[tokio::test]
    async fn a_core_vmm_whose_workspace_does_not_arrive_stays_with_its_source() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let staging = staged_core_vmm_app(b, a.identity().host_id, false).await;
        b.core_vmm_mig_staging.lock().await.insert("move".into(), staging);
        let cutover = CoreVmmMigCutoverReq {
            mig_id: "move".into(),
            final_ram_pages: Vec::new(),
            dirty_disk_blocks: Vec::new(),
            state_cbor: Vec::new(),
            workspace_manifest: Some(lost_workspace()),
            checkpoint_digest: Digest32([0; 32]),
            gpu: None,
        };
        let cutover = minicbor::to_vec(cutover).unwrap();
        let frame = sign_peer_frame(a.identity(), 1, PeerFrameOp::CoreVmmMigCutover, cutover);
        let refused = b.handle_peer_envelope(frame).await.map(drop).unwrap_err();
        assert!(refused.to_string().contains(&"ab".repeat(32)), "{refused}");
        assert!(b.vms.lock().await.is_empty());
        // It is still there for the task that removes what is left of a move.
        assert!(b.core_vmm_mig_staging.lock().await.contains_key("move"));
    }

    /// Two hosts and a witness at a direct link, which declare these storage domains.
    async fn three_near_hosts(dir: &Path, domains: [Option<&str>; 3]) -> [FabricDaemon; 2] {
        let [of_a, of_b, of_witness] = domains.map(|name| name.map(str::to_owned));
        let host_caps = |storage_domain| LocalHostCapabilities {
            storage_domain,
            core_vmm_profile: Some(host_profile("linux", 4096, 25_000_000)),
            ..LocalHostCapabilities::probe()
        };
        let [mut a, b] = enrolled_pair_on(dir, [host_caps(of_a), host_caps(of_b)]).await;
        all_near(&mut a);
        let mut peers = a.peers.lock().await;
        let mut witness = peers[&b.identity().host_id].clone();
        witness.meta.host_id = HostId([9; 32]);
        witness.meta.node_name = "witness".into();
        witness.meta.storage_domain = of_witness;
        peers.insert(witness.meta.host_id, witness);
        drop(peers);
        [a, b]
    }

    const APART: [Option<&str>; 3] = [Some("x"), Some("y"), Some("z")];

    /// Why `vm` of `daemon` gets no standby on `b`.
    async fn no_standby(daemon: &FabricDaemon, vm: &str, writable: bool) -> String {
        daemon.vm_shadow_enable(vm, "b", 200, writable, true).await.unwrap_err().to_string()
    }

    #[tokio::test]
    async fn a_vm_with_encrypted_memory_or_a_device_gets_no_standby() {
        for (info, has_device, why) in [
            (r#"{"config":{"platform":{"sev_snp":true}}}"#, false, "confidential"),
            ("{}", true, "node-bound"),
        ] {
            let tmp = short_dir();
            let [a, _b] = &three_near_hosts(tmp.path(), APART).await;
            let (vm, session) = app_with_info(a, info).await;
            a.vms.lock().await.get_mut(&vm).unwrap().live_ch = true;
            if has_device {
                a.node_bound().vfio_hotplug(session, GPU, true).await.unwrap();
            }
            let refused = no_standby(a, &vm, false).await;
            assert!(refused.contains(why), "{refused}");
        }
    }

    #[tokio::test]
    async fn only_declared_storage_domains_count_for_a_writable_standby() {
        for (domains, is_admitted) in [
            ([None; 3], false),
            ([Some("x"), Some("y"), None], false),
            ([Some("x"), Some("y"), Some("y")], false),
            (APART, true),
        ] {
            for core_vmm in [false, true] {
                let tmp = short_dir();
                let [a, _b] = &three_near_hosts(tmp.path(), domains).await;
                let (vm, _) = app(a).await;
                {
                    let mut vms = a.vms.lock().await;
                    let vm = vms.get_mut(&vm).unwrap();
                    vm.live_ch = !core_vmm;
                    vm.guest_origin = core_vmm.then(|| origin_on(SILICON, VcpuElasticityMode::Fixed));
                    // No worker listens there, which is found out after the admission.
                    vm.live_core_vmm_sock = core_vmm.then(|| tmp.path().join("no-worker.sock"));
                }
                if core_vmm {
                    let primary = ("a", a.identity().host_id);
                    let before = ShadowSessionState::new("app", "before", "active", primary, "b");
                    a.shadow_sessions.lock().await.insert("app".into(), before);
                }
                let refused = no_standby(a, &vm, true).await;
                assert_eq!(refused.contains("storage domains"), !is_admitted, "{domains:?}: {refused}");
                assert_eq!(refused.contains("falling back to T_max"), !is_admitted, "{domains:?}: {refused}");
                assert_eq!(a.shadow_sessions.lock().await.len(), usize::from(core_vmm), "only the shadow from before is left");
            }
        }
    }

    /// Give `daemon` a near host `stranger` of another fabric, which declares the storage domain `domain`.
    async fn meet_stranger(daemon: &FabricDaemon, domain: &str) {
        let like = daemon.resolve_target_peer("b").await.unwrap();
        let mut stranger = peer_like(&like, "stranger", 7, OTHER_FABRIC);
        stranger.meta.storage_domain = Some(domain.into());
        daemon.add_peer(stranger).await;
    }

    #[tokio::test]
    async fn a_host_of_another_fabric_neither_stops_a_standby_nor_makes_up_for_a_missing_host() {
        for (domains, has_witness, writable, why) in [
            (APART, true, true, None),
            ([Some("x"), Some("y"), None], true, true, Some("storage domains")),
            (APART, false, false, Some("witness domains")),
        ] {
            let tmp = short_dir();
            let [a, _b] = &three_near_hosts(tmp.path(), domains).await;
            if !has_witness {
                a.peers.lock().await.remove(&HostId([9; 32]));
            }
            meet_stranger(a, "elsewhere").await;
            let (vm, _) = app(a).await;
            a.vms.lock().await.get_mut(&vm).unwrap().live_ch = true;
            let refused = no_standby(a, &vm, writable).await;
            match why {
                Some(why) => assert!(refused.contains(why), "{refused}"),
                // What is admitted fails later, because its VMM answers nothing of use.
                None => assert!(!refused.contains("leave its fabric") && !refused.contains("domains"), "{refused}"),
            }
        }
    }

    #[tokio::test]
    async fn a_standby_in_another_fabric_is_refused_before_the_last_one_ends() {
        let tmp = short_dir();
        let [a, _b] = &three_near_hosts(tmp.path(), APART).await;
        meet_stranger(a, "elsewhere").await;
        let (vm, _) = app(a).await;
        a.vms.lock().await.get_mut(&vm).unwrap().live_ch = true;
        let before = ShadowSessionState {
            // No voter has to agree any more that it ends.
            degraded_reason: Some("test".into()),
            ..ShadowSessionState::new("app", "before", "active", ("a", a.identity().host_id), "b")
        };
        a.shadow_sessions.lock().await.insert("app".into(), before);
        let refused = a.vm_shadow_enable(&vm, "stranger", 200, false, true).await.unwrap_err().to_string();
        assert!(refused.contains("leave its fabric"), "{refused}");
        assert!(a.shadow_sessions.lock().await.contains_key("app"));
    }

    #[tokio::test]
    async fn a_power_fence_does_not_stand_for_a_witness() {
        let tmp = short_dir();
        let [a, _b] = &three_near_hosts(tmp.path(), APART).await;
        a.peers.lock().await.remove(&HostId([9; 32]));
        let (vm, _) = app(a).await;
        a.vms.lock().await.get_mut(&vm).unwrap().live_ch = true;
        let refused = no_standby(a, &vm, false).await;
        assert!(refused.contains("witness domains"), "{refused}");
    }
}
