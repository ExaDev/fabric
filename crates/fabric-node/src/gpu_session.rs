//! Commands of a guest that need a GPU. `devlease` decides how each one reaches it, `remexec` follows that decision, and this module offers the GPUs and is the session that the command belongs to.
//!
//! A command that gets a device passed through is started by its guest and not by this host. The guest starts it with the user, the terminal and the signals that it has. This host could take none of them from the request, because every user of the guest can write one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use devlease::gpu_policy::{
    CudaApiSurface, GpuApi, GpuBinding, GpuOffer, GpuSession, GpuWorkload, decide_gpu_dispatch,
};
use devlease::scan_sysfs_pci_dir;
use fabric_schema::gpu::{GpuDispatchDecision, GpuDispatchPath};
use fabric_schema::guest_rpc::GuestFleetResp;
use fabric_schema::identity::HostId;
use fabric_schema::runtime::{
    AttestationProfile, IsolationClass, LivenessAndIdleSource, RuntimeCapabilities, RuntimeId,
};
use fabric_traits::{ExecSpec, FabricError, FabricResult, NodeBoundHandler};
use remexec::gpu::{GpuSessionRunner, SessionGpu, run_gpu_exec};
use remexec::peer::ExecOutput;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;

use crate::daemon::{ExecRunPayload, FabricDaemon, RemoteExecOutcome, hex_encode, write_framed_bytes};
use crate::daemon_m19::host_matches_gpu_backend;
use crate::offload::{GUEST_ATTESTATION, PeerCommand, WORKSPACE, exec_spec, gpu_sandbox_of};

/// Most time that a command in the sandbox of a host gets.
const GPU_COMMAND_SECS: u64 = 300;

/// The driver of a device that its host has set aside for microVMs.
const PASSTHROUGH_DRIVER: &str = "vfio-pci";

/// The connection over which a guest asked for a command.
pub(crate) trait GuestConnection: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> GuestConnection for T {}

/// A command that needs a GPU, as a guest asks for it.
#[derive(Debug, Clone)]
pub(crate) struct GpuCommand {
    /// The host that it has to run on, if the guest names one.
    pub(crate) peer: Option<String>,
    /// `cuda` or `metal`.
    pub(crate) backend: String,
    pub(crate) argv: Vec<String>,
    pub(crate) sync_workspace: bool,
}

/// A device of this host that a session has.
#[derive(Debug)]
struct Claim {
    bdf: String,
    /// How many commands of the session use it. Locked while it is plugged in or unplugged, so that no command finds it halfway.
    commands: AsyncMutex<usize>,
}

type Claims = BTreeMap<[u8; 16], Arc<Claim>>;

/// The devices of this host that sessions get for their commands.
#[derive(Debug)]
pub(crate) struct GpuDevices {
    /// The PCI devices of this host in sysfs.
    pci_dir: PathBuf,
    /// By session. One that its guest did not let go of stays here without a command.
    claims: Mutex<Claims>,
}

impl Default for GpuDevices {
    fn default() -> Self {
        Self::in_dir("/sys/bus/pci/devices".into())
    }
}

impl GpuDevices {
    pub(crate) const fn in_dir(pci_dir: PathBuf) -> Self {
        Self { pci_dir, claims: Mutex::new(BTreeMap::new()) }
    }

    fn claims(&self) -> MutexGuard<'_, Claims> {
        self.claims.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The GPUs for `api` that this host has set aside for microVMs.
    fn set_aside(&self, api: GpuApi) -> FabricResult<Vec<String>> {
        // No guest has a driver for Metal.
        if api != GpuApi::Cuda {
            return Ok(Vec::new());
        }
        let devices = scan_sysfs_pci_dir(&self.pci_dir)?.into_iter().filter(|device| {
            device.is_display_or_accel()
                && device.is_nvidia()
                && device.driver.as_deref() == Some(PASSTHROUGH_DRIVER)
        });
        Ok(devices.map(|device| device.bdf).collect())
    }

    /// Whether `session` has a device or can get one for `api`.
    fn has_one_for(&self, session: [u8; 16], api: GpuApi) -> FabricResult<bool> {
        let devices = self.set_aside(api)?;
        let claims = self.claims();
        Ok(claims.contains_key(&session) || free(&devices, &claims).is_some())
    }

    /// The device of `session`, which is a free one if it has none yet.
    fn claim(&self, session: [u8; 16], api: GpuApi) -> FabricResult<Arc<Claim>> {
        let devices = self.set_aside(api)?;
        let mut claims = self.claims();
        if let Some(claim) = claims.get(&session) {
            return Ok(Arc::clone(claim));
        }
        let bdf = free(&devices, &claims).ok_or_else(|| {
            FabricError::Unsupported("other sessions have every GPU that this host passes through".into())
        })?;
        let claim = Arc::new(Claim { bdf, commands: AsyncMutex::new(0) });
        claims.insert(session, Arc::clone(&claim));
        Ok(claim)
    }

    /// Let other sessions have the device of `session`, which has been unplugged. A command that waits to plug it in again keeps it for the session.
    fn give_back(&self, session: [u8; 16], claim: &Arc<Claim>) {
        let mut claims = self.claims();
        // The map and the caller have one each, and every other one is taken with the map locked.
        if Arc::strong_count(claim) == 2 {
            claims.remove(&session);
        }
    }

    /// Let other sessions have the device of `session`, which has ended, unless one of its commands still has it. That command gives it back.
    fn forget(&self, session: [u8; 16]) {
        let mut claims = self.claims();
        if claims.get(&session).is_some_and(|claim| Arc::strong_count(claim) == 1) {
            claims.remove(&session);
        }
    }
}

fn free(devices: &[String], claims: &Claims) -> Option<String> {
    let taken: BTreeSet<&str> = claims.values().map(|claim| claim.bdf.as_str()).collect();
    devices.iter().find(|bdf| !taken.contains(bdf.as_str())).cloned()
}

/// What a command for `backend` asks of a GPU. It needs the whole stack of the vendor, because the guest itself carries the calls of any other CUDA program to a GPU.
pub(crate) fn gpu_workload(backend: &str) -> Option<(GpuWorkload, GpuApi)> {
    match backend.to_ascii_lowercase().as_str() {
        "cuda" => Some((GpuWorkload::Cuda(CudaApiSurface::FullStack), GpuApi::Cuda)),
        "metal" => Some((GpuWorkload::MetalProcess, GpuApi::Metal)),
        _ => None,
    }
}

/// The runtime `runtime_id` of a session that is attested by `attestation`. It has what the policy reads for a sandbox and for a device of the session's own host, and not what a move would need.
pub(crate) fn runtime_of_session(
    runtime_id: &str,
    attestation: &AttestationProfile,
) -> FabricResult<RuntimeCapabilities> {
    let isolation = match attestation {
        AttestationProfile::HardwareTeeQuote { .. } => IsolationClass::ConfidentialVm,
        AttestationProfile::SignedArtifactOnly | AttestationProfile::SignedWorkerQuote => {
            IsolationClass::HardwareVm
        }
    };
    let runtime_id = RuntimeId::new(runtime_id)
        .map_err(|e| FabricError::InvalidState(format!("name the runtime: {e}")))?;
    Ok(RuntimeCapabilities {
        runtime_id,
        supported_media_types: Vec::new(),
        state_presenters: Vec::new(),
        liveness_and_idle_source: LivenessAndIdleSource::HostFlowAndProxy,
        attestation_profile: attestation.clone(),
        max_concurrent_claims: 1,
        extra: BTreeMap::new(),
    }
    .with_isolation_class(isolation))
}

/// The session in `core.kvm` of a guest and the connection over which the guest waits. Such a guest can start its command itself once it has a device.
type WaitingGuest<'c> = ([u8; 16], AsyncMutex<&'c mut dyn GuestConnection>);

/// The session of the guest that asked for a command.
struct GuestSession<'a, 'c> {
    daemon: &'a FabricDaemon,
    api: GpuApi,
    guest: Option<WaitingGuest<'c>>,
}

impl<'c> GuestSession<'_, 'c> {
    fn guest(&self) -> FabricResult<&WaitingGuest<'c>> {
        self.guest.as_ref().ok_or_else(|| {
            FabricError::Unsupported("no device can be passed through to the guest that asked".into())
        })
    }

    /// Unplug the device of `session`. The caller has `claim` locked.
    async fn unplug(&self, session: [u8; 16], claim: &Arc<Claim>) {
        match self.daemon.node_bound().vfio_hotplug(session, &claim.bdf, false).await {
            // Without the device the session never got it, or has ended.
            Ok(()) | Err(FabricError::NotFound(_)) => self.daemon.gpu_devices.give_back(session, claim),
            // The next command of the session can use it.
            Err(e) => eprintln!("fabricd: {} stays with its microVM: {e}", claim.bdf),
        }
    }
}

#[async_trait]
impl GpuSessionRunner for GuestSession<'_, '_> {
    /// Let the guest start the command on the device that it got, and wait until the command and everything that it started have ended. Then unplug the device after the last command of the session. The guest has the output and the exit code, so the result has neither.
    async fn run(&self, gpu: SessionGpu, _spec: &ExecSpec) -> FabricResult<ExecOutput> {
        if let SessionGpu::CudaApi { device_host } | SessionGpu::MetalRpc { device_host } = gpu {
            return Err(FabricError::Unsupported(format!(
                "a guest carries its calls to the GPU of {} itself, without a command for its host",
                hex_encode(&device_host.0)
            )));
        }
        let (session, connection) = self.guest()?;
        let claim = self.daemon.gpu_devices.claim(*session, self.api)?;
        let mut connection = connection.lock().await;
        let ended = until_closed(&mut **connection).await;
        let mut commands = claim.commands.lock().await;
        *commands -= 1;
        if *commands == 0 {
            self.unplug(*session, &claim).await;
        }
        ended.map(|()| ExecOutput { exit_code: 0, stdout: Vec::new(), stderr: Vec::new() })
    }

    /// Pass a device of this host through to the session, which keeps it until [`Self::run`] has ended.
    ///
    /// # Errors
    ///
    /// `Unsupported` for another host. The guest waits for its device on a connection that ends when its microVM moves.
    async fn attach_device_on(&self, device_host: HostId) -> FabricResult<()> {
        if device_host != self.daemon.identity.host_id {
            return Err(FabricError::Unsupported(
                "a microVM does not move while one of its commands waits for a device".into(),
            ));
        }
        let (session, _) = self.guest()?;
        let claim = self.daemon.gpu_devices.claim(*session, self.api)?;
        let mut commands = claim.commands.lock().await;
        if *commands == 0 {
            let plugged = self.daemon.node_bound().vfio_hotplug(*session, &claim.bdf, true).await;
            if let Err(e) = plugged {
                // The VMM can have plugged it in all the same.
                self.unplug(*session, &claim).await;
                return Err(e);
            }
        }
        *commands += 1;
        Ok(())
    }
}

/// Tell the guest at the other end of `connection` that it has a device, and wait until it closes the connection.
async fn until_closed(mut connection: &mut dyn GuestConnection) -> FabricResult<()> {
    let answer = minicbor::to_vec(GuestFleetResp::DeviceAttached)
        .map_err(|e| FabricError::InvalidState(format!("encode the answer: {e}")))?;
    write_framed_bytes(&mut connection, &answer).await?;
    let mut ignored = [0; 64];
    // An error ends the connection as well, as when the microVM is stopped.
    while matches!(connection.read(&mut ignored).await, Ok(read) if read > 0) {}
    Ok(())
}

impl FabricDaemon {
    /// Run `command` for the guest `vm_id_hex` on a GPU, and return the answer for the guest. There is none after a command that the guest started itself, which it was told over `connection`.
    pub(crate) async fn serve_gpu_command(
        &self,
        vm_id_hex: Option<&str>,
        command: GpuCommand,
        connection: Option<&mut dyn GuestConnection>,
    ) -> Option<GuestFleetResp> {
        let workspace_of = vm_id_hex.filter(|_| command.sync_workspace);
        match self.gpu_command(vm_id_hex, workspace_of, command, connection).await {
            Ok(None) => None,
            Ok(Some(outcome)) => Some(self.exec_result(workspace_of, outcome).await),
            Err(e) => Some(GuestFleetResp::Error { message: e.to_string() }),
        }
    }

    /// `None` if the guest started the command itself. On a host the command gets the workspace of `workspace_of`.
    async fn gpu_command(
        &self,
        vm_id_hex: Option<&str>,
        workspace_of: Option<&str>,
        command: GpuCommand,
        connection: Option<&mut dyn GuestConnection>,
    ) -> FabricResult<Option<RemoteExecOutcome>> {
        let GpuCommand { peer, backend, argv, .. } = command;
        let mut request = ExecRunPayload {
            command: argv,
            timeout_secs: GPU_COMMAND_SECS,
            workspace_manifest: None,
            source_vm_name: None,
            rootfs_digest: None,
            rootfs_epoch: None,
            env: None,
            cwd: Some(WORKSPACE.to_string()),
            attestation: Some(GUEST_ATTESTATION),
            gpu_native: Some(backend.clone()),
            exec_id: None,
            // A host has none of the users of the guest.
            process: None,
            stdin: None,
        };
        if let Some(name) = peer {
            let peer = if self.is_this_node(&name).await {
                None
            } else {
                Some(self.choose(self.resolve_target_peer(&name).await?)?)
            };
            request.workspace_manifest = self.packed_workspace(workspace_of).await?;
            return self.run_on(peer.as_ref(), &request).await.map(Some);
        }

        let (workload, api) = gpu_workload(&backend).ok_or_else(|| {
            FabricError::Unsupported(format!("no host runs a command for the GPU backend '{backend}'"))
        })?;
        let session = match vm_id_hex {
            Some(id) => self.kvm_session_of(id).await,
            None => None,
        };
        let guest = session.zip(connection.map(AsyncMutex::new));
        let passthrough = guest.as_ref().map(|(session, _)| *session);
        let decision = self.decide_gpu(workload, api, &backend, passthrough).await?;
        let on_host = matches!(
            decision,
            GpuDispatchDecision::Dispatch { path: GpuDispatchPath::TrustedPoolSandbox { .. }, .. }
        );
        if on_host {
            request.workspace_manifest = self.packed_workspace(workspace_of).await?;
        }
        let spec = exec_spec(&request);
        let session = GuestSession { daemon: self, api, guest };
        let command = PeerCommand::new(self, request);
        run_gpu_exec(&decision, &session, &command, &self.inflight_offloads, &spec).await?;
        on_host.then(|| command.into_outcome()).transpose()
    }

    async fn kvm_session_of(&self, vm_id_hex: &str) -> Option<[u8; 16]> {
        let vm_id = self.vms.lock().await.get(vm_id_hex)?.vm_id;
        self.slots.kvm_session(vm_id).await
    }

    /// The path that `devlease` chooses for a command of a guest of this host. The devices that this host passes through are offered only to `passthrough`, a session of `core.kvm`.
    async fn decide_gpu(
        &self,
        workload: GpuWorkload,
        api: GpuApi,
        backend: &str,
        passthrough: Option<[u8; 16]>,
    ) -> FabricResult<GpuDispatchDecision> {
        let own = self.identity.host_id;
        let offer = |host_id, binding| GpuOffer {
            host_id,
            api,
            binding,
            // No host reports the memory of its GPUs, and no command says how much it needs.
            free_vram_bytes: 0,
            inflight: self.inflight_offloads.on(host_id),
        };
        let mut offers = Vec::new();
        for peer in self.usable_entries().await {
            if host_matches_gpu_backend(peer.meta.gpus.as_deref().unwrap_or_default(), backend) {
                // A peer does not report whether its sandbox works. One without it refuses the command.
                let sandbox = gpu_sandbox_of(&peer.meta.os);
                offers.push(offer(peer.meta.host_id, GpuBinding::HostDriver { sandbox }));
            }
        }
        if host_matches_gpu_backend(&self.host_caps.gpus, backend) {
            let sandbox = self.working_sandbox().await;
            offers.push(offer(own, GpuBinding::HostDriver { sandbox }));
        }
        if let Some(session) = passthrough {
            self.forget_ended_sessions().await;
            if self.gpu_devices.has_one_for(session, api)? {
                offers.push(offer(own, GpuBinding::VfioPci { attested: false }));
            }
        }
        let runtime_id = if passthrough.is_some() { RuntimeId::CORE_KVM } else { RuntimeId::CORE_VMM };
        let runtime = runtime_of_session(runtime_id, &GUEST_ATTESTATION)?;
        let session = GpuSession {
            host_id: own,
            runtime: &runtime,
            attestation: &GUEST_ATTESTATION,
            // The operator enrolled every host here. A fabric whose tenants do not trust each other does not enrol their hosts with one another.
            pool_trusted: true,
            native_opt_in: true,
            confidential_state_importable: false,
        };
        decide_gpu_dispatch(workload, 0, &session, &offers)
            .map_err(|e| FabricError::InvalidState(format!("decide the path to a GPU: {e}")))
    }

    /// Take back the devices that ended sessions did not let go of. Their VMM has ended, so nothing uses them.
    async fn forget_ended_sessions(&self) {
        let sessions: Vec<[u8; 16]> = self.gpu_devices.claims().keys().copied().collect();
        for session in sessions {
            if self.slots.kvm_vm(session).await.is_err() {
                self.gpu_devices.forget(session);
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::Path;

    use fabric_schema::gpu::{GpuDispatchRefusal, GpuSandbox};
    use fabric_schema::guest_rpc::GuestFleetReq;
    use tokio::net::UnixStream;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::daemon::read_framed_bytes;
    use crate::daemon::tests::{enrolled_pair_on, track_fake_vm};
    use crate::node_bound::tests::{app, short_dir};
    use crate::offload::tests::ask;
    use crate::workspace::LocalHostCapabilities;

    const NVIDIA: &str = "0x10de";
    const DISPLAY: &str = "0x030200";

    /// Add a PCI device to `pci_dir`.
    fn plug_in(pci_dir: &Path, bdf: &str, vendor: &str, class: &str, driver: &str) {
        let device = pci_dir.join(bdf);
        std::fs::create_dir_all(&device).unwrap();
        for (name, value) in [("vendor", vendor), ("device", "0x2684"), ("class", class)] {
            std::fs::write(device.join(name), value).unwrap();
        }
        std::os::unix::fs::symlink(Path::new("/drivers").join(driver), device.join("driver")).unwrap();
    }

    /// Two hosts without a GPU of their own. The first passes the devices in `pci_dir` through.
    async fn hosts(dir: &Path, pci_dir: &Path) -> [FabricDaemon; 2] {
        let host_caps = || LocalHostCapabilities { gpus: Vec::new(), ..LocalHostCapabilities::probe() };
        let [mut a, b] = enrolled_pair_on(dir, [host_caps(), host_caps()]).await;
        a.gpu_devices = Arc::new(GpuDevices::in_dir(pci_dir.into()));
        [a, b]
    }

    fn on_a_gpu(backend: &str) -> GuestFleetReq {
        let argv = vec!["true".into()];
        GuestFleetReq::FleetExecGpu { peer: None, backend: backend.into(), argv, sync_workspace: false }
    }

    /// The guest `vm` asks for a GPU. The connection ends with its command.
    async fn start(daemon: &FabricDaemon, vm: &str) -> (UnixStream, GuestFleetResp, JoinHandle<()>) {
        let (mut guest, host) = UnixStream::pair().unwrap();
        let request = minicbor::to_vec(on_a_gpu("cuda")).unwrap();
        write_framed_bytes(&mut guest, &request).await.unwrap();
        let (daemon, vm) = (daemon.clone(), vm.to_string());
        let served = tokio::spawn(async move {
            daemon.serve_guest_fleet_unix_stream(Some(&vm), host).await.unwrap();
        });
        let answer = minicbor::decode(&read_framed_bytes(&mut guest).await.unwrap()).unwrap();
        (guest, answer, served)
    }

    async fn holds_a_device(daemon: &FabricDaemon, session: [u8; 16]) -> bool {
        daemon.node_bound().block_dormant_if_held(session).await.unwrap()
    }

    fn is_refused(answer: &GuestFleetResp, reason: GpuDispatchRefusal) -> bool {
        matches!(answer, GuestFleetResp::Error { message } if message.contains(&format!("{reason:?}")))
    }

    #[tokio::test]
    async fn a_guest_has_a_device_of_its_host_until_its_last_command_ends() {
        let tmp = short_dir();
        let pci = tmp.path().join("pci");
        plug_in(&pci, "0000:41:00.0", NVIDIA, DISPLAY, "vfio-pci");
        let [a, _b] = &hosts(tmp.path(), &pci).await;
        let (vm, session) = app(a).await;
        let (other_vm, other_session) = app(a).await;

        let (first, answer, first_served) = start(a, &vm).await;
        assert_eq!(answer, GuestFleetResp::DeviceAttached);
        assert!(holds_a_device(a, session).await);
        // The commands of one guest share its device, and no other guest gets it.
        let (second, answer, second_served) = start(a, &vm).await;
        assert_eq!(answer, GuestFleetResp::DeviceAttached);
        let (_, answer, _) = start(a, &other_vm).await;
        assert!(is_refused(&answer, GpuDispatchRefusal::NoEligibleDevice), "{answer:?}");

        drop(first);
        first_served.await.unwrap();
        assert!(holds_a_device(a, session).await);
        drop(second);
        second_served.await.unwrap();
        assert!(!holds_a_device(a, session).await);

        let (_other, answer, _served) = start(a, &other_vm).await;
        assert_eq!(answer, GuestFleetResp::DeviceAttached);
        assert!(holds_a_device(a, other_session).await);
    }

    #[tokio::test]
    async fn a_device_that_an_ended_session_kept_is_free() {
        let tmp = short_dir();
        let pci = tmp.path().join("pci");
        plug_in(&pci, "0000:41:00.0", NVIDIA, DISPLAY, "vfio-pci");
        let [a, _b] = &hosts(tmp.path(), &pci).await;
        let (vm, session) = app(a).await;
        let (other_vm, _) = app(a).await;

        a.gpu_devices.claim([9; 16], GpuApi::Cuda).unwrap();
        let (guest, answer, served) = start(a, &vm).await;
        assert_eq!(answer, GuestFleetResp::DeviceAttached);
        drop(guest);
        served.await.unwrap();

        // A guest that did not let go of its device in time keeps it after its command.
        a.gpu_devices.claim(session, GpuApi::Cuda).unwrap();
        let (_, answer, _) = start(a, &other_vm).await;
        assert!(is_refused(&answer, GpuDispatchRefusal::NoEligibleDevice), "{answer:?}");
    }

    #[tokio::test]
    async fn only_a_gpu_that_is_set_aside_is_passed_through() {
        let tmp = short_dir();
        let pci = tmp.path().join("pci");
        plug_in(&pci, "0000:01:00.0", NVIDIA, DISPLAY, "nvidia");
        plug_in(&pci, "0000:02:00.0", "0x1002", DISPLAY, "vfio-pci");
        plug_in(&pci, "0000:03:00.0", NVIDIA, "0x020000", "vfio-pci");
        let [a, _b] = &hosts(tmp.path(), &pci).await;
        let (vm, _) = app(a).await;
        let answer = ask(a, Some(&vm), &on_a_gpu("cuda")).await;
        assert!(is_refused(&answer, GpuDispatchRefusal::NoEligibleDevice), "{answer:?}");

        plug_in(&pci, "0000:04:00.0", NVIDIA, DISPLAY, "vfio-pci");
        let answer = ask(a, Some(&vm), &on_a_gpu("metal")).await;
        assert!(is_refused(&answer, GpuDispatchRefusal::NoEligibleDevice), "{answer:?}");
        // This one runs in no VMM that takes a device, and this request is of a guest that cannot start the command itself.
        let elsewhere = track_fake_vm(a, [3; 16], Some("other"), tmp.path().join("other.sock")).await;
        let answer = ask(a, Some(&elsewhere), &on_a_gpu("cuda")).await;
        assert!(is_refused(&answer, GpuDispatchRefusal::NoEligibleDevice), "{answer:?}");
        let old = GuestFleetReq::FleetExec {
            peer: None,
            arch: None,
            argv: vec!["true".into()],
            sync_workspace: false,
            require_gpu: Some("cuda".into()),
        };
        let answer = ask(a, Some(&vm), &old).await;
        assert!(is_refused(&answer, GpuDispatchRefusal::NoEligibleDevice), "{answer:?}");
        assert!(a.gpu_devices.claims().is_empty());
    }

    /// Commands go to the shared GPU of the host with the fewest of them before a device is passed through.
    #[tokio::test]
    async fn a_shared_gpu_comes_before_a_device_of_the_guest() {
        let tmp = short_dir();
        let pci = tmp.path().join("pci");
        plug_in(&pci, "0000:41:00.0", NVIDIA, DISPLAY, "vfio-pci");
        let [a, b] = &hosts(tmp.path(), &pci).await;
        let (_, session) = app(a).await;
        let (peer, busy_peer) = (b.identity().host_id, HostId([0; 32]));
        {
            let mut peers = a.peers.lock().await;
            let known = peers.get_mut(&peer).unwrap();
            known.meta.gpus = Some(vec!["NVIDIA".into()]);
            known.meta.os = "linux".into();
            let mut twin = known.clone();
            twin.meta.host_id = busy_peer;
            peers.insert(busy_peer, twin);
        }
        let _busy = a.inflight_offloads.begin(busy_peer);
        let (workload, api) = gpu_workload("cuda").unwrap();
        let decide = || a.decide_gpu(workload, api, "cuda", Some(session));
        let shared = GpuDispatchPath::TrustedPoolSandbox { sandbox: GpuSandbox::LinuxBubblewrap };
        let decision = GpuDispatchDecision::Dispatch { device_host: peer, path: shared };
        assert_eq!(decide().await.unwrap(), decision);

        // No sandbox is known for the operating system of these hosts.
        for peer in a.peers.lock().await.values_mut() {
            peer.meta.os = "windows".into();
        }
        let own = GpuDispatchDecision::Dispatch {
            device_host: a.identity().host_id,
            path: GpuDispatchPath::NodeBoundVfioMigration,
        };
        assert_eq!(decide().await.unwrap(), own);
    }

    #[tokio::test]
    async fn a_session_runs_no_command_that_is_not_its_own() {
        let tmp = short_dir();
        let pci = tmp.path().join("pci");
        // This host could give the session a device.
        plug_in(&pci, "0000:41:00.0", NVIDIA, DISPLAY, "vfio-pci");
        let [a, b] = &hosts(tmp.path(), &pci).await;
        let (mut guest, _) = UnixStream::pair().unwrap();
        let waiting: &mut dyn GuestConnection = &mut guest;
        let session =
            GuestSession { daemon: a, api: GpuApi::Cuda, guest: Some(([1; 16], AsyncMutex::new(waiting))) };
        let device_host = b.identity().host_id;
        let spec = crate::offload::spec_of(vec!["true".into()], Vec::new(), None, None);
        for refused in [
            session.attach_device_on(device_host).await,
            session.run(SessionGpu::CudaApi { device_host }, &spec).await.map(drop),
            session.run(SessionGpu::MetalRpc { device_host }, &spec).await.map(drop),
        ] {
            assert!(matches!(refused, Err(FabricError::Unsupported(_))), "{refused:?}");
        }
    }
}
