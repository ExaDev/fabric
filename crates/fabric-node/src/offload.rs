//! Commands a guest hands to the fleet, which run in a warm microVM of a peer.

use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use fabric_schema::exec::{ProcessAttributes, SelfSyscallState, StdioMode};
use fabric_schema::gpu::GpuSandbox;
use fabric_schema::guest_rpc::{GuestExecId, GuestFleetResp};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::AttestationProfile;
use fabric_traits::{ExecSpec, FabricError, FabricResult};
use remexec::barrier::ParentStaging;
use remexec::peer::{ExecOutput, PeerEnvironment, PeerRunner, RootfsSnapshot};

use crate::daemon::{
    ExecBinaryOutcome, ExecBinaryPayload, ExecRunPayload, FabricDaemon, PeerEntry, PeerFrameEnvelope,
    PeerFrameOp, RemoteExecOutcome, VmCommand, hex_encode,
};
use crate::placement::ChosenPeer;
use crate::workspace::WorkspaceBundleManifest;

/// Key of the warm microVM that runs binaries for `x86_64`.
pub(crate) const X86_WARM_KEY: &str = "x86_64";

/// How the guests of this daemon are attested. It starts none that keeps its memory from the host, so only the signature of what it started vouches for one.
pub(crate) const GUEST_ATTESTATION: AttestationProfile = AttestationProfile::SignedArtifactOnly;

const WARM_VM_PREFIX: &str = "warm-exec-";

/// Name of the warm microVM for `key`: the name of the microVM whose root filesystem it has, or [`X86_WARM_KEY`].
pub(crate) fn warm_vm_name(key: &str) -> String {
    format!("{WARM_VM_PREFIX}{key}")
}

/// Whether `name` is one that [`warm_vm_name`] makes.
pub(crate) fn is_warm_vm(name: &str) -> bool {
    name.starts_with(WARM_VM_PREFIX)
}

/// Directory of a command that names none.
pub(crate) const WORKSPACE: &str = "/workspace";

fn no_peer_for(arch: &str) -> FabricError {
    FabricError::NotFound(format!("no fleet peer found for arch '{arch}'"))
}

/// Where a guest wants its command to run. The instruction set is that of this host if there is none.
#[derive(Debug, Clone, Default)]
pub(crate) struct OffloadTarget {
    pub(crate) peer: Option<String>,
    pub(crate) arch: Option<String>,
}

/// The microVM whose root filesystem a command gets on a peer.
#[derive(Debug, Default)]
pub(crate) struct OffloadSource {
    /// `None` if a peer does not get the root filesystem of the guest that asks.
    pub(crate) vm_name: Option<String>,
    /// Digest and epoch of a durable disk.
    pub(crate) rootfs: Option<(Digest32, u64)>,
}

/// Why a command did not run. `Unsupported` is only returned before a command starts, so one with process state or an id may run elsewhere.
pub(crate) fn refusal(error: FabricError, needs_process_support: bool) -> GuestFleetResp {
    match error {
        FabricError::Unsupported(message) if needs_process_support => {
            GuestFleetResp::NotStarted { message }
        }
        error => GuestFleetResp::Error { message: error.to_string() },
    }
}

/// The durable disk of the microVM `vm_id_hex`, whose name is `vm_name`.
struct DurableRoot<'a> {
    daemon: &'a FabricDaemon,
    vm_id_hex: &'a str,
    vm_name: &'a str,
}

#[async_trait]
impl ParentStaging for DurableRoot<'_> {
    /// Fails with `Unsupported`, whatever went wrong, because the command that needs the snapshot has not started: the guest may run it itself.
    async fn flush(&self) -> FabricResult<RootfsSnapshot> {
        let Self { daemon, vm_id_hex, vm_name } = *self;
        let refused = |why: String| {
            FabricError::Unsupported(format!("flush the root filesystem of '{vm_name}': {why}"))
        };
        match daemon.flush_and_sync_parent_rootfs(vm_id_hex, vm_name).await {
            Ok(Some((digest, epoch))) => Ok(RootfsSnapshot { digest, epoch }),
            Ok(None) => Err(refused("it has no durable disk that a peer could open".into())),
            Err(e) => Err(refused(e.to_string())),
        }
    }
}

/// `command` as `remexec` places it.
pub(crate) fn exec_spec(command: &ExecRunPayload) -> ExecSpec {
    let env = command.env.clone().unwrap_or_default();
    spec_of(command.command.clone(), env, command.cwd.clone(), command.process.as_ref())
}

/// The command `argv` for `remexec`, in the workspace if it names no directory. Its standard streams go with the request instead.
pub(crate) fn spec_of(
    argv: Vec<String>,
    env: Vec<(String, String)>,
    cwd: Option<String>,
    process: Option<&ProcessAttributes>,
) -> ExecSpec {
    let process = process.cloned().unwrap_or_default();
    ExecSpec {
        argv,
        env,
        cwd: cwd.unwrap_or_else(|| WORKSPACE.to_string()),
        uid: process.uid,
        gid: process.gid,
        pty: false,
        memoize_hermetic: false,
        trace: None,
        state: SelfSyscallState {
            umask: process.umask,
            groups: process.groups,
            signals: process.signals,
            rlimits: process.rlimits,
            dropped_caps: process.dropped_caps,
            foreground_pgid: None,
            stdin: StdioMode::Other,
            stdout: StdioMode::Other,
            stderr: StdioMode::Other,
        },
    }
}

/// One command on its way to a peer. It carries what an [`ExecSpec`] does not say, and keeps the whole answer of the peer, of which `remexec` hands on only the output.
pub(crate) struct PeerCommand<'a> {
    daemon: &'a FabricDaemon,
    request: ExecRunPayload,
    outcome: Mutex<Option<RemoteExecOutcome>>,
}

impl<'a> PeerCommand<'a> {
    pub(crate) const fn new(daemon: &'a FabricDaemon, request: ExecRunPayload) -> Self {
        Self { daemon, request, outcome: Mutex::new(None) }
    }

    /// The answer of the peer, after [`PeerRunner::run`] succeeded.
    pub(crate) fn into_outcome(self) -> FabricResult<RemoteExecOutcome> {
        let outcome = self.outcome.into_inner().unwrap_or_else(PoisonError::into_inner);
        outcome.ok_or_else(|| FabricError::InvalidState("the command was sent to no peer".into()))
    }
}

/// The process sandbox that a host with the operating system `os` puts around a command that shares its GPU.
pub(crate) fn gpu_sandbox_of(os: &str) -> Option<GpuSandbox> {
    match os {
        "linux" => Some(GpuSandbox::LinuxBubblewrap),
        "macos" => Some(GpuSandbox::MacosSeatbelt),
        _ => None,
    }
}

#[async_trait]
impl PeerRunner for PeerCommand<'_> {
    /// Fails with `Unsupported` only if the command has not started. The caller counts it on the peer.
    async fn run(
        &self,
        peer: HostId,
        environment: PeerEnvironment,
        spec: &ExecSpec,
    ) -> FabricResult<ExecOutput> {
        let known = self.daemon.peers.lock().await.get(&peer).cloned();
        // This host runs a command only in its sandbox: its warm microVM would need the disk that the microVM of the session has open.
        let runs_here = peer == self.daemon.identity.host_id
            && matches!(environment, PeerEnvironment::GpuSandbox { .. });
        if known.is_none() && !runs_here {
            return Err(FabricError::Unsupported(format!("{} is no peer of this host", hex_encode(&peer.0))));
        }
        let mut request = ExecRunPayload {
            command: spec.argv.clone(),
            env: (!spec.env.is_empty()).then(|| spec.env.clone()),
            cwd: Some(spec.cwd.clone()),
            // A peer that knows no process state still runs a command that has none.
            process: self.request.process.is_some().then(|| spec.process_attributes()),
            ..self.request.clone()
        };
        match environment {
            PeerEnvironment::WarmVm { rootfs } => {
                request.rootfs_digest = Some(rootfs.digest);
                request.rootfs_epoch = Some(rootfs.epoch);
                request.gpu_native = None;
            }
            PeerEnvironment::GpuSandbox { sandbox } => {
                let os = known.as_ref().map_or(std::env::consts::OS, |peer| peer.meta.os.as_str());
                if request.gpu_native.is_none() || gpu_sandbox_of(os) != Some(sandbox) {
                    return Err(FabricError::Unsupported(format!(
                        "{} has no {sandbox:?} for this command",
                        hex_encode(&peer.0)
                    )));
                }
            }
        }
        let outcome = match &known {
            Some(peer) => self.daemon.send_to(peer, &request).await?,
            None => self.daemon.run_exec_on_host(&request).await?,
        };
        let output = ExecOutput {
            exit_code: outcome.exit_code,
            stdout: outcome.stdout.clone(),
            stderr: outcome.stderr.clone(),
        };
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome);
        Ok(output)
    }
}

impl FabricDaemon {
    /// Name of the microVM `vm_id_hex`, unless it is a warm one, whose root filesystem is not its own.
    async fn offload_source_name(&self, vm_id_hex: &str) -> Option<String> {
        let vms = self.vms.lock().await;
        let name = vms.get(vm_id_hex)?.info.vm_name.clone()?;
        (!is_warm_vm(&name)).then_some(name)
    }

    /// Send `peer` a command to run. Fails with `Unsupported` if the peer cannot apply its process state and has not started it.
    async fn call_peer_to_run<T: for<'b> minicbor::Decode<'b, ()>>(
        &self,
        peer: &PeerEntry,
        op: PeerFrameOp,
        payload: Vec<u8>,
    ) -> FabricResult<T> {
        peer.check_understands(op)?;
        let reply: PeerFrameEnvelope = self.call_peer_addr(&peer.connect_addr, op, payload).await?;
        if reply.op == PeerFrameOp::ExecNotStarted {
            return Err(FabricError::Unsupported(
                String::from_utf8_lossy(&reply.payload).into_owned(),
            ));
        }
        minicbor::decode(&reply.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode answer to {op:?}: {e}")))
    }

    /// Root filesystem for the commands of the guest `vm_id_hex`, written to the store as it is now.
    ///
    /// Fails with `Unsupported` if that is not possible, because no command has started: the guest may run it itself.
    pub(crate) async fn offload_source(&self, vm_id_hex: &str) -> FabricResult<OffloadSource> {
        let Some(name) = self.offload_source_name(vm_id_hex).await else {
            return Ok(OffloadSource::default());
        };
        let root = DurableRoot { daemon: self, vm_id_hex, vm_name: &name };
        let RootfsSnapshot { digest, epoch } = root.flush().await?;
        Ok(OffloadSource { vm_name: Some(name), rootfs: Some((digest, epoch)) })
    }

    /// Run `request` on `peer`, or in the process sandbox of this host for `None`. Fails with `Unsupported` if it did not start because it cannot run there as asked.
    pub(crate) async fn run_on(
        &self,
        peer: Option<&ChosenPeer>,
        request: &ExecRunPayload,
    ) -> FabricResult<RemoteExecOutcome> {
        match peer {
            Some(peer) => self.send_to(&peer.entry, request).await,
            None => self.run_exec_on_host(request).await,
        }
    }

    /// The same for a node by its id.
    pub(crate) async fn run_on_node(
        &self,
        node: HostId,
        request: &ExecRunPayload,
    ) -> FabricResult<RemoteExecOutcome> {
        if node == self.identity.host_id {
            return self.run_exec_on_host(request).await;
        }
        let peer = self.peers.lock().await.get(&node).cloned();
        let peer = peer.ok_or_else(|| FabricError::Unsupported("the peer has left the fabric".into()))?;
        self.run_on(Some(&self.choose(peer)?), request).await
    }

    async fn send_to(
        &self,
        peer: &PeerEntry,
        request: &ExecRunPayload,
    ) -> FabricResult<RemoteExecOutcome> {
        let op = request.op();
        let payload = minicbor::to_vec(request)
            .map_err(|e| FabricError::InvalidState(format!("encode {op:?}: {e}")))?;
        self.call_peer_to_run(peer, op, payload).await
    }

    /// Run `stages` one after the other for the guest `vm_id_hex`, each with `process` and the output of the one before it as its input. The first runs on the first of `peers`, and the others on the second.
    pub(crate) async fn serve_pipe(
        &self,
        vm_id_hex: Option<&str>,
        stages: Vec<Vec<String>>,
        peers: [Option<String>; 2],
        process: &ProcessAttributes,
    ) -> GuestFleetResp {
        let source = match vm_id_hex {
            Some(id) => self.offload_source(id).await,
            None => Ok(OffloadSource::default()),
        };
        let source = match source {
            Ok(source) => source,
            Err(e) => return refusal(e, true),
        };
        let mut nodes: Vec<String> = Vec::new();
        let (mut exit_code, mut data, mut errors) = (0, Vec::new(), Vec::new());
        for (index, argv) in stages.into_iter().enumerate() {
            let peer = self.pipe_stage_peer(&peers, nodes.first()).await;
            let request = ExecRunPayload {
                command: argv,
                timeout_secs: 30,
                workspace_manifest: None,
                source_vm_name: source.vm_name.clone(),
                rootfs_digest: source.rootfs.map(|(digest, _)| digest),
                rootfs_epoch: source.rootfs.map(|(_, epoch)| epoch),
                env: None,
                cwd: Some(WORKSPACE.to_string()),
                gpu_native: None,
                exec_id: None,
                process: Some(process.clone()),
                stdin: Some(data),
                attestation: None,
            };
            match self.run_on(peer.as_ref(), &request).await {
                Ok(outcome) => {
                    nodes.push(outcome.executed_on_node);
                    errors.extend(outcome.stderr);
                    data = outcome.stdout;
                    exit_code = outcome.exit_code;
                }
                Err(e) if index == 0 => return refusal(e, true),
                // The stages before it have run, so the pipe must not run again.
                Err(e) => {
                    return GuestFleetResp::Error { message: format!("stage {}: {e}", index + 1) };
                }
            }
        }
        GuestFleetResp::ExecResult {
            executed_on_node: nodes.join("|"),
            exit_code,
            stdout: data,
            stderr: errors,
        }
    }

    /// Give the files that a command of `vm_id_hex` changed back to its workspace.
    async fn return_workspace(
        &self,
        vm_id_hex: Option<&str>,
        updated: Option<WorkspaceBundleManifest>,
    ) {
        if let (Some(vm_id_hex), Some(updated)) = (vm_id_hex, updated) {
            let _ = self.hydrate_local_workspace(vm_id_hex, &updated).await;
        }
    }

    /// The workspace of `vm_id_hex`, for a command that gets one.
    pub(crate) async fn packed_workspace(
        &self,
        vm_id_hex: Option<&str>,
    ) -> FabricResult<Option<WorkspaceBundleManifest>> {
        match vm_id_hex {
            Some(id) => self.pack_workspace_to_share(id).await.map(Some),
            None => Ok(None),
        }
    }

    /// The answer to a guest for a command that ended with `outcome`. The files that it changed go back to the workspace of `workspace_of`.
    pub(crate) async fn exec_result(
        &self,
        workspace_of: Option<&str>,
        outcome: RemoteExecOutcome,
    ) -> GuestFleetResp {
        self.return_workspace(workspace_of, outcome.updated_workspace).await;
        GuestFleetResp::ExecResult {
            executed_on_node: outcome.executed_on_node,
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
        }
    }

    /// Run `command` for the guest `vm_id_hex`; its working directory is always the workspace.
    pub(crate) async fn serve_fleet_exec(
        &self,
        vm_id_hex: Option<&str>,
        target: OffloadTarget,
        command: VmCommand,
        stdin: Option<Vec<u8>>,
        sync_workspace: bool,
    ) -> GuestFleetResp {
        let needs_process_support = command.needs_process_support();
        let outcome = self.fleet_exec(vm_id_hex, target, command, stdin, sync_workspace).await;
        match outcome {
            Ok(outcome) => self.exec_result(vm_id_hex.filter(|_| sync_workspace), outcome).await,
            Err(e) => refusal(e, needs_process_support),
        }
    }

    /// Run `command` where `target` says, or on the best host for it. With the root filesystem of the guest it runs only in a warm microVM of a peer. A command without such a root filesystem runs in the process sandbox of a host, this one included.
    ///
    /// Fails with `Unsupported` if a command with process state or an id has not started.
    async fn fleet_exec(
        &self,
        vm_id_hex: Option<&str>,
        target: OffloadTarget,
        command: VmCommand,
        stdin: Option<Vec<u8>>,
        sync_workspace: bool,
    ) -> FabricResult<RemoteExecOutcome> {
        let needs_process_support = command.needs_process_support();
        // Nothing has started, whatever went wrong, so the guest may run a command itself that it can.
        let not_started = |e: FabricError| match e {
            FabricError::Unsupported(_) => e,
            e if needs_process_support => FabricError::Unsupported(e.to_string()),
            e => e,
        };
        let OffloadTarget { peer, arch } = target;
        let arch = arch.unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let guest = match vm_id_hex {
            Some(id) => self.offload_source_name(id).await.map(|name| (id, name)),
            None => None,
        };
        let workspace_of = vm_id_hex.filter(|_| sync_workspace);
        let workspace_manifest = self.packed_workspace(workspace_of).await.map_err(not_started)?;
        let request = ExecRunPayload {
            command: command.argv,
            timeout_secs: 60,
            workspace_manifest,
            source_vm_name: guest.as_ref().map(|(_, name)| name.clone()),
            rootfs_digest: None,
            rootfs_epoch: None,
            env: (!command.env.is_empty()).then_some(command.env),
            cwd: Some(command.cwd.unwrap_or_else(|| WORKSPACE.to_string())),
            attestation: None,
            gpu_native: None,
            exec_id: command.exec_id,
            process: command.process,
            stdin,
        };
        let named = match peer {
            // This host has only its own files to offer, and refuses a command that needs those of a guest.
            Some(name) if self.is_this_node(&name).await => return self.run_on(None, &request).await,
            Some(name) => {
                let peer = self.resolve_target_peer(&name).await.map_err(not_started)?;
                Some(self.choose(peer)?)
            }
            None => None,
        };

        if let Some((vm_id_hex, vm_name)) = &guest {
            let root = DurableRoot { daemon: self, vm_id_hex, vm_name };
            let spec = exec_spec(&request);
            let command = PeerCommand::new(self, request);
            match named {
                Some(peer) => {
                    let environment = PeerEnvironment::WarmVm { rootfs: root.flush().await? };
                    command.run(peer.entry.meta.host_id, environment, &spec).await?;
                }
                None => {
                    let peers = self.peer_loads().await;
                    let inflight = &self.inflight_offloads;
                    if inflight.best_peer(&peers, &arch).is_none() {
                        return Err(not_started(no_peer_for(&arch)));
                    }
                    remexec::warm::offload_exec(&root, &command, inflight, &peers, &arch, &spec).await?;
                }
            }
            return command.into_outcome();
        }

        let peer = match named {
            Some(peer) => Some(peer),
            None => {
                let peer = self.choose_best(&arch).await;
                if peer.is_none() && std::env::consts::ARCH != arch {
                    return Err(not_started(no_peer_for(&arch)));
                }
                peer
            }
        };
        self.run_on(peer.as_ref(), &request).await
    }

    /// Run `binary_bytes` for the guest `vm_id_hex` on a host of `target_arch`.
    pub(crate) async fn serve_fleet_exec_binary(
        &self,
        vm_id_hex: Option<&str>,
        target_arch: &str,
        binary_bytes: Vec<u8>,
        command: VmCommand,
        stdin: Vec<u8>,
        sync_workspace: bool,
    ) -> GuestFleetResp {
        let needs_process_support = command.needs_process_support();
        let request = ExecBinaryPayload {
            binary_bytes,
            argv: command.argv,
            env: command.env,
            cwd: command.cwd,
            stdin,
            workspace_manifest: None,
            exec_id: command.exec_id,
            process: command.process,
        };
        let workspace_of = vm_id_hex.filter(|_| sync_workspace);
        match self.fleet_exec_binary(target_arch, request, workspace_of).await {
            Ok(outcome) => {
                self.return_workspace(workspace_of, outcome.updated_workspace).await;
                GuestFleetResp::ExecResult {
                    executed_on_node: outcome.executed_on_node,
                    exit_code: outcome.exit_code,
                    stdout: outcome.stdout,
                    stderr: outcome.stderr,
                }
            }
            Err(e) => refusal(e, needs_process_support),
        }
    }

    /// Run `request` with the workspace of the microVM `workspace_of`, if any.
    async fn fleet_exec_binary(
        &self,
        target_arch: &str,
        mut request: ExecBinaryPayload,
        workspace_of: Option<&str>,
    ) -> FabricResult<ExecBinaryOutcome> {
        let peer = self.choose_best(target_arch).await;
        if peer.is_none() && !(std::env::consts::OS == "linux" && std::env::consts::ARCH == target_arch) {
            return Err(no_peer_for(target_arch));
        }
        request.workspace_manifest = self.packed_workspace(workspace_of).await?;
        let Some(peer) = peer else {
            return self.run_local_exec_binary(&request).await;
        };
        let op = if request.needs_process_support() {
            PeerFrameOp::ExecBinaryProcessRemote
        } else {
            PeerFrameOp::ExecBinaryRemote
        };
        let payload = minicbor::to_vec(&request)
            .map_err(|e| FabricError::InvalidState(format!("encode {op:?}: {e}")))?;
        self.call_peer_to_run(&peer.entry, op, payload).await
    }

    /// Signal the command `exec_id` that the guest `vm_id_hex` handed to the fleet. Only the warm microVMs that take its commands are asked, and only the one that runs it knows the id.
    pub(crate) async fn serve_fleet_signal(
        &self,
        vm_id_hex: Option<&str>,
        exec_id: GuestExecId,
        signal: u32,
        all: bool,
    ) -> GuestFleetResp {
        let mut names = vec![warm_vm_name(X86_WARM_KEY)];
        if let Some(id) = vm_id_hex {
            names.extend(self.offload_source_name(id).await.map(|name| warm_vm_name(&name)));
        }
        let mut message = "no command of this guest runs in a warm microVM".to_string();
        for vm in self.vm_list_fleet().await {
            if !vm.vm_name.is_some_and(|name| names.contains(&name)) {
                continue;
            }
            match self.vm_signal(&vm.vm_id_hex, exec_id, signal, all).await {
                Ok(()) => return GuestFleetResp::Ack,
                Err(e) => message = e.to_string(),
            }
        }
        GuestFleetResp::Error { message }
    }
}

/// What a peer that asked for a command to run is told. `outcome` is `Unsupported` only if the command has not started.
pub(crate) fn answer_to_peer<T: minicbor::Encode<()>>(
    asked: PeerFrameOp,
    answer: PeerFrameOp,
    outcome: FabricResult<T>,
) -> FabricResult<(PeerFrameOp, Vec<u8>)> {
    match outcome {
        Ok(outcome) => {
            let bytes = minicbor::to_vec(&outcome)
                .map_err(|e| FabricError::InvalidState(format!("encode {answer:?}: {e}")))?;
            Ok((answer, bytes))
        }
        // A peer that sends the older requests does not know this answer.
        Err(FabricError::Unsupported(reason)) if crate::capabilities::needed_for(asked).is_some() => {
            Ok((PeerFrameOp::ExecNotStarted, reason.into_bytes()))
        }
        Err(e) => Err(e),
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;
    use std::path::Path;

    use fabric_schema::exec::ProcessAttributes;
    use fabric_schema::guest_rpc::{GuestAgentReq, GuestFleetReq};
    use tokio::net::UnixStream;
    use tokio::sync::mpsc::UnboundedReceiver;

    use crate::daemon::sign_peer_frame;
    use crate::daemon::tests::{enrolled_pair, enrolled_pair_on, serve_fake_guest, serve_fake_guest_that_exits, track_fake_vm};
    use crate::daemon::{hex_encode, read_framed_bytes, write_framed_bytes};
    use crate::warm_vms::WarmRoot;
    use crate::warm_vms::tests::{pair_with_warm_vms, warm_vm_id};
    use crate::workspace::LocalHostCapabilities;

    /// The only id that a fake guest knows.
    pub(crate) const ID:GuestExecId = GuestExecId([7; 16]);

    fn user() -> ProcessAttributes {
        ProcessAttributes { uid: 1000, gid: 1001, umask: 0o027, ..Default::default() }
    }

    /// What `daemon` answers the guest `vm_id_hex`.
    pub(crate) async fn ask(
        daemon: &FabricDaemon,
        vm_id_hex: Option<&str>,
        request: &GuestFleetReq,
    ) -> GuestFleetResp {
        let (mut guest, host) = UnixStream::pair().unwrap();
        write_framed_bytes(&mut guest, &minicbor::to_vec(request).unwrap()).await.unwrap();
        daemon.serve_guest_fleet_unix_stream(vm_id_hex, host).await.unwrap();
        minicbor::decode(&read_framed_bytes(&mut guest).await.unwrap()).unwrap()
    }

    /// The microVM `app` on `daemon`, with a disk that a peer can open.
    async fn app_with_a_disk(daemon: &FabricDaemon, dir: &Path) -> String {
        let disks = daemon.config.state_dir.join("disks");
        std::fs::create_dir_all(&disks).unwrap();
        std::fs::write(disks.join("app.ext4"), b"disk").unwrap();
        let vsock = dir.join("app.sock");
        drop(serve_fake_guest_that_exits(&vsock, ID, 0));
        track_fake_vm(daemon, [1; 16], Some("app"), vsock).await
    }

    /// This host, without what a microVM boots from.
    pub(crate) fn without_boot_files() -> LocalHostCapabilities {
        LocalHostCapabilities {
            default_kernel: None,
            default_initrd: None,
            default_rootfs: None,
            ..LocalHostCapabilities::probe()
        }
    }

    /// A command of the microVM `app`.
    pub(crate) fn run(argv: &[&str], process: Option<ProcessAttributes>) -> ExecRunPayload {
        ExecRunPayload {
            command: argv.iter().map(ToString::to_string).collect(),
            timeout_secs: 60,
            workspace_manifest: None,
            source_vm_name: Some("app".into()),
            rootfs_digest: None,
            rootfs_epoch: Some(3),
            env: None,
            cwd: Some("/workspace".into()),
            gpu_native: None,
            exec_id: process.as_ref().map(|_| ID),
            process,
            stdin: None,
            attestation: None,
        }
    }

    /// What `daemon` answers `peer` when that sends `payload`.
    pub(crate) async fn receive<T: minicbor::Encode<()>>(
        daemon: &FabricDaemon,
        peer: &FabricDaemon,
        op: PeerFrameOp,
        payload: T,
    ) -> FabricResult<(PeerFrameOp, Vec<u8>)> {
        let payload = minicbor::to_vec(payload).unwrap();
        daemon.handle_peer_envelope(sign_peer_frame(peer.identity(), 1, op, payload)).await
    }

    /// The keys of an encoded map.
    fn keys(bytes: &[u8]) -> Vec<u64> {
        let mut decoder = minicbor::Decoder::new(bytes);
        let count = decoder.map().unwrap().unwrap();
        (0..count)
            .map(|_| {
                let key = decoder.u64().unwrap();
                decoder.skip().unwrap();
                key
            })
            .collect()
    }

    /// An older peer reads the same bytes as before for a command without process state.
    #[test]
    fn only_a_command_with_process_state_has_its_fields_on_the_wire() {
        let plain = keys(&minicbor::to_vec(run(&["id"], None)).unwrap());
        let with_state = keys(&minicbor::to_vec(run(&["id"], Some(user()))).unwrap());
        assert!(plain.iter().all(|&key| key < 10), "{plain:?}");
        assert_eq!(with_state, [plain, vec![10, 11]].concat());
        // Input is only sent as a request of its own, which an older peer refuses.
        let mut piped = run(&["id"], Some(user()));
        assert_eq!(piped.op(), PeerFrameOp::ExecRunProcess);
        piped.stdin = Some(Vec::new());
        assert_eq!(piped.op(), PeerFrameOp::ExecRunProcessInput);
        assert_eq!(run(&["id"], None).op(), PeerFrameOp::ExecRun);
    }

    /// The next request to a warm microVM that is not about the root filesystem of its commands.
    fn next_request(guest: &mut UnboundedReceiver<GuestAgentReq>) -> GuestAgentReq {
        loop {
            let asked = guest.try_recv().unwrap();
            if !matches!(asked, GuestAgentReq::AdvanceRootfs { .. }) {
                return asked;
            }
        }
    }

    /// The arguments and input of the next command that a warm microVM is asked for, which has the process state of [`user`].
    fn next_command(guest: &mut UnboundedReceiver<GuestAgentReq>) -> (Vec<String>, Vec<u8>) {
        let asked = next_request(guest);
        let GuestAgentReq::ExecIsolatedProcess { argv, stdin, process, .. } = asked else {
            panic!("{asked:?}")
        };
        assert_eq!(process, Some(user()));
        (argv, stdin)
    }

    #[tokio::test]
    async fn a_pool_command_runs_with_its_process_state_or_not_at_all() {
        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("ran");
        let ([a, _b], _, mut warm) = pair_with_warm_vms(tmp.path(), 1).await;
        let app = app_with_a_disk(&a, tmp.path()).await;
        let argv =vec!["touch".to_string(), marker.to_str().unwrap().to_string()];

        let request = GuestFleetReq::PoolExecProcess {
            nodes: Vec::new(),
            argv: argv.clone(),
            sync_workspace: false,
            process: user(),
        };
        let answer = ask(&a, Some(&app), &request).await;
        let GuestFleetResp::PoolExecProcessResult { results, not_started } = answer else {
            panic!("{answer:?}")
        };
        let ran: Vec<_> = results.iter().map(|r| (r.node_name.as_str(), r.exit_code)).collect();
        assert_eq!(ran, [("b", 7)], "{results:?} {not_started:?}");
        let refused: Vec<_> = not_started.iter().map(|node| node.node_name.as_str()).collect();
        assert_eq!(refused, ["a"], "{not_started:?}");
        assert_eq!(next_command(&mut warm), (argv.clone(), Vec::new()));

        // The control socket reports a refusal as a failure of the node. Without a microVM to take the root filesystem from, every node refuses.
        let command = VmCommand { argv, process: Some(user()), ..Default::default() };
        let outcome = a.exec_pool(Vec::new(), command, false, 5, None).await.unwrap();
        let results = outcome.into_results();
        let failed: Vec<_> = results.iter().map(|r| (r.node_name.as_str(), r.exit_code)).collect();
        assert_eq!(failed, [("a", -1), ("b", -1)], "{results:?}");
        assert!(!marker.exists(), "the command ran on a host");
        assert!(warm.try_recv().is_err());
    }

    #[tokio::test]
    async fn every_stage_of_a_pipe_runs_with_the_process_state() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut warm) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, _] = &pair;
        let app = app_with_a_disk(a, tmp.path()).await;
        let pipe = |first: &str, second: &str| GuestFleetReq::PipeExecProcess {
            stages: vec![vec!["first".into()], vec!["second".into()]],
            peer_a: Some(first.into()),
            peer_b: Some(second.into()),
            process: user(),
        };

        let answer = ask(a, Some(&app), &pipe("b", "b")).await;
        let GuestFleetResp::ExecResult { executed_on_node, exit_code, stdout, stderr } = answer else {
            panic!("{answer:?}")
        };
        assert_eq!((executed_on_node.as_str(), exit_code), ("b|b", 7));
        assert_eq!((stdout, stderr), (b"out".to_vec(), b"errerr".to_vec()));
        assert_eq!(next_command(&mut warm), (vec!["first".into()], Vec::new()));
        assert_eq!(next_command(&mut warm), (vec!["second".into()], b"out".to_vec()));

        // This host has no microVM for a stage. Once the first one has run, the pipe must not start again elsewhere.
        let answer = ask(a, Some(&app), &pipe("a", "b")).await;
        assert!(matches!(answer, GuestFleetResp::NotStarted { .. }), "{answer:?}");
        assert!(warm.try_recv().is_err());
        let answer = ask(a, Some(&app), &pipe("b", "a")).await;
        assert!(
            matches!(&answer, GuestFleetResp::Error { message } if message.starts_with("stage 2")),
            "{answer:?}"
        );
    }

    #[tokio::test]
    async fn a_warm_vm_starts_a_command_of_a_peer_with_its_process_state() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut guest) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, b] = &pair;
        let (_, rootfs_epoch) = flush(b, b"disk").await;

        let request = run(&["id"], Some(user()));
        let (op, bytes) = receive(b, a, PeerFrameOp::ExecRunProcess, request).await.unwrap();
        assert_eq!(op, PeerFrameOp::ExecResult);
        let outcome: RemoteExecOutcome = minicbor::decode(&bytes).unwrap();
        assert_eq!((outcome.exit_code, outcome.stdout), (7, b"out".to_vec()));
        assert_eq!(
            guest.try_recv().unwrap(),
            GuestAgentReq::ExecIsolatedProcess {
                argv: vec!["id".into()],
                cwd: Some("/workspace".into()),
                env: Vec::new(),
                stdin: Vec::new(),
                rootfs_epoch,
                exec_id: Some(ID),
                process: Some(user()),
            }
        );

        // A command that asks for no process state gets that of every process.
        receive(b, a, PeerFrameOp::ExecRun, run(&["id"], None)).await.unwrap();
        let plain = guest.try_recv().unwrap();
        let GuestAgentReq::ExecIsolatedProcess { exec_id: None, process, .. } = plain else {
            panic!("{plain:?}")
        };
        assert_eq!(process, Some(ProcessAttributes::default()));
    }

    /// `Exec` would run the command as root, on the files that every other command of the microVM has, and perhaps for the second time.
    #[tokio::test]
    async fn a_command_that_a_warm_vm_does_not_answer_is_not_asked_for_in_another_way() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut guest) = pair_with_warm_vms(tmp.path(), 2).await;
        let [a, b] = &pair;
        flush(b, b"disk").await;

        let request = run(&["hang up"], Some(user()));
        receive(b, a, PeerFrameOp::ExecRunProcess, request).await.unwrap_err();
        let asked = guest.try_recv().unwrap();
        assert!(matches!(asked, GuestAgentReq::ExecIsolatedProcess { .. }), "{asked:?}");
        assert!(guest.try_recv().is_err(), "the command was asked for again");

        let binary = ExecBinaryPayload {
            binary_bytes: b"binary".to_vec(),
            argv: vec!["tool".into(), "hang up".into()],
            env: Vec::new(),
            cwd: None,
            stdin: Vec::new(),
            workspace_manifest: None,
            exec_id: None,
            process: Some(user()),
        };
        run_binary(b, tmp.path(), &binary).await.unwrap_err();
        let asked = guest.try_recv().unwrap();
        assert!(matches!(asked, GuestAgentReq::ExecIsolatedProcess { .. }), "{asked:?}");
        assert!(guest.try_recv().is_err(), "the binary was asked for again");

        receive(b, a, PeerFrameOp::ExecRun, run(&["hang up"], None)).await.unwrap_err();
        let asked = guest.try_recv().unwrap();
        assert!(matches!(asked, GuestAgentReq::ExecIsolatedProcess { .. }), "{asked:?}");
        assert!(guest.try_recv().is_err(), "the command was asked for again");
    }

    /// Run `binary` in the warm microVM of `daemon` for the binaries of peers, with an image in `dir`.
    async fn run_binary(
        daemon: &FabricDaemon,
        dir: &Path,
        binary: &ExecBinaryPayload,
    ) -> FabricResult<ExecBinaryOutcome> {
        let image = dir.join("x86_64.ext4");
        std::fs::write(&image, b"image").unwrap();
        daemon.execute_binary_with(Ok(WarmRoot::Image(image)), binary).await
    }

    /// The request of a session that has flushed the snapshot `rootfs`.
    fn after(rootfs: (Digest32, u64), argv: &[&str]) -> ExecRunPayload {
        ExecRunPayload {
            rootfs_digest: Some(rootfs.0),
            rootfs_epoch: Some(rootfs.1),
            ..run(argv, None)
        }
    }

    /// Change the disk of `app` and put the snapshot of it into the store of `daemon`.
    pub(crate) async fn flush(daemon: &FabricDaemon, disk: &[u8]) -> (Digest32, u64) {
        let disks = daemon.config.state_dir.join("disks");
        std::fs::create_dir_all(&disks).unwrap();
        std::fs::write(disks.join("app.ext4"), disk).unwrap();
        let (digest, _, epoch) = daemon.sync_durable_disk_once("app").await.unwrap();
        (digest, epoch)
    }

    /// Nothing of a block of zeros goes to the peers, so that the block has changed is easily missed.
    #[tokio::test]
    async fn a_disk_with_a_cleared_block_or_another_size_is_a_later_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let [_, b] = &enrolled_pair_on(tmp.path(), [without_boot_files(), without_boot_files()]).await;
        let block =crate::durable_disk::DURABLE_BLOCK_SIZE;
        let mut disk = vec![1; 2 * block];
        let first = flush(b, &disk).await;
        assert_eq!(flush(b, &disk).await, first);
        disk[block..].fill(0);
        let cleared = flush(b, &disk).await;
        assert!(cleared.1 > first.1, "{first:?} {cleared:?}");
        disk.extend(vec![0; block]);
        let grown = flush(b, &disk).await;
        assert!(grown.1 > cleared.1, "{cleared:?} {grown:?}");
    }

    #[tokio::test]
    async fn a_disk_that_is_put_back_is_a_later_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let [_, b] = &enrolled_pair(tmp.path()).await;
        let disk = b.config.state_dir.join("disks/app.ext4");
        std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
        flush(b, b"earlier").await;
        let earlier = b.disk_store.get_root("app").unwrap().unwrap();
        let later = flush(b, b"later").await;

        b.restore_durable_disk(&earlier).await.unwrap();
        assert_eq!(std::fs::read(&disk).unwrap(), b"earlier");
        let (_, blocks, epoch) = b.sync_durable_disk_once("app").await.unwrap();
        assert_eq!(blocks, 0, "the disk is not that of the root");
        assert!(epoch > later.1, "{later:?} {epoch}");
    }

    fn assert_runs_at(guest: &mut UnboundedReceiver<GuestAgentReq>, epoch: u64) {
        let asked = guest.try_recv().unwrap();
        let sees = matches!(asked, GuestAgentReq::ExecIsolatedProcess { rootfs_epoch, .. } if rootfs_epoch == epoch);
        assert!(sees, "{asked:?}");
    }

    #[tokio::test]
    async fn a_warm_vm_gets_a_later_snapshot_before_a_command_that_needs_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut guest) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, b] = &pair;
        let send = |rootfs| receive(b, a, PeerFrameOp::ExecRun, after(rootfs, &["id"]));

        // The microVM starts with the first snapshot.
        let first = flush(b, &[1; 300_000]).await;
        for _ in 0..2 {
            send(first).await.unwrap();
            assert_runs_at(&mut guest, first.1);
        }

        let second = flush(b, &[2; 300_000]).await;
        assert!(second.1 > first.1, "{first:?} {second:?}");
        send(second).await.unwrap();
        let (digest, epoch) = second;
        assert_eq!(guest.try_recv().unwrap(), GuestAgentReq::AdvanceRootfs { epoch, digest });
        assert_runs_at(&mut guest, epoch);
        // A command of before the flush may see it, and still says what it needs at least.
        send(first).await.unwrap();
        assert_runs_at(&mut guest, first.1);

        // The store has neither of these.
        for missing in [(digest, epoch + 1), (first.0, epoch)] {
            let refused = send(missing).await.map(|(op, _)| op);
            assert!(!matches!(refused, Ok(PeerFrameOp::ExecResult)), "{missing:?}: {refused:?}");
        }
        assert!(guest.try_recv().is_err());
        assert!(b.vms.lock().await.contains_key(&hex_encode(&warm_vm_id(1))), "the microVM started again");
    }

    #[tokio::test]
    async fn no_command_runs_in_a_warm_vm_that_cannot_get_the_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, starter, mut guest) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, b] = &pair;
        let first = flush(b, &[1; 300_000]).await;
        receive(b, a, PeerFrameOp::ExecRun, after(first, &["id"])).await.unwrap();
        assert_runs_at(&mut guest, first.1);
        let mut root = b.disk_store.get_root("app").unwrap().unwrap();
        root.epoch = 100;
        b.disk_store.commit_root(&root).unwrap();
        let rootfs = (root.digest().unwrap(), root.epoch);

        let answer = receive(b, a, PeerFrameOp::ExecRun, after(rootfs, &["id"])).await;
        let ran = matches!(answer, Ok((PeerFrameOp::ExecResult, _)));
        assert!(!ran, "no other microVM can start");
        let asked = guest.try_recv().unwrap();
        assert!(matches!(asked, GuestAgentReq::AdvanceRootfs { epoch: 100, .. }), "{asked:?}");
        while let Ok(asked) = guest.try_recv() {
            assert!(!matches!(asked, GuestAgentReq::ExecIsolatedProcess { .. }), "{asked:?}");
        }
        assert!(b.vms.lock().await.is_empty(), "it is there for the next command");
        assert!(b.rootfs_images.lock().await.is_empty());

        // One that starts after the snapshot has it from the start.
        starter.left.add_permits(1);
        receive(b, a, PeerFrameOp::ExecRun, after(rootfs, &["id"])).await.unwrap();
        assert_runs_at(&mut guest, 100);
    }

    /// The parser of the guest reads what the daemon serves.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_guest_reads_the_disk_that_it_was_offered_and_no_other() {
        use ext4_view::Ext4Read;
        use fabric_guest_init::rootfs::RemoteImage;

        async fn open(
            daemon: &FabricDaemon,
            vm: Option<&str>,
            epoch: u64,
        ) -> std::io::Result<RemoteImage<std::os::unix::net::UnixStream>> {
            let (guest, host) = std::os::unix::net::UnixStream::pair().unwrap();
            host.set_nonblocking(true).unwrap();
            let host = UnixStream::from_std(host).unwrap();
            let (daemon, vm) = (daemon.clone(), vm.map(String::from));
            tokio::spawn(async move { daemon.serve_guest_fleet_unix_stream(vm.as_deref(), host).await });
            tokio::task::spawn_blocking(move || RemoteImage::request(guest, epoch)).await.unwrap()
        }

        /// The bytes at `offset`, and the image for the next read.
        async fn read<S: std::io::Read + std::io::Write + Send + 'static>(
            mut image: RemoteImage<S>,
            offset: usize,
            length: usize,
        ) -> (Result<Vec<u8>, String>, RemoteImage<S>) {
            tokio::task::spawn_blocking(move || {
                let mut bytes = vec![0; length];
                let read = image.read(offset as u64, &mut bytes).map_err(|e| e.to_string());
                (read.map(|()| bytes), image)
            })
            .await
            .unwrap()
        }

        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, _guest) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, b] = &pair;
        // The microVM starts with a copy of this one, and is offered only what comes later.
        let start = flush(b, b"disk").await;
        receive(b, a, PeerFrameOp::ExecRun, after(start, &["id"])).await.unwrap();
        let first: Vec<u8> = (0..300_000_u32).map(|byte| (byte % 251) as u8).collect();
        let rootfs = flush(b, &first).await;
        receive(b, a, PeerFrameOp::ExecRun, after(rootfs, &["id"])).await.unwrap();

        let warm = hex_encode(&warm_vm_id(1));
        let (vm, epoch) = (Some(warm.as_str()), rootfs.1);
        for (vm, epoch) in [(None, epoch), (Some("another"), epoch), (vm, epoch + 1)] {
            let refused = open(b, vm, epoch).await.unwrap_err().to_string();
            assert!(refused.contains("no root file system of epoch"), "{vm:?} {epoch}: {refused}");
        }
        let image = open(b, vm, epoch).await.unwrap();
        let (read_bytes, image) = read(image, 1000, 200_000).await;
        assert!(read_bytes.unwrap() == first[1000..201_000], "the bytes differ");
        let (past_the_end, image) = read(image, 299_999, 2).await;
        past_the_end.unwrap_err();

        // The next snapshot does not change the disk that a mount still reads.
        let second = flush(b, &[7; 300_000]).await;
        receive(b, a, PeerFrameOp::ExecRun, after(second, &["id"])).await.unwrap();
        let (still, _image) = read(image, 0, 300_000).await;
        assert!(still.unwrap() == first, "the disk of the earlier snapshot changed");
        let (later, _image) = read(open(b, vm, second.1).await.unwrap(), 0, 300_000).await;
        assert!(later.unwrap() == [7; 300_000], "the later snapshot has other bytes");
        let left: Vec<_> = std::fs::read_dir(b.config.state_dir.join("disks"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.contains("epoch"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[tokio::test]
    async fn a_warm_vm_starts_a_binary_with_its_process_state() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut guest) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, b] = &pair;
        let binary = ExecBinaryPayload {
            binary_bytes: b"binary".to_vec(),
            argv: vec!["tool".into(), "argument".into()],
            env: vec![("A".into(), "1".into())],
            cwd: None,
            stdin: b"in".to_vec(),
            workspace_manifest: None,
            exec_id: Some(ID),
            process: Some(user()),
        };
        let outcome = run_binary(b, tmp.path(), &binary).await.unwrap();
        assert_eq!((outcome.exit_code, outcome.stdout), (7, b"out".to_vec()));
        let asked = guest.try_recv().unwrap();
        let GuestAgentReq::ExecIsolatedProcess { argv, env, stdin, exec_id, process, .. } = asked
        else {
            panic!("{asked:?}")
        };
        assert_eq!(argv[1..], ["argument"]);
        assert_eq!((env, stdin), (binary.env.clone(), b"in".to_vec()));
        assert_eq!((exec_id, process), (Some(ID), Some(user())));

        // Without a microVM the binary would run as the user of the daemon.
        let refused = a.execute_in_warm_x86_peer_vm(&binary).await;
        let says_why = matches!(&refused, Err(FabricError::Unsupported(why)) if why.contains("needs KVM"));
        assert!(says_why, "{refused:?}");
    }

    #[tokio::test]
    async fn a_host_does_not_run_a_command_with_process_state_as_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("ran");
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let argv = vec!["touch".to_string(), marker.to_str().unwrap().to_string()];

        // Neither has a microVM for the command: the guest that asks has no name. And no peer is called nobody.
        for peer in ["a", "b", "nobody"] {
            let request = GuestFleetReq::FleetExecProcess {
                peer: Some(peer.into()),
                arch: None,
                argv: argv.clone(),
                sync_workspace: false,
                exec_id: None,
                process: Some(user()),
            };
            let answer = ask(a, None, &request).await;
            assert!(matches!(answer, GuestFleetResp::NotStarted { .. }), "on {peer}: {answer:?}");
            assert!(!marker.exists(), "the command ran on {peer}");
        }

        let command: Vec<&str> = argv.iter().map(String::as_str).collect();
        let on_gpu = ExecRunPayload {
            source_vm_name: None,
            gpu_native: Some("cuda".into()),
            ..run(&command, Some(user()))
        };
        let (op, _) = receive(b, a, PeerFrameOp::ExecRunProcess, on_gpu).await.unwrap();
        assert_eq!(op, PeerFrameOp::ExecNotStarted);
        assert!(!marker.exists(), "the command ran for the GPU");

        // The same command without process state runs in the sandbox of the host, which has not the directory of the marker.
        let request = GuestFleetReq::FleetExec {
            peer: Some("b".into()),
            arch: None,
            argv,
            sync_workspace: false,
            require_gpu: None,
        };
        let answer = ask(a, None, &request).await;
        assert!(
            matches!(&answer, GuestFleetResp::ExecResult { exit_code, .. } if *exit_code != 0),
            "{answer:?}"
        );
        assert!(!marker.exists(), "the command ran outside the sandbox");
    }

    /// The files of a host look like those of the guest, so a command that ran with them would look right and be wrong.
    #[tokio::test]
    async fn a_command_for_the_root_filesystem_of_a_vm_does_not_run_with_that_of_a_host() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair_on(tmp.path(), [without_boot_files(), without_boot_files()]).await;
        let (bootable, _, _guest) = pair_with_warm_vms(&tmp.path().join("bootable"), 1).await;
        let request = run(&["true"], None);

        let unsupported = |refused: FabricResult<RemoteExecOutcome>, on: &str| {
            assert!(matches!(refused, Err(FabricError::Unsupported(_))), "{on}: {refused:?}");
        };
        unsupported(a.run_on(None, &request).await, "the asking host");
        flush(b, b"disk").await;
        unsupported(b.execute_in_rootfs_matched_warm_peer_vm(&request).await, "a host without a kernel");
        unsupported(
            bootable[1].execute_in_rootfs_matched_warm_peer_vm(&request).await,
            "a host without the root filesystem",
        );
        let peer = a.peers.lock().await.values().next().unwrap().clone();
        let refused = a.run_on(Some(&a.choose(peer).unwrap()), &request).await;
        assert!(
            matches!(&refused, Err(e) if e.to_string().contains("no warm microVM for 'app'")),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn a_peer_that_does_not_report_process_state_is_not_asked() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _b] = &enrolled_pair(tmp.path()).await;
        let known = a.peers.lock().await.values().next().unwrap().clone();
        let mut older = known.clone();
        older.meta.capabilities = None;
        let payload = minicbor::to_vec(run(&["id"], Some(user()))).unwrap();
        let op = PeerFrameOp::ExecRunProcess;

        let refused = a.call_peer_to_run::<RemoteExecOutcome>(&older, op, payload.clone()).await;
        assert!(
            matches!(&refused, Err(FabricError::Unsupported(why)) if why.contains("does not report")),
            "{refused:?}"
        );
        // The other one is asked, and says why it cannot.
        let refused = a.call_peer_to_run::<RemoteExecOutcome>(&known, op, payload).await;
        assert!(
            matches!(&refused, Err(FabricError::Unsupported(why)) if why.contains("b has no warm microVM for")),
            "{refused:?}"
        );
    }

    /// The guest runs the command itself then, which it does only after `Unsupported`.
    #[tokio::test]
    async fn a_host_is_no_peer_of_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _b] = &enrolled_pair(tmp.path()).await;
        let command = PeerCommand::new(a, run(&["id"], Some(user())));
        let environment =
            PeerEnvironment::WarmVm { rootfs: RootfsSnapshot { digest: Digest32([1; 32]), epoch: 1 } };
        let spec = exec_spec(&command.request);
        let refused = command.run(a.identity().host_id, environment, &spec).await;
        assert!(
            matches!(&refused, Err(FabricError::Unsupported(why)) if why.contains("is no peer")),
            "{refused:?}"
        );
    }

    /// A command that started without the last writes of its own guest would work with old files and still look right.
    #[tokio::test]
    async fn a_command_does_not_leave_a_guest_whose_writes_were_not_flushed() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut warm) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, _] = &pair;
        let disks = a.config.state_dir.join("disks");
        std::fs::create_dir_all(&disks).unwrap();
        let vsock = tmp.path().join("app.sock");
        let _app = serve_fake_guest(&vsock, ID);
        let app = track_fake_vm(a, [1; 16], Some("app"), vsock).await;
        let with_state = GuestFleetReq::FleetExecProcess {
            peer: Some("b".into()),
            arch: None,
            argv: vec!["id".into()],
            sync_workspace: false,
            exec_id: None,
            process: Some(user()),
        };

        // The guest ends `sync` with an error.
        std::fs::write(disks.join("app.ext4"), b"disk").unwrap();
        let answer = ask(a, Some(&app), &with_state).await;
        assert!(
            matches!(&answer, GuestFleetResp::NotStarted { message } if message.contains("flush")),
            "{answer:?}"
        );
        let plain = GuestFleetReq::FleetExec {
            peer: Some("b".into()),
            arch: None,
            argv: vec!["id".into()],
            sync_workspace: false,
            require_gpu: None,
        };
        let answer = ask(a, Some(&app), &plain).await;
        assert!(
            matches!(&answer, GuestFleetResp::Error { message } if message.contains("flush")),
            "{answer:?}"
        );
        assert!(warm.try_recv().is_err(), "the command reached the peer");

        // A guest whose `sync` succeeds has its disk in the store.
        let vsock = tmp.path().join("clean.sock");
        let mut clean = serve_fake_guest_that_exits(&vsock, ID, 0);
        let clean_vm = track_fake_vm(a, [2; 16], Some("clean"), vsock).await;
        std::fs::write(disks.join("clean.ext4"), b"disk").unwrap();
        let flushed = a.flush_and_sync_parent_rootfs(&clean_vm, "clean").await.unwrap();
        assert!(flushed.is_some());
        let asked = clean.recv().await.unwrap();
        assert!(
            matches!(&asked, GuestAgentReq::Exec { argv, .. } if argv == &["/bin/sync"]),
            "{asked:?}"
        );

        // Without a durable disk there is nothing that a peer could open.
        std::fs::remove_file(disks.join("app.ext4")).unwrap();
        let answer = ask(a, Some(&app), &with_state).await;
        assert!(
            matches!(&answer, GuestFleetResp::NotStarted { message } if message.contains("no durable disk")),
            "{answer:?}"
        );
    }

    #[tokio::test]
    async fn a_command_in_the_workspace_starts_elsewhere_as_it_would_have_in_its_guest() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut warm) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, b] = &pair;
        let app = app_with_a_disk(a, tmp.path()).await;
        let workspace = tmp.path().join("app-workspace");
        std::fs::create_dir_all(workspace.join("inner")).unwrap();
        let request = GuestFleetReq::FleetExecInWorkspace {
            argv: vec!["make".into()],
            env: vec![("A".into(), "1".into())],
            cwd: "/workspace/inner".into(),
            stdin: b"in".to_vec(),
            exec_id: ID,
            process: user(),
        };

        // The guest has no workspace yet, so nothing starts and it may run the command itself.
        let answer = ask(a, Some(&app), &request).await;
        assert!(matches!(answer, GuestFleetResp::NotStarted { .. }), "{answer:?}");
        assert!(warm.try_recv().is_err());

        a.vms.lock().await.get_mut(&app).unwrap().workspace_dir = Some(workspace);
        let answer = ask(a, Some(&app), &request).await;
        assert!(matches!(answer, GuestFleetResp::ExecResult { exit_code: 7, .. }), "{answer:?}");
        let asked = next_request(&mut warm);
        let GuestAgentReq::ExecIsolatedProcess { argv, cwd, env, stdin, exec_id, process, .. } = asked else {
            panic!("{asked:?}")
        };
        assert_eq!((argv, cwd), (vec!["make".into()], Some("/workspace/inner".into())));
        assert_eq!((env, stdin), (vec![("A".into(), "1".into())], b"in".to_vec()));
        assert_eq!((exec_id, process), (Some(ID), Some(user())));

        let peer = b.identity().host_id;
        a.revoke_peer(peer).await.unwrap();
        let answer = ask(a, Some(&app), &request).await;
        assert!(matches!(answer, GuestFleetResp::NotStarted { .. }), "{answer:?}");
    }

    #[tokio::test]
    async fn a_binary_goes_nowhere_without_the_workspace_that_it_needs() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, _warm) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, _b] = &pair;
        let app = app_with_a_disk(a, tmp.path()).await;
        let request = GuestFleetReq::FleetExecBinary {
            target_arch: std::env::consts::ARCH.into(),
            binary_bytes: b"binary".to_vec(),
            argv: vec!["binary".into()],
            env: Vec::new(),
            cwd: None,
            stdin: Vec::new(),
            sync_workspace: true,
        };
        let sent = || a.sent_as.lock().unwrap().iter().filter(|(op, _)| *op == PeerFrameOp::ExecBinaryRemote).count();

        // There is nothing to pack.
        let answer = ask(a, Some(&app), &request).await;
        let GuestFleetResp::Error { message } = answer else { panic!("{answer:?}") };
        assert!(message.contains("has no workspace_dir"), "{message}");
        assert_eq!(sent(), 0);

        let workspace = tmp.path().join("app-workspace");
        std::fs::create_dir(&workspace).unwrap();
        a.vms.lock().await.get_mut(&app).unwrap().workspace_dir = Some(workspace);
        ask(a, Some(&app), &request).await;
        assert_eq!(sent(), 1);
    }

    #[tokio::test]
    async fn a_guest_signals_only_its_own_command_in_a_warm_vm() {
        let tmp = tempfile::tempdir().unwrap();
        let (pair, _, mut warm) = pair_with_warm_vms(tmp.path(), 1).await;
        let [a, b] = &pair;
        flush(b, b"disk").await;
        receive(b, a, PeerFrameOp::ExecRun, run(&["id"], None)).await.unwrap();
        warm.try_recv().unwrap();
        let mut callers = Vec::new();
        for (id, name) in [(1, "app"), (2, "other")] {
            let vsock = tmp.path().join(name);
            let guest = serve_fake_guest(&vsock, ID);
            callers.push((track_fake_vm(a, [id; 16], Some(name), vsock).await, guest));
        }
        let signal = |exec_id| GuestFleetReq::FleetSignal { exec_id, signal: 15, all: true };

        let sent = ask(a, Some(&callers[0].0), &signal(ID)).await;
        assert!(matches!(sent, GuestFleetResp::Ack), "{sent:?}");
        assert_eq!(
            warm.try_recv().unwrap(),
            GuestAgentReq::Signal { exec_id: ID, signal: 15, all: true }
        );
        let unknown = ask(a, Some(&callers[0].0), &signal(GuestExecId([8; 16]))).await;
        assert!(matches!(unknown, GuestFleetResp::Error { .. }), "{unknown:?}");
        warm.try_recv().unwrap();

        let other = ask(a, Some(&callers[1].0), &signal(ID)).await;
        assert!(matches!(other, GuestFleetResp::Error { .. }), "{other:?}");
        assert!(warm.try_recv().is_err(), "the warm microVM of another was asked");
    }
}
