//! Commands of the fleet that run on this host itself and not in a microVM. They run in the process sandbox that `devlease` builds, or not at all.

use std::time::Duration;

use fabric_schema::runtime::AttestationProfile;

use crate::workspace::WorkspaceBundleManifest;

#[cfg(unix)]
pub(crate) use imp::HostSandbox;

/// This operating system has no process sandbox, so its hosts refuse every command.
#[cfg(not(unix))]
#[derive(Debug, Default)]
pub(crate) struct HostSandbox;

/// Most time that a command without a GPU gets.
pub(crate) const MAX_COMMAND_TIME: Duration = Duration::from_secs(300);

/// A command to run on this host.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HostCommand<'a> {
    /// Program and its arguments. A program under `/workspace` is one of the workspace.
    pub(crate) argv: &'a [String],
    /// Variables that the asking guest sets. The ones that name its own directories (`PATH`, `HOME` and `TMPDIR`) are left out, and nothing comes from the environment of the daemon.
    pub(crate) env: &'a [(String, String)],
    /// Directory in which the guest started the command. The sandbox has none of its directories but the workspace, so for any other one the command starts in the root of the workspace.
    pub(crate) cwd: Option<&'a str>,
    pub(crate) stdin: &'a [u8],
    pub(crate) timeout: Duration,
    /// Files that the command gets, and whose changes are returned. Without it the workspace is empty and is thrown away.
    pub(crate) workspace: Option<&'a WorkspaceBundleManifest>,
    /// Contents of the program that runs in place of the one that `argv` names.
    pub(crate) binary: Option<&'a [u8]>,
    /// Set for a command that shares the GPU of this host.
    pub(crate) gpu: Option<GpuRequest<'a>>,
}

/// What a command that shares the GPU of a host says about itself.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GpuRequest<'a> {
    /// `cuda` or `metal`.
    pub(crate) backend: &'a str,
    /// Attestation profile of the session that the command belongs to. A request that names none is refused.
    pub(crate) attestation: Option<&'a AttestationProfile>,
}

/// What came of a [`HostCommand`].
#[derive(Debug)]
pub(crate) struct HostOutcome {
    pub(crate) exit_code: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) updated_workspace: Option<WorkspaceBundleManifest>,
}

#[cfg(not(unix))]
impl crate::daemon::FabricDaemon {
    pub(crate) async fn run_in_sandbox(
        &self,
        _command: HostCommand<'_>,
    ) -> fabric_traits::FabricResult<HostOutcome> {
        Err(fabric_traits::FabricError::Unsupported(
            "this operating system has no process sandbox for a command of the fleet".into(),
        ))
    }
}

#[cfg(unix)]
mod imp {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use devlease::gpu_policy::{
        CudaApiSurface, GpuApi, GpuBinding, GpuOffer, GpuSession, GpuWorkload, decide_gpu_dispatch,
    };
    use devlease::gpu_sandbox::{LINUX_WORKSPACE_DIR, ProbedSandbox, SandboxRequest};
    use fabric_schema::gpu::{GpuDispatchDecision, GpuDispatchPath, GpuSandbox};
    use fabric_schema::runtime::{
        AttestationProfile, IsolationClass, LivenessAndIdleSource, RuntimeCapabilities, RuntimeId,
    };
    use fabric_traits::{FabricError, FabricResult};
    use fabric_vmm::guest_owner::OwnerStore;
    use tokio::io::AsyncWriteExt;
    use tokio::sync::OnceCell;

    use super::{GpuRequest, HostCommand, HostOutcome};
    use crate::daemon::FabricDaemon;
    use crate::workspace::validate_safe_rel_path;

    type Probe = fn(&Path) -> FabricResult<ProbedSandbox>;

    /// Search path of a command: the directories of programs that the sandboxes show.
    const PROGRAM_DIRS: &str =
        "/usr/local/sbin:/usr/local/bin:/opt/homebrew/bin:/usr/sbin:/usr/bin:/sbin:/bin";

    /// Name in the workspace of a program that came with the command.
    const BINARY_NAME: &str = ".fabric-binfmt-exec";

    /// The process sandbox of this host, probed when the first command needs it. A failed probe is repeated for the next command, so a sandbox that is installed later is found.
    #[derive(Debug)]
    pub(crate) struct HostSandbox {
        probe: Probe,
        working: OnceCell<ProbedSandbox>,
    }

    impl Default for HostSandbox {
        fn default() -> Self {
            Self::with_probe(ProbedSandbox::probe)
        }
    }

    impl HostSandbox {
        pub(crate) const fn with_probe(probe: Probe) -> Self {
            Self { probe, working: OnceCell::const_new() }
        }

        /// The sandbox, or `Unsupported` if it does not start a process with `workspace` as its workspace.
        async fn get(&self, workspace: &Path) -> FabricResult<&ProbedSandbox> {
            let (probe, workspace) = (self.probe, workspace.to_path_buf());
            self.working
                .get_or_try_init(|| async move {
                    tokio::task::spawn_blocking(move || probe(&workspace))
                        .await
                        .map_err(|e| FabricError::Transport(format!("probe the sandbox: {e}")))?
                })
                .await
        }
    }

    /// Directory of one command, removed with everything in it when the command is over.
    struct RunDir(PathBuf);

    impl RunDir {
        fn create(path: PathBuf) -> FabricResult<Self> {
            // A daemon that was killed leaves its directories, and the numbers start again with the next one.
            if path.exists() {
                fs::remove_dir_all(&path).map_err(|e| failed("empty", &path, &e))?;
            }
            fs::create_dir_all(&path).map_err(|e| failed("create", &path, &e))?;
            let path = fs::canonicalize(&path).map_err(|e| failed("open", &path, &e))?;
            Ok(Self(path))
        }
    }

    impl Drop for RunDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn failed(action: &str, path: &Path, error: &std::io::Error) -> FabricError {
        FabricError::Transport(format!("cannot {action} '{}': {error}", path.display()))
    }

    /// The directories of a command, as the host and as the command sees them.
    struct Layout {
        /// What the sandbox lets the command write.
        writable: PathBuf,
        /// The workspace, relative to `writable`.
        workspace: &'static str,
        /// The workspace as the command sees it.
        shown: PathBuf,
        home: PathBuf,
        tmp: PathBuf,
    }

    impl Layout {
        fn create(sandbox: GpuSandbox, run: &RunDir) -> FabricResult<Self> {
            let workspace = run.0.join("workspace");
            let layout = match sandbox {
                // It has a `/tmp` of its own.
                GpuSandbox::LinuxBubblewrap => Self {
                    writable: workspace,
                    workspace: "",
                    shown: LINUX_WORKSPACE_DIR.into(),
                    home: "/tmp".into(),
                    tmp: "/tmp".into(),
                },
                // It shows the host's own paths and lets the command write in one of them, so that one holds the other directories too.
                GpuSandbox::MacosSeatbelt => {
                    let layout = Self {
                        writable: run.0.clone(),
                        workspace: "workspace",
                        shown: workspace,
                        home: run.0.join("home"),
                        tmp: run.0.join("tmp"),
                    };
                    for dir in [&layout.home, &layout.tmp] {
                        fs::create_dir(dir).map_err(|e| failed("create", dir, &e))?;
                    }
                    layout
                }
            };
            let workspace = layout.host_workspace();
            fs::create_dir(&workspace).map_err(|e| failed("create", &workspace, &e))?;
            Ok(layout)
        }

        fn host_workspace(&self) -> PathBuf {
            self.writable.join(self.workspace)
        }

        /// The working directory for a guest directory `cwd`, relative to `writable`.
        fn working_dir(&self, cwd: Option<&str>) -> PathBuf {
            let inside = cwd
                .and_then(|cwd| cwd.strip_prefix("/workspace/"))
                .and_then(|rel| validate_safe_rel_path(rel).ok())
                .filter(|rel| self.host_workspace().join(rel).is_dir());
            Path::new(self.workspace).join(inside.unwrap_or_default())
        }

        /// The program that `name` means here. A guest can have a program in a directory where this host has it not, so one that is missing is searched for by its name.
        fn program(&self, name: &str) -> String {
            let path = Path::new(name);
            if let Ok(rel) = path.strip_prefix(LINUX_WORKSPACE_DIR) {
                return self.shown.join(rel).to_string_lossy().into_owned();
            }
            match path.file_name() {
                Some(file) if path.is_absolute() && !path.exists() => file.to_string_lossy().into_owned(),
                _ => name.to_string(),
            }
        }

        fn env(&self, asked: &[(String, String)]) -> BTreeMap<String, String> {
            let own = [
                ("PATH", PROGRAM_DIRS.to_string()),
                ("HOME", self.home.display().to_string()),
                ("TMPDIR", self.tmp.display().to_string()),
                ("FABRIC_REMEXEC_DEPTH", "1".to_string()),
            ];
            let mut env: BTreeMap<String, String> = asked.iter().cloned().collect();
            env.extend(own.map(|(name, value)| (name.to_string(), value)));
            env
        }
    }

    impl FabricDaemon {
        /// Run `command` in the process sandbox of this host.
        ///
        /// # Errors
        ///
        /// `Unsupported` if this host has no working sandbox, or if the GPU policy refuses the command. It has then not started, and nothing may start it on the host without a sandbox.
        pub(crate) async fn run_in_sandbox(
            &self,
            command: HostCommand<'_>,
        ) -> FabricResult<HostOutcome> {
            let Some((program, arguments)) = command.argv.split_first() else {
                return Err(FabricError::InvalidState("a command needs a program".into()));
            };
            let root = self.config.state_dir.join("exec-work");
            let node = &self.identity.node_name;
            let sandbox = self.host_sandbox.get(&root).await.map_err(|e| {
                FabricError::Unsupported(format!(
                    "{node} runs no command of the fleet outside a microVM, because it has no working sandbox: {e}"
                ))
            })?;
            let path = match command.gpu {
                Some(gpu) => self.sandboxed_gpu_path(gpu, sandbox.kind())?,
                // The same sandbox holds a command without a GPU. `devlease` names it after the only path that needs one.
                None => GpuDispatchPath::TrustedPoolSandbox { sandbox: sandbox.kind() },
            };

            let number = self.req_seq.fetch_add(1, Ordering::Relaxed);
            let run = RunDir::create(root.join(format!("run-{number}")))?;
            let layout = Layout::create(sandbox.kind(), &run)?;
            let workspace = layout.host_workspace();
            let lent =
                self.lend_workspace(&workspace, OwnerStore::Fixed, command.workspace, None).await?;

            let binary = workspace.join(BINARY_NAME);
            let program = match command.binary {
                Some(contents) => {
                    fs::write(&binary, contents)
                        .and_then(|()| fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)))
                        .map_err(|e| failed("write", &binary, &e))?;
                    layout.shown.join(BINARY_NAME).display().to_string()
                }
                None => layout.program(program),
            };
            let request = SandboxRequest {
                argv: std::iter::once(program).chain(arguments.iter().cloned()).collect(),
                env: layout.env(command.env),
                working_dir: layout.working_dir(command.cwd),
                workspace: layout.writable.clone(),
                // A command could always reach the network of its host, which the same peers reach through a tunnel as well.
                share_network: true,
            };
            let output =
                run_to_end(sandbox.command(path, &request)?, command.stdin, command.timeout).await?;

            let updated_workspace = match command.workspace {
                Some(manifest) => {
                    if command.binary.is_some() {
                        // The command may have removed its own program.
                        let _ = fs::remove_file(&binary);
                    }
                    self.changed_workspace(&workspace, manifest.workspace_id.clone(), &lent).await
                }
                None => None,
            };
            Ok(HostOutcome {
                exit_code: exit_code(output.status),
                stdout: output.stdout,
                stderr: output.stderr,
                updated_workspace,
            })
        }

        /// The path on which `sandbox` may run a command that shares the GPU of this host, or why the policy refuses it.
        fn sandboxed_gpu_path(
            &self,
            gpu: GpuRequest<'_>,
            sandbox: GpuSandbox,
        ) -> FabricResult<GpuDispatchPath> {
            let node = &self.identity.node_name;
            let refused = |why: String| {
                FabricError::Unsupported(format!("{node} does not run a command for {}: {why}", gpu.backend))
            };
            // A command that asks for the host's GPU stack needs all of it.
            let (workload, api) = match gpu.backend.to_ascii_lowercase().as_str() {
                "cuda" => (GpuWorkload::Cuda(CudaApiSurface::FullStack), GpuApi::Cuda),
                "metal" => (GpuWorkload::MetalProcess, GpuApi::Metal),
                _ => return Err(refused("no sandbox shows such a GPU".into())),
            };
            let Some(attestation) = gpu.attestation else {
                return Err(refused("the request does not say how its session is attested".into()));
            };
            let has_gpu = crate::daemon_m19::host_matches_gpu_backend(&self.host_caps.gpus, gpu.backend);
            let offer = has_gpu.then_some(GpuOffer {
                host_id: self.identity.host_id,
                api,
                binding: GpuBinding::HostDriver { sandbox: Some(sandbox) },
                free_vram_bytes: 0,
                inflight: 0,
            });
            let runtime = asking_runtime(attestation)?;
            let session = GpuSession {
                host_id: self.identity.host_id,
                runtime: &runtime,
                attestation,
                // Only a guest of this daemon and a node that its operator enrolled reach this. A fabric with several tenants that do not trust each other has no such pool, and does not enrol their nodes with one another.
                pool_trusted: true,
                native_opt_in: true,
                confidential_state_importable: false,
            };
            let decision = decide_gpu_dispatch(workload, 0, &session, offer.as_slice())
                .map_err(|e| FabricError::InvalidState(format!("decide the path to a GPU: {e}")))?;
            match decision {
                GpuDispatchDecision::Dispatch { path, .. } => Ok(path),
                GpuDispatchDecision::Refuse { reason } => Err(refused(format!("{reason:?}"))),
            }
        }
    }

    /// The runtime of a session that is attested by `attestation`. The policy reads its isolation class, and the rest only for a device that it could pass through, which this host does not offer.
    fn asking_runtime(attestation: &AttestationProfile) -> FabricResult<RuntimeCapabilities> {
        let isolation = match attestation {
            AttestationProfile::HardwareTeeQuote { .. } => IsolationClass::ConfidentialVm,
            AttestationProfile::SignedArtifactOnly | AttestationProfile::SignedWorkerQuote => {
                IsolationClass::HardwareVm
            }
        };
        let runtime_id = RuntimeId::new(RuntimeId::CORE_KVM)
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

    async fn run_to_end(
        command: Command,
        input: &[u8],
        timeout: Duration,
    ) -> FabricResult<std::process::Output> {
        let mut child = tokio::process::Command::from(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| FabricError::Transport(format!("start the sandbox: {e}")))?;
        let stdin = child.stdin.take();
        let feed = async {
            if let Some(mut stdin) = stdin {
                // The command does not have to read its input.
                let _ = stdin.write_all(input).await;
            }
        };
        let run = async { tokio::join!(feed, child.wait_with_output()).1 };
        tokio::time::timeout(timeout, run)
            .await
            .map_err(|_| {
                FabricError::Transport(format!("the command did not end in {} s", timeout.as_secs()))
            })?
            .map_err(|e| FabricError::Transport(format!("wait for the command: {e}")))
    }

    /// The exit code as a shell gives it, which is 128 and the number of the signal for a command that one ended.
    fn exit_code(status: std::process::ExitStatus) -> i32 {
        match (status.code(), status.signal()) {
            (Some(code), _) => code,
            (None, Some(signal)) => 128 + signal,
            (None, None) => 1,
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
