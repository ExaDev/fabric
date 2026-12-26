//! Takes the commands that the exec hook of the guest kernel hands over, and runs on a peer those that belong there.
//!
//! The stub of the hook stands in for a command and waits for the answer. It becomes the command when the agent refuses it, and it ends with the exit code when the agent accepts it. So a refusal is right only while the command has certainly not started: after that, a failure is an exit code and a message on the standard error of the caller, or the command would run twice.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use async_trait::async_trait;
use fabric_schema::exec::{HermeticMemoizeKey, MemoizeEntry, StdioMode};
use fabric_schema::guest_rpc::{
    GuestExecId, GuestFleetReq, GuestFleetResp, MAX_GUEST_RPC_FRAME_LEN,
};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{ExecProcessHandle, ExecSpec, FabricError, FabricResult, RemoteRunner};
use remexec::{GuestProfile, StubAgent, StubAgentConfig};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::{Pid, PidfdFlags, PidfdGetfdFlags, pidfd_getfd, pidfd_open};
use tokio::task::JoinHandle;

use crate::agent::{read_frame, write_frame};
use crate::local_programs::should_skip_basename;
use crate::offload_signals::{SIGNAL_RETRY, new_exec_id};
use crate::remexec_ctl::Controller;
use crate::seams::{FABRIC_RUN_DIR, ask_fleet, connect_fleet};

/// Exit code of a command that has no result.
const NO_RESULT: i32 = 126;
const SIGKILL: u32 = 9;

/// What an agent depends on besides the kernel.
#[derive(Debug, Clone)]
pub struct ExecAgentConfig {
    /// Unix socket that takes the place of the host's `fabricd`, for tests.
    pub fleet: Option<String>,
    /// The directory whose content goes with a command and comes back. A command that starts elsewhere would lose what it writes there.
    pub workspace: PathBuf,
    /// Take commands only from a stub that the exec hook of the kernel started.
    pub require_hook: bool,
}

/// Serve the socket at `path` from a thread of its own. The hook hands over the commands of a terminal shell that starts once this has returned.
pub fn spawn_exec_agent(path: &Path, controller: Arc<Controller>) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(path)?;
    // Every user of the guest starts commands.
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    let config = ExecAgentConfig { fleet: None, workspace: "/workspace".into(), require_hook: true };
    std::thread::spawn(move || {
        if let Err(e) = serve(listener, controller, config) {
            eprintln!("exec agent: {e}");
        }
    });
    Ok(())
}

/// Answer the stubs that connect to `listener`, until that fails.
pub fn serve(listener: UnixListener, controller: Arc<Controller>, config: ExecAgentConfig) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().build()?;
    runtime.block_on(async {
        let listener = tokio::net::UnixListener::from_std(listener)?;
        loop {
            let (stream, _) = listener.accept().await?;
            let (controller, config) = (Arc::clone(&controller), config.clone());
            tokio::spawn(async move {
                if let Err(e) = answer(stream, controller, config).await {
                    eprintln!("exec agent: {e}");
                }
            });
        }
    })
}

/// Answer one stub. Each has an agent of its own, because the runner writes the output of the command to the streams of that stub.
async fn answer(
    stream: tokio::net::UnixStream,
    controller: Arc<Controller>,
    config: ExecAgentConfig,
) -> io::Result<()> {
    let require_in_stub = config.require_hook;
    let caller = Caller::new(stream.peer_cred()?.pid())?;
    let agent = Arc::new(OnceLock::new());
    let runner = FleetRunner {
        controller,
        config,
        caller: Arc::new(caller),
        agent: Arc::clone(&agent),
        running: Mutex::new(None),
    };
    let serving = StubAgent::new(
        runner,
        StubAgentConfig {
            // Only recorded results are looked up by the guest, the key and the inputs, and no result is.
            guest: GuestProfile {
                arch: std::env::consts::ARCH.into(),
                cpu_isa: String::new(),
                cpu_abi_profile: String::new(),
                runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).map_err(io::Error::other)?,
                artifact_root: Digest32([0; 32]),
            },
            verifying_key: Default::default(),
            // A recorded result comes without the output of the command.
            memoize_hermetic: false,
            input_tree_root: Digest32([0; 32]),
            session_id: [0; 16],
            // The terminal shells start in the root directory and the namespaces of this process.
            session_pid: std::process::id(),
            require_in_stub,
        },
    );
    agent.get_or_init(|| Arc::downgrade(&serving));
    serving.handle_stream(stream).await
}

/// The process that stands in for a command.
#[derive(Debug)]
struct Caller {
    pid: u32,
    /// Readable once the process has ended.
    process: OwnedFd,
}

impl Caller {
    fn new(pid: Option<i32>) -> io::Result<Self> {
        let unknown = || io::Error::new(io::ErrorKind::InvalidData, "a stub without a process id");
        let pid = pid.and_then(Pid::from_raw).ok_or_else(unknown)?;
        Ok(Self {
            pid: pid.as_raw_nonzero().get().unsigned_abs(),
            process: pidfd_open(pid, PidfdFlags::empty())?,
        })
    }

    /// Standard stream `fd` with the offset that the caller has in it, or `None` if it is closed. A file that is opened again by its name would start at its beginning.
    fn stream(&self, fd: i32) -> io::Result<Option<File>> {
        match pidfd_getfd(&self.process, fd, PidfdGetfdFlags::empty()) {
            Ok(stream) => Ok(Some(stream.into())),
            Err(Errno::BADF) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn write(&self, fd: i32, bytes: &[u8]) -> io::Result<()> {
        match self.stream(fd)? {
            Some(mut stream) => stream.write_all(bytes),
            None => Ok(()),
        }
    }

    /// Give up a command that may have run.
    fn no_result(&self, why: &str) -> i32 {
        if let Err(e) = self.write(2, format!("fabric: {why}\n").as_bytes()) {
            eprintln!("exec agent: {why}, which the caller was not told: {e}");
        }
        NO_RESULT
    }
}

/// Standard input that a command gets as a whole.
#[derive(Debug)]
struct Input {
    bytes: Vec<u8>,
    /// The file that it comes from, and the offset after it.
    file: Option<(File, u64)>,
}

impl Input {
    const NONE: Self = Self { bytes: Vec::new(), file: None };

    /// What a reader of `file` would still get. The offset stays where it is, because the command may yet run here.
    fn rest_of(mut file: File) -> io::Result<Option<Self>> {
        let start = file.stream_position()?;
        let length = file.metadata()?.len().saturating_sub(start);
        if length > MAX_GUEST_RPC_FRAME_LEN as u64 {
            return Ok(None);
        }
        let mut bytes = vec![0; length as usize];
        file.read_exact_at(&mut bytes, start)?;
        Ok(Some(Self { bytes, file: Some((file, start + length)) }))
    }

    /// The command has read it.
    fn consumed(self) -> io::Result<()> {
        match self.file {
            Some((mut file, end)) => file.seek(SeekFrom::Start(end)).map(drop),
            None => Ok(()),
        }
    }
}

/// Runs one command of one caller through the host.
#[derive(Debug)]
struct FleetRunner {
    controller: Arc<Controller>,
    config: ExecAgentConfig,
    caller: Arc<Caller>,
    /// The agent that this runner belongs to, which keeps the request of the stub.
    agent: Arc<OnceLock<Weak<StubAgent<FleetRunner>>>>,
    running: Mutex<Option<JoinHandle<FabricResult<i32>>>>,
}

fn stays(why: impl Into<String>) -> FabricError {
    FabricError::Unsupported(why.into())
}

fn unread(e: io::Error) -> FabricError {
    stays(format!("read the state of the caller: {e}"))
}

impl FleetRunner {
    /// Standard input for `spec`, or why the command has to run where that is.
    fn input(&self, spec: &ExecSpec, may_leave_terminal: bool) -> FabricResult<Input> {
        match spec.state.stdin {
            StdioMode::Closed | StdioMode::DevNull => Ok(Input::NONE),
            // It gets an empty input elsewhere, which only a program that does not ask for one can do with.
            StdioMode::Tty { .. } if may_leave_terminal => Ok(Input::NONE),
            StdioMode::Tty { .. } => Err(stays("it may read the terminal")),
            StdioMode::RegularFile { .. } => {
                let Some(file) = self.caller.stream(0).map_err(unread)? else {
                    return Ok(Input::NONE);
                };
                let input = Input::rest_of(file).map_err(unread)?;
                input.ok_or_else(|| stays("its input is too long for one request"))
            }
            // What is read from it cannot be put back if the command runs here after all.
            StdioMode::Pipe | StdioMode::Capture | StdioMode::Other => Err(stays("its input is not a file")),
        }
    }

    /// The path of the binary that the kernel handed over.
    fn executable(&self) -> FabricResult<PathBuf> {
        let agent = self.agent.get().and_then(Weak::upgrade);
        let request = agent.and_then(|agent| agent.handled().pop());
        let request = request.ok_or_else(|| stays("the request of the stub is gone"))?;
        Ok(PathBuf::from(format!("/proc/{}/fd/{}", self.caller.pid, request.execfd)))
    }

    /// Whether a search for `program`, as a shell does it, finds `executable`. A peer has only the name to go by.
    fn leads_to(program: &str, spec: &ExecSpec, executable: &Path) -> io::Result<bool> {
        let candidates: Vec<PathBuf> = if program.contains('/') {
            vec![Path::new(&spec.cwd).join(program)]
        } else {
            let search = spec.env.iter().find(|(name, _)| name == "PATH");
            let search = search.map_or("", |(_, value)| value);
            search.split(':').map(|dir| Path::new(&spec.cwd).join(dir).join(program)).collect()
        };
        let found = candidates.iter().find_map(|path| {
            let about = fs::metadata(path).ok()?;
            (about.is_file() && about.mode() & 0o111 != 0).then_some(about)
        });
        let handed = fs::metadata(executable)?;
        Ok(found.is_some_and(|found| (found.dev(), found.ino()) == (handed.dev(), handed.ino())))
    }

    /// The input and the environment of `spec` if it goes to a peer, or why it does not.
    fn admit(&self, spec: &ExecSpec) -> FabricResult<Input> {
        let program = spec.argv.first().ok_or_else(|| stays("it has no name"))?;
        let name = program.rsplit('/').next().unwrap_or(program);
        let env: BTreeMap<&str, &str> = spec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let depth = env.get("FABRIC_REMEXEC_DEPTH").and_then(|depth| depth.parse().ok());
        if depth.unwrap_or(0) >= 1 {
            return Err(stays("another command that was placed started it"));
        }
        if should_skip_basename(name) {
            return Err(stays("it acts on this guest"));
        }
        if !Path::new(&spec.cwd).starts_with(&self.config.workspace) {
            return Err(stays("it starts outside the workspace"));
        }
        let executable = self.executable()?;
        if fs::read_link(&executable).map_err(unread)?.starts_with(FABRIC_RUN_DIR) {
            return Err(stays("it acts on this guest"));
        }
        if !Self::leads_to(program, spec, &executable).map_err(unread)? {
            return Err(stays("its name does not lead to its program"));
        }
        let force = env.get("FABRIC_REMEXEC_FORCE_OFFLOAD") == Some(&"1");
        let input = self.input(spec, force || self.controller.is_parallel(name))?;
        if !self.controller.offload(self.caller.pid, name, force) {
            return Err(stays("this guest has room for it"));
        }
        Ok(input)
    }
}

/// Ask the host for the command of `request` and give `caller` what comes back. An error means that it did not start.
fn run_elsewhere(
    caller: &Caller,
    request: &GuestFleetReq,
    exec_id: GuestExecId,
    input: Input,
    fleet: Option<&str>,
) -> FabricResult<i32> {
    let not_started = |e: io::Error| FabricError::Transport(format!("ask the host: {e}"));
    let mut host = connect_fleet(fleet).map_err(not_started)?;
    let answer = match write_frame(&mut host, request) {
        // Nothing of a request that is too long is sent.
        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(not_started(e)),
        Err(e) => Err(e),
        Ok(()) => {
            let kill = GuestFleetReq::FleetSignal { exec_id, signal: SIGKILL, all: true };
            await_answer(host, caller, || ask_fleet(connect_fleet(fleet)?, &kill))
        }
    };
    let (exit_code, stdout, stderr) = match answer {
        Ok(GuestFleetResp::ExecResult { exit_code, stdout, stderr, .. }) => (exit_code, stdout, stderr),
        Ok(GuestFleetResp::NotStarted { message }) => return Err(stays(message)),
        // The answer of a host that does not know the request.
        Ok(GuestFleetResp::Error { message }) if message.starts_with("decode GuestFleetReq") => {
            return Err(stays(message));
        }
        Ok(GuestFleetResp::Error { message }) => return Ok(caller.no_result(&message)),
        Ok(other) => return Ok(caller.no_result(&format!("the host answered {other:?}"))),
        Err(e) => return Ok(caller.no_result(&format!("no answer from the host: {e}"))),
    };
    let given = input
        .consumed()
        .and_then(|()| caller.write(1, &stdout))
        .and_then(|()| caller.write(2, &stderr));
    match given {
        Ok(()) => Ok(exit_code),
        Err(e) => Ok(caller.no_result(&format!("write the output: {e}"))),
    }
}

/// Wait for the answer of `host`. Once `caller` has ended, which leaves nobody to interrupt the command, `kill` is repeated until the command has got it.
fn await_answer(
    mut host: Box<dyn crate::seams::FleetStream>,
    caller: &Caller,
    kill: impl Fn() -> io::Result<GuestFleetResp>,
) -> io::Result<GuestFleetResp> {
    const FOREVER: Option<&Timespec> = None;
    let (mut left, mut killed) = (false, false);
    loop {
        let mut ready = vec![PollFd::new(&host, PollFlags::IN)];
        if !left {
            ready.push(PollFd::new(&caller.process, PollFlags::IN));
        }
        let limit = if left && !killed { Some(&SIGNAL_RETRY) } else { FOREVER };
        retry_on_intr(|| poll(&mut ready, limit))?;
        // Also readable once the host is gone, which the read then reports.
        if !ready[0].revents().is_empty() {
            return read_frame(&mut host);
        }
        left = left || !ready[1].revents().is_empty();
        if left && !killed {
            killed = matches!(kill(), Ok(GuestFleetResp::Ack));
        }
    }
}

#[async_trait]
impl RemoteRunner for FleetRunner {
    /// Ask the host for the command. The host chooses the peer and does not say which before the command has ended, so the handle names none.
    async fn spawn(&self, _session_id: [u8; 16], spec: ExecSpec) -> FabricResult<ExecProcessHandle> {
        let input = self.admit(&spec)?;
        let exec_id = new_exec_id().map_err(|e| stays(format!("name the command: {e}")))?;
        let request = GuestFleetReq::FleetExecInWorkspace {
            process: spec.process_attributes(),
            argv: spec.argv,
            env: spec.env,
            cwd: spec.cwd,
            stdin: input.bytes.clone(),
            exec_id,
        };
        let (caller, fleet) = (Arc::clone(&self.caller), self.config.fleet.clone());
        let running = tokio::task::spawn_blocking(move || {
            run_elsewhere(&caller, &request, exec_id, input, fleet.as_deref())
        });
        *self.running.lock().unwrap_or_else(PoisonError::into_inner) = Some(running);
        Ok(ExecProcessHandle {
            exec_id: exec_id.0,
            remote_host_id: HostId([0; 32]),
            cutthrough_upgraded: false,
        })
    }

    /// The exit code, once the caller has the output. An error means that the command did not start.
    async fn wait(&self, _exec_id: [u8; 16]) -> FabricResult<i32> {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner).take();
        let running = running.ok_or_else(|| FabricError::NotFound("no such command".into()))?;
        match running.await {
            Ok(ended) => ended,
            Err(e) => Ok(self.caller.no_result(&format!("the command was lost: {e}"))),
        }
    }

    async fn signal_pgroup(&self, _exec_id: [u8; 16], _sig: i32) -> FabricResult<()> {
        Err(stays("the stub gets the signals of its command"))
    }

    async fn resize_pty(&self, _exec_id: [u8; 16], _rows: u16, _cols: u16) -> FabricResult<()> {
        Err(stays("a command of the exec hook has no terminal elsewhere"))
    }

    async fn upgrade_pipefs_cutthrough(&self, _exec_id: [u8; 16], _pid: u32) -> FabricResult<bool> {
        Ok(false)
    }

    async fn lookup_hermetic_memoize(&self, _key: &HermeticMemoizeKey) -> FabricResult<Vec<MemoizeEntry>> {
        Ok(Vec::new())
    }
}
