//! Persistent `AF_VSOCK` guest control/exec/shell/TCP-dial agent and multi-call
//! `fabric-offload` guest CLI client.

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;

use fabric_linux_ffi::root_dir::{self, CommandPids, PidNamespace};
use fabric_schema::exec::ProcessAttributes;
use fabric_schema::lease::Digest32;
use fabric_schema::guest_rpc::{
    GuestAgentReq, GuestAgentResp, GuestExecId, GuestFleetReq, GuestFleetResp,
    MAX_GUEST_RPC_FRAME_LEN, RawBuffer, ShellFrame, StreamRelayFrame, compute_stream_resume_mac,
};
use serde::{Deserialize, Serialize};

use crate::commands::{self, CommandSlot};
use crate::offload_signals::SentSignals;
use crate::seams::{ask_for_command, ask_with_state, end_with};
use crate::{CloneIdentity, rotate_clone_identity, rotate_replica_identity};

pub const DEFAULT_GUEST_PATH: &str =
    "/run/fabric/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const DEFAULT_GUEST_LD_LIBRARY_PATH: &str = "/run/fabric/lib";

/// Bring up the first `count` vCPUs and take the others down. Fails when there are not as many, or the kernel does not do it.
#[cfg(target_os = "linux")]
fn set_online_vcpus(count: u32) -> io::Result<()> {
    let mut vcpus = Vec::new();
    for entry in std::fs::read_dir("/sys/devices/system/cpu")? {
        let name = entry?.file_name();
        if let Some(index) = name.to_str().and_then(|name| name.strip_prefix("cpu")?.parse::<u32>().ok()) {
            vcpus.push(index);
        }
    }
    vcpus.sort_unstable();
    if count == 0 || count as usize > vcpus.len() {
        return Err(io::Error::other(format!("{count} vCPUs are to be online, and there are {}", vcpus.len())));
    }
    // The first has no such file on most machines, because it is always online.
    for vcpu in vcpus.into_iter().filter(|vcpu| *vcpu > 0) {
        let path = format!("/sys/devices/system/cpu/cpu{vcpu}/online");
        let value = if vcpu < count { "1" } else { "0" };
        let is = std::fs::read_to_string(&path).map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?;
        if is.trim() != value {
            std::fs::write(&path, value).map_err(|e| io::Error::new(e.kind(), format!("write {value} to {path}: {e}")))?;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_online_vcpus(count: u32) -> io::Result<()> {
    Err(io::Error::other(format!("only Linux brings up {count} vCPUs")))
}

fn place_pid_in_workload_cgroup(pid: u32) {
    let _ = std::fs::write(
        "/sys/fs/cgroup/fabric-workloads/cgroup.procs",
        format!("{pid}\n"),
    );
}

/// Bidirectional byte stream that can be split via OS handle duplication for concurrent I/O.
pub trait DuplexStream: Read + Write + Send + 'static {
    fn try_clone_stream(&self) -> io::Result<Self>
    where
        Self: Sized;

    fn shutdown_write(&self) {}
}

#[cfg(unix)]
impl DuplexStream for std::os::unix::net::UnixStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

impl DuplexStream for TcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

#[cfg(target_os = "linux")]
impl DuplexStream for vsock::VsockStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

/// Write a length-prefixed `minicbor` frame to `writer`.
pub fn write_frame<W: Write + ?Sized, T: minicbor::Encode<()>>(writer: &mut W, msg: &T) -> io::Result<()> {
    let encoded = minicbor::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("cbor encode: {e}")))?;
    if encoded.len() > MAX_GUEST_RPC_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame too large: {}", encoded.len()),
        ));
    }
    let len = u32::try_from(encoded.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&encoded)?;
    writer.flush()
}

/// Read a length-prefixed `minicbor` frame from `reader`.
pub fn read_frame<R: Read, T: for<'b> minicbor::Decode<'b, ()>>(reader: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_GUEST_RPC_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid guest RPC frame len: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    minicbor::decode(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("cbor decode: {e}")))
}

fn default_cwd(workspace_mounted: bool) -> &'static str {
    if workspace_mounted && Path::new("/workspace").is_dir() {
        "/workspace"
    } else {
        "/"
    }
}

fn exit_code_of(status: io::Result<ExitStatus>) -> i32 {
    match status {
        Ok(st) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                st.code()
                    .or_else(|| st.signal().map(|s| 128 + s))
                    .unwrap_or(1)
            }
            #[cfg(not(unix))]
            {
                st.code().unwrap_or(1)
            }
        }
        Err(_) => 127,
    }
}

/// The identity that this microVM got as a clone; `None` in one that is no clone.
fn clone_identity() -> MutexGuard<'static, Option<CloneIdentity>> {
    static IDENTITY: Mutex<Option<CloneIdentity>> = Mutex::new(None);
    IDENTITY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Give this microVM `identity`. Fails without a change to the environment of commands if the file cannot be written.
fn adopt_identity(identity: CloneIdentity) -> io::Result<()> {
    let mut current = clone_identity();
    // The file may be a mount of its own, which cannot be replaced by another file.
    std::fs::write("/etc/machine-id", format!("{}\n", identity.machine_id))?;
    *current = Some(identity);
    Ok(())
}

/// A command to run, however it was asked for.
#[derive(Debug, Default)]
struct GuestCommand {
    argv: Vec<String>,
    cwd: Option<String>,
    env: Vec<(String, String)>,
    exec_id: Option<GuestExecId>,
    /// `None` starts the command as the agent itself runs.
    process: Option<ProcessAttributes>,
    /// Run the command in a mount namespace of its own, on the root file system of this epoch or a later one.
    isolated_at_epoch: Option<u64>,
    /// Directory of the guest that is the root of the command; `None` for that of the guest agent.
    root: Option<String>,
    pids: Option<RequestedPids>,
}

/// The PID namespace that a request asks for its command to start in; without one it is that of the guest agent.
#[derive(Debug, Clone, Copy)]
enum RequestedPids {
    /// One of its own, with the command as the first process.
    Own,
    /// That of a running command.
    Of(GuestExecId),
}

/// That namespace, found when the command is about to start.
#[derive(Debug)]
enum StartPids {
    Own,
    Of(PidNamespace),
}

/// What a command that is about to start holds: its place among the running ones, and its PID namespace unless that is the one of the guest agent.
struct Admission {
    slot: CommandSlot,
    pids: Option<StartPids>,
}

impl Admission {
    /// Start `cmd`, which is the command or a helper that it replaces, and return how that went. Fails if the command whose PID namespace it joins has ended since it was admitted.
    fn spawn(&self, cmd: &mut Command) -> io::Result<io::Result<Child>> {
        Ok(match &self.pids {
            None => cmd.spawn(),
            Some(StartPids::Own) => root_dir::spawn_with_own_pids(cmd),
            Some(StartPids::Of(namespace)) => {
                root_dir::spawn_with_pids_of(cmd, namespace).transpose().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "the command to join has ended, or there is no memory for another process",
                    )
                })?
            }
        })
    }
}

impl GuestCommand {
    /// Take the command's place among the running ones and find the PID namespace it asks for, or say why it cannot start.
    fn admit(&self) -> io::Result<Admission> {
        if let Some(process) = &self.process {
            process
                .validate()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        }
        if let Some(root) = &self.root {
            root_dir::check_root(Path::new(root))?;
        }
        let slot = CommandSlot::reserve(self.exec_id)?;
        let pids = match self.pids {
            None => None,
            Some(RequestedPids::Own) => Some(StartPids::Own),
            Some(RequestedPids::Of(id)) => Some(StartPids::Of(commands::pid_namespace(id)?)),
        };
        Ok(Admission { slot, pids })
    }

    /// Where in the guest to start the command, or its helper. That of a command with a root of its own is in its [`StartState`].
    fn working_directory(&self, workspace_mounted: bool) -> &str {
        if self.root.is_some() {
            return "/";
        }
        self.cwd.as_deref().unwrap_or_else(|| default_cwd(workspace_mounted))
    }

    /// Give `cmd` the environment of the guest with that of the command over it. `shell` is the program a terminal session runs, and `system` the root file system that the root of the command is in.
    fn set_environment(&self, cmd: &mut Command, shell: Option<&str>, system: &Path) {
        let uid = self.process.as_ref().map_or(0, |process| process.uid);
        let root = self.root.as_deref().unwrap_or("/");
        let account = Account::of(uid, &system.join(root.trim_start_matches('/')));
        cmd.env_clear()
            .env("PATH", DEFAULT_GUEST_PATH)
            .env("HOME", account.home)
            .env("TERM", "xterm-256color")
            .envs(crate::otlp::endpoint_variable());
        if let Some(shell) = shell {
            cmd.env("SHELL", shell);
            if let Some(name) = account.name {
                cmd.env("USER", name);
            }
        }
        // These libraries are not in another root.
        if self.root.is_none() {
            cmd.env("LD_LIBRARY_PATH", DEFAULT_GUEST_LD_LIBRARY_PATH);
            if Path::new("/run/fabric/lib/libfabric_remexec_preload.so").is_file() {
                cmd.env("LD_PRELOAD", "/run/fabric/lib/libfabric_remexec_preload.so");
            }
        }
        if let Some(identity) = &*clone_identity() {
            cmd.envs(identity.environment());
        }
        cmd.envs(self.env.iter().map(|(name, value)| (name, value)));
    }

    fn start_state(&self, admission: &Admission) -> StartState<'_> {
        StartState {
            root: self.root.as_deref().map(|dir| CommandRoot {
                dir: dir.into(),
                cwd: self.cwd.as_deref().unwrap_or("/").into(),
            }),
            pids: admission.pids.as_ref().map(|pids| match pids {
                StartPids::Own => CommandPids::Own,
                StartPids::Of(namespace) => CommandPids::Joined(namespace.id()),
            }),
            process: self.process.as_ref().map(Cow::Borrowed),
        }
    }

    /// The start state as the argument the `__pty-exec`, `__ns-exec` and `__devtrap-exec` helpers take, since those have work to do as root before the command starts.
    fn start_argument(&self, admission: &Admission) -> io::Result<String> {
        Ok(serde_json::to_string(&self.start_state(admission))?)
    }
}

/// The root a command is started in, and its working directory there.
#[derive(Debug, Serialize, Deserialize)]
struct CommandRoot<'a> {
    dir: Cow<'a, str>,
    cwd: Cow<'a, str>,
}

/// What a command is given between `fork` and `execve`, on every way of starting one.
#[derive(Debug, Serialize, Deserialize)]
struct StartState<'a> {
    root: Option<CommandRoot<'a>>,
    pids: Option<CommandPids>,
    process: Option<Cow<'a, ProcessAttributes>>,
}

impl StartState<'_> {
    /// Have `command` start with this state, or not at all.
    fn apply(&self, command: &mut Command) -> io::Result<()> {
        if self.root.is_some() || self.pids.is_some() {
            let root = self.root.as_ref().map(|root| (Path::new(&*root.dir), Path::new(&*root.cwd)));
            root_dir::start_in(command, root, self.pids)?;
        }
        if let Some(process) = &self.process {
            fabric_linux_ffi::process_state::start_with(command, process)?;
        }
        fabric_linux_ffi::descriptors::start_with_standard_streams_only(command);
        Ok(())
    }
}

/// Have `command` start with the state in `argument`, the counterpart of [`GuestCommand::start_argument`].
pub(crate) fn apply_start_argument(command: &mut Command, argument: &str) -> io::Result<()> {
    serde_json::from_str::<StartState>(argument)?.apply(command)
}

/// Name and home directory of a user of the guest.
#[derive(Debug, PartialEq, Eq)]
struct Account {
    /// `None` for a user `/etc/passwd` does not list.
    name: Option<String>,
    home: String,
}

impl Account {
    /// The user `uid` of the system in the directory `root`.
    fn of(uid: u32, root: &Path) -> Self {
        // The guest agent's own user does not depend on what the image lists.
        if uid == 0 {
            return Self { name: Some("root".into()), home: "/root".into() };
        }
        // An image need not have the file.
        let passwd = std::fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
        Self::listed(&passwd, uid).unwrap_or(Self { name: None, home: "/".into() })
    }

    /// The entry for `uid` in the text of an `/etc/passwd`.
    fn listed(passwd: &str, uid: u32) -> Option<Self> {
        passwd.lines().find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let [name, _, id, _, _, home, ..] = fields[..] else {
                return None;
            };
            (id.parse() == Ok(uid)).then(|| Self { name: Some(name.into()), home: home.into() })
        })
    }
}

fn execute_oneshot(
    command: &GuestCommand,
    stdin_bytes: Vec<u8>,
    workspace_mounted: bool,
) -> io::Result<GuestAgentResp> {
    let admission = command.admit()?;
    let Some((prog, args)) = command.argv.split_first() else {
        return Ok(GuestAgentResp::Error {
            message: "empty argv".into(),
        });
    };
    let use_devtrap = Path::new(crate::devtrap::DEVTRAP_SOCK_PATH).exists()
        && Path::new(crate::seams::FABRIC_STUB_EXEC_PATH).is_file()
        && prog != crate::seams::FABRIC_STUB_EXEC_PATH
        && !prog.ends_with("/stub-exec");
    let cwd = command.working_directory(workspace_mounted);
    #[cfg(target_os = "linux")]
    let snapshot = match command.isolated_at_epoch {
        Some(epoch) => crate::rootfs::for_command(epoch)?,
        None => None,
    };
    #[cfg(target_os = "linux")]
    let system = snapshot.as_ref().map_or(Path::new("/"), crate::rootfs::InUse::dir);
    #[cfg(not(target_os = "linux"))]
    let system = Path::new("/");
    let mut cmd = if command.isolated_at_epoch.is_some() {
        // The helper applies the process attributes itself: with them it could no longer enter the namespace.
        let mut c = Command::new(helper_binary());
        c.arg("__ns-exec")
            .arg(system)
            .arg(cwd)
            .arg(command.start_argument(&admission)?)
            .arg(prog)
            .args(args);
        c
    } else if use_devtrap {
        let mut c = Command::new(crate::seams::FABRIC_STUB_EXEC_PATH);
        c.arg("__devtrap-exec")
            .arg(command.start_argument(&admission)?)
            .arg(prog)
            .args(args);
        c
    } else {
        let mut c = Command::new(prog);
        c.args(args);
        command.start_state(&admission).apply(&mut c)?;
        c
    };
    command.set_environment(&mut cmd, None, system);
    // The helper enters the directory in the namespace of the command.
    cmd.current_dir(if command.isolated_at_epoch.is_some() { "/" } else { cwd })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    lead_own_group(&mut cmd, command);

    let mut child = match admission.spawn(&mut cmd)? {
        Ok(c) => {
            admission.slot.started(&c);
            place_pid_in_workload_cgroup(c.id());
            c
        }
        Err(e) => {
            return Ok(GuestAgentResp::ExecResult {
                exit_code: 127,
                stdout: Vec::new(),
                stderr: format!("exec {prog}: {e}\n").into_bytes(),
            });
        }
    };

    let stdin_writer = child.stdin.take().map(|mut s| {
        std::thread::spawn(move || {
            if !stdin_bytes.is_empty() {
                let _ = s.write_all(&stdin_bytes);
            }
            let _ = s.flush();
        })
    });
    let mut outputs = Vec::new();
    let mut read_all = |output: Option<OwnedFd>| {
        output.map(|output| {
            let output = Arc::new(File::from(output));
            outputs.push(Arc::downgrade(&output));
            std::thread::spawn(move || {
                let mut all = Vec::new();
                let _ = (&*output).read_to_end(&mut all);
                all
            })
        })
    };
    let stdout_reader = read_all(child.stdout.take().map(OwnedFd::from));
    let stderr_reader = read_all(child.stderr.take().map(OwnedFd::from));

    if let Some(t) = stdin_writer {
        let _ = t.join();
    }
    let exit_code = exit_code_of(admission.slot.finish(child, &outputs));
    let all_read = |reader: Option<JoinHandle<Vec<u8>>>| {
        reader.and_then(|t| t.join().ok()).unwrap_or_default()
    };
    let (stdout, stderr) = (all_read(stdout_reader), all_read(stderr_reader));

    Ok(GuestAgentResp::ExecResult {
        exit_code,
        stdout,
        stderr,
    })
}

/// Give a command that can be signalled a process group of its own, so that a signal to the group does not reach the agent. One with a terminal leads a session already.
fn lead_own_group(cmd: &mut Command, command: &GuestCommand) {
    use std::os::unix::process::CommandExt;

    if command.exec_id.is_some() {
        cmd.process_group(0);
    }
}

/// Multi-call child helper: creates a new session, attaches `<slave_pts>` as controlling TTY,
/// dup2s stdin/stdout/stderr onto it, chdirs into `<cwd>`, and execs `<prog> [args...]` with the
/// root and process attributes in `<start_state>`.
#[cfg(unix)]
pub fn run_pty_exec_helper(args: &[String]) -> i32 {
    use std::os::unix::process::CommandExt;

    let [slave_path, cwd, start_state, prog, prog_args @ ..] = args else {
        eprintln!("__pty-exec: expected <slave_pts> <cwd> <start_state> <prog> [args...]");
        return 127;
    };

    let _ = rustix::process::setsid();
    let slave = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(slave_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("__pty-exec open {slave_path}: {e}");
            return 127;
        }
    };
    let _ = rustix::process::ioctl_tiocsctty(&slave);
    if rustix::stdio::dup2_stdin(&slave).is_err()
        || rustix::stdio::dup2_stdout(&slave).is_err()
        || rustix::stdio::dup2_stderr(&slave).is_err()
    {
        return 127;
    }
    drop(slave);
    let _ = std::env::set_current_dir(cwd);
    let mut command = Command::new(prog);
    command.args(prog_args);
    if let Err(e) = apply_start_argument(&mut command, start_state) {
        eprintln!("__pty-exec {prog}: {e}");
        return 127;
    }
    #[cfg(target_os = "linux")]
    if let Err(e) = crate::intercept::join_session() {
        eprintln!("__pty-exec exec hook: {e}");
    }
    let err = command.exec();
    eprintln!("__pty-exec exec {prog}: {err}");
    127
}

#[cfg(not(unix))]
pub fn run_pty_exec_helper(_args: &[String]) -> i32 {
    127
}

/// Multi-call child helper: enters a mount namespace of its own whose root is an overlay over `<system>`, chdirs into `<cwd>` there and execs `<prog> [args...]` with the root and process attributes in `<start_state>` and `FABRIC_REMEXEC_DEPTH=1`. Exits with 127 without running the program if any of it fails.
#[cfg(unix)]
pub fn run_ns_exec_helper(args: &[String]) -> i32 {
    use std::os::unix::process::CommandExt;

    let [system, cwd, start_state, prog, prog_args @ ..] = args else {
        eprintln!("__ns-exec: expected <system> <cwd> <start_state> <prog> [args...]");
        return 127;
    };
    if let Err(e) = fabric_linux_ffi::ns_exec::enter_isolated_exec_ns(Path::new(system)) {
        eprintln!("__ns-exec {prog} has no mount namespace of its own: {e}");
        return 127;
    }
    if let Err(e) = std::env::set_current_dir(cwd) {
        eprintln!("__ns-exec {prog} in {cwd}: {e}");
        return 127;
    }
    let mut command = Command::new(prog);
    command.args(prog_args).env("FABRIC_REMEXEC_DEPTH", "1");
    if let Err(e) = apply_start_argument(&mut command, start_state) {
        eprintln!("__ns-exec {prog}: {e}");
        return 127;
    }
    let err = command.exec();
    eprintln!("__ns-exec exec {prog}: {err}");
    127
}

#[cfg(not(unix))]
pub fn run_ns_exec_helper(_args: &[String]) -> i32 {
    127
}

/// The shell of the system in the directory `root`.
fn default_shell_argv(root: Option<&str>) -> Vec<String> {
    if Path::new(root.unwrap_or("/")).join("bin/bash").is_file() {
        vec!["/bin/bash".to_string()]
    } else {
        vec!["/bin/sh".to_string()]
    }
}

/// The program that has the `__pty-exec` and `__ns-exec` helpers.
fn helper_binary() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("FABRIC_PTY_HELPER_BIN") {
        if !p.is_empty() && Path::new(&p).is_file() {
            return std::path::PathBuf::from(p);
        }
    }
    for cand in ["/run/fabric/stub-exec", "/usr/local/bin/fabric-offload", "/init"] {
        let p = Path::new(cand);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("/init"))
}

#[cfg(unix)]
fn serve_shell_session_pty<S: DuplexStream>(
    stream: S,
    command: &GuestCommand,
    admission: Admission,
    workspace_mounted: bool,
    rows: Option<u16>,
    cols: Option<u16>,
) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags, open};
    use rustix::io::{FdFlags, fcntl_setfd};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{Winsize, tcsetwinsize};

    let mut reader = stream.try_clone_stream()?;
    let writer = Arc::new(Mutex::new(stream));

    let fallback_argv = default_shell_argv(command.root.as_deref());
    let chosen = if command.argv.is_empty() {
        fallback_argv.as_slice()
    } else {
        command.argv.as_slice()
    };
    let (prog, args) = chosen
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty shell argv"))?;
    let _served = Served::session(prog);
    let start_argument = command.start_argument(&admission)?;

    let init_pty = (|| -> io::Result<(std::fs::File, String, std::fs::File)> {
        let master_fd = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)
            .map_err(|e| io::Error::other(format!("openpt: {e}")))?;
        let _ = fcntl_setfd(&master_fd, FdFlags::CLOEXEC);
        grantpt(&master_fd).map_err(|e| io::Error::other(format!("grantpt: {e}")))?;
        unlockpt(&master_fd).map_err(|e| io::Error::other(format!("unlockpt: {e}")))?;
        let slave_cstr = ptsname(&master_fd, Vec::new())
            .map_err(|e| io::Error::other(format!("ptsname: {e}")))?;
        let slave_path = slave_cstr
            .into_string()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ptsname utf8: {e}")))?;
        // Keep slave open across spawn so Linux PTY never reports spurious EIO before the child opens it.
        let keepalive_fd = open(
            slave_path.as_str(),
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| io::Error::other(format!("open slave {slave_path}: {e}")))?;
        let ws = Winsize {
            ws_row: rows.unwrap_or(24).max(1),
            ws_col: cols.unwrap_or(80).max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // Set winsize after opening the slave so BSD/macOS PTYs do not reset it to 0x0.
        if let Err(e) = tcsetwinsize(&master_fd, ws) {
            let _ = tcsetwinsize(&keepalive_fd, ws);
            let _ = e;
        }
        Ok((
            std::fs::File::from(master_fd),
            slave_path,
            std::fs::File::from(keepalive_fd),
        ))
    })();

    let (master_file, slave_path, slave_keepalive) = match init_pty {
        Ok(triple) => triple,
        Err(e) => {
            if let Ok(mut w) = writer.lock() {
                let _ = write_frame(
                    &mut *w,
                    &GuestAgentResp::Error {
                        message: format!("allocate pty: {e}"),
                    },
                );
            }
            return Ok(());
        }
    };

    let master_reader = Arc::new(master_file.try_clone()?);
    let output = Arc::downgrade(&master_reader);
    let master_writer = Arc::new(Mutex::new(master_file));

    let helper_bin = helper_binary();
    let mut cmd = Command::new(&helper_bin);
    cmd.arg("__pty-exec")
        .arg(&slave_path)
        .arg(command.working_directory(workspace_mounted))
        .arg(start_argument)
        .arg(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command.set_environment(&mut cmd, Some(prog), Path::new("/"));

    let mut child = match admission.spawn(&mut cmd).flatten() {
        Ok(c) => {
            place_pid_in_workload_cgroup(c.id());
            c
        }
        Err(e) => {
            drop(slave_keepalive);
            if let Ok(mut w) = writer.lock() {
                let _ = write_frame(
                    &mut *w,
                    &GuestAgentResp::Error {
                        message: format!("spawn pty helper {}: {e}", helper_bin.display()),
                    },
                );
            }
            return Ok(());
        }
    };

    // Wait until child runs dup2_stdout(&slave) (or exits), closing the barrier pipe.
    if let Some(mut barrier) = child.stdout.take() {
        let mut sink = [0u8; 16];
        while let Ok(n) = barrier.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
    }
    drop(slave_keepalive);
    // Not before: until then the helper has not left the process group of the agent.
    admission.slot.started(&child);

    if let Ok(mut w) = writer.lock() {
        // A client that has gone away is noticed below. The command has started, so it has to be reaped.
        let _ = write_frame(&mut *w, &GuestAgentResp::StreamReady);
    }

    let mw_in = Arc::clone(&master_writer);
    let stdin_thread = std::thread::spawn(move || loop {
        match read_frame::<_, ShellFrame>(&mut reader) {
            Ok(ShellFrame::Stdin(data)) => {
                if let Ok(mut m) = mw_in.lock() {
                    if m.write_all(&data).is_err() || m.flush().is_err() {
                        break;
                    }
                } else {
                    break;
                }
            }
            Ok(ShellFrame::Resize { rows, cols }) => {
                if let Ok(m) = mw_in.lock() {
                    let _ = tcsetwinsize(
                        &*m,
                        Winsize {
                            ws_row: rows.max(1),
                            ws_col: cols.max(1),
                            ws_xpixel: 0,
                            ws_ypixel: 0,
                        },
                    );
                }
            }
            Ok(ShellFrame::Eof) => break,
            Ok(ShellFrame::Exit(_)) | Ok(ShellFrame::Stdout(_)) | Ok(ShellFrame::Stderr(_)) => {
                break;
            }
            Err(_) => break,
        }
    });

    let out_w = Arc::clone(&writer);
    let stdout_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match (&*master_reader).read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Ok(mut w) = out_w.lock() {
                        if write_frame(&mut *w, &ShellFrame::Stdout(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let code = exit_code_of(admission.slot.finish(child, &[output]));
    let _ = stdout_thread.join();
    if let Ok(mut w) = writer.lock() {
        let _ = write_frame(&mut *w, &ShellFrame::Exit(code));
        w.shutdown_write();
    }
    drop(master_writer);
    drop(stdin_thread);
    Ok(())
}

#[cfg(target_os = "linux")]
use crate::network::configure as configure_network;

#[cfg(not(target_os = "linux"))]
fn configure_network(_network: &fabric_schema::guest_rpc::GuestNetwork) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "a guest runs Linux"))
}

/// Answer a request that has no result but whether it was done.
fn acknowledge<S: DuplexStream>(stream: &mut S, done: io::Result<()>) -> io::Result<()> {
    match done {
        Ok(()) => write_frame(stream, &GuestAgentResp::Ack),
        Err(e) => refuse(stream, &e),
    }
}

/// Answer a request that starts nothing because of `reason`.
fn refuse<S: DuplexStream>(stream: &mut S, reason: &io::Error) -> io::Result<()> {
    write_frame(stream, &GuestAgentResp::Error { message: reason.to_string() })
}

fn serve_shell_session<S: DuplexStream>(
    mut stream: S,
    command: &GuestCommand,
    workspace_mounted: bool,
    tty: Option<bool>,
    rows: Option<u16>,
    cols: Option<u16>,
) -> io::Result<()> {
    let admission = match command.admit() {
        Ok(admission) => admission,
        Err(e) => return refuse(&mut stream, &e),
    };
    #[cfg(unix)]
    if tty == Some(true) {
        return serve_shell_session_pty(stream, command, admission, workspace_mounted, rows, cols);
    }
    let _ = (tty, rows, cols);

    let fallback_argv = default_shell_argv(command.root.as_deref());
    let chosen = if command.argv.is_empty() {
        fallback_argv.as_slice()
    } else {
        command.argv.as_slice()
    };
    let (prog, args) = chosen
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty shell argv"))?;
    let _served = Served::session(prog);

    let mut cmd_sh = Command::new(prog);
    cmd_sh
        .args(args)
        .current_dir(command.working_directory(workspace_mounted))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.set_environment(&mut cmd_sh, None, Path::new("/"));
    lead_own_group(&mut cmd_sh, command);
    if let Err(e) = command.start_state(&admission).apply(&mut cmd_sh) {
        return refuse(&mut stream, &e);
    }

    let mut reader = stream.try_clone_stream()?;
    let writer = Arc::new(Mutex::new(stream));
    let mut child = match admission.spawn(&mut cmd_sh).flatten() {
        Ok(c) => {
            admission.slot.started(&c);
            place_pid_in_workload_cgroup(c.id());
            c
        }
        Err(e) => {
            if let Ok(mut w) = writer.lock() {
                let _ = write_frame(
                    &mut *w,
                    &GuestAgentResp::Error {
                        message: format!("spawn shell {prog}: {e}"),
                    },
                );
            }
            return Ok(());
        }
    };

    if let Ok(mut w) = writer.lock() {
        // A client that has gone away is noticed below. The command has started, so it has to be reaped.
        let _ = write_frame(&mut *w, &GuestAgentResp::StreamReady);
    }

    let child_stdin = child.stdin.take();
    let stdin_thread = std::thread::spawn(move || {
        let mut stdin_opt = child_stdin;
        loop {
            match read_frame::<_, ShellFrame>(&mut reader) {
                Ok(ShellFrame::Stdin(data)) => {
                    if let Some(ref mut sin) = stdin_opt {
                        if sin.write_all(&data).is_err() || sin.flush().is_err() {
                            break;
                        }
                    }
                }
                Ok(ShellFrame::Resize { .. }) => {}
                Ok(ShellFrame::Eof) => {
                    drop(stdin_opt.take());
                    break;
                }
                Ok(ShellFrame::Exit(_)) | Ok(ShellFrame::Stdout(_)) | Ok(ShellFrame::Stderr(_)) => {
                    break;
                }
                Err(_) => {
                    drop(stdin_opt.take());
                    break;
                }
            }
        }
    });

    let mut outputs = Vec::new();
    let mut forward = |output: Option<OwnedFd>, frame: fn(Vec<u8>) -> ShellFrame| {
        output.map(|output| {
            let output = Arc::new(File::from(output));
            outputs.push(Arc::downgrade(&output));
            let writer = Arc::clone(&writer);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match (&*output).read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut w) = writer.lock() {
                                if write_frame(&mut *w, &frame(buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                }
            })
        })
    };
    let stdout_thread = forward(child.stdout.take().map(OwnedFd::from), ShellFrame::Stdout);
    let stderr_thread = forward(child.stderr.take().map(OwnedFd::from), ShellFrame::Stderr);

    let code = exit_code_of(admission.slot.finish(child, &outputs));
    for thread in [stdout_thread, stderr_thread].into_iter().flatten() {
        let _ = thread.join();
    }
    if let Ok(mut w) = writer.lock() {
        let _ = write_frame(&mut *w, &ShellFrame::Exit(code));
        w.shutdown_write();
    }
    drop(stdin_thread);
    Ok(())
}

/// How much of what the program sent is kept until the host has it. The program waits while there is more.
const RESUMABLE_TX_BUF_MAX_BYTES: usize = 512 * 1024;

struct ResumableStreamInner {
    resume_key: [u8; 32],
    tx_buf: VecDeque<(u64, Vec<u8>)>,
    tx_buf_bytes: usize,
    tx_next_seq: u64,
    rx_highest_seq: u64,
    active_gen: u64,
    active_tx: Option<Box<dyn Write + Send>>,
    // Each side can be done sending and still wait for the other.
    is_host_done: bool,
    is_program_done: bool,
    /// Nothing is passed on any longer, in either direction.
    closed: bool,
}

impl ResumableStreamInner {
    /// Forget what the host has, which is everything up to `ack_seq`.
    fn acknowledge(&mut self, ack_seq: u64) {
        while self.tx_buf.front().is_some_and(|(seq, _)| *seq <= ack_seq) {
            if let Some((_, payload)) = self.tx_buf.pop_front() {
                self.tx_buf_bytes -= payload.len();
            }
        }
    }

    /// Tell the host, if it is connected, that the program is done sending. That it was sent does not mean that the host has it.
    fn send_fin(&mut self) {
        if let Some(tx) = &mut self.active_tx {
            if write_frame(&mut **tx, &StreamRelayFrame::Fin).and_then(|()| tx.flush()).is_err() {
                self.active_tx = None;
            }
        }
    }

    /// Whether a host that has everything up to `ack_seq` was told that the program is done, which counts as one more after its last bytes. That host does not resume the stream.
    fn is_end_known(&self, ack_seq: u64) -> bool {
        self.is_program_done && ack_seq >= self.tx_next_seq
    }
}

/// What each [`Served`] is.
static SERVED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Something outside that a program of this guest talks with through the agent, for as long as it does.
struct Served(String);

impl Served {
    fn new(what: String) -> Self {
        SERVED.lock().unwrap_or_else(PoisonError::into_inner).push(what.clone());
        Self(what)
    }

    /// A connection to the program at `address`.
    fn dial(address: &str) -> Self {
        Self::new(format!("a connection from outside to {address}"))
    }

    /// A session that runs `program`.
    fn session(program: &str) -> Self {
        Self::new(format!("a session that runs {program}"))
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let mut served = SERVED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(this) = served.iter().position(|what| *what == self.0) {
            served.swap_remove(this);
        }
    }
}

/// Everything outside that a program of this guest talks with through the agent, in words. A connection whose host is away and may resume it is among them.
#[cfg(target_os = "linux")]
pub(crate) fn served() -> Vec<String> {
    SERVED.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

struct ResumableGuestStream {
    stream_id: [u8; 16],
    /// Until the program has closed the connection. The host may not know that yet.
    served: Mutex<Option<Served>>,
    tcp: TcpStream,
    /// Held from the moment that bytes of the host count as received until the program was sent them. A connection that was replaced can still wait for the program, and what the next one brings goes after that.
    writing: Mutex<()>,
    inner: Mutex<ResumableStreamInner>,
    /// Signalled when `tx_buf` got shorter and when the stream was closed.
    changed: Condvar,
}

impl ResumableGuestStream {
    /// End the stream on both sides.
    fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.closed = true;
            g.active_tx = None;
        }
        self.changed.notify_all();
        let _ = self.tcp.shutdown(std::net::Shutdown::Both);
        remove_resumable_stream(&self.stream_id);
    }
}

fn resumable_streams() -> &'static Mutex<BTreeMap<[u8; 16], Arc<ResumableGuestStream>>> {
    static MAP: OnceLock<Mutex<BTreeMap<[u8; 16], Arc<ResumableGuestStream>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn remove_resumable_stream(stream_id: &[u8; 16]) {
    if let Ok(mut map) = resumable_streams().lock() {
        map.remove(stream_id);
    }
}

fn run_resumable_tcp_reader(entry: Arc<ResumableGuestStream>) {
    let mut tcp_r = match entry.tcp.try_clone() {
        Ok(s) => s,
        Err(_) => {
            remove_resumable_stream(&entry.stream_id);
            return;
        }
    };
    let mut buf = [0u8; 16 * 1024];
    loop {
        // What was not acknowledged is needed for a resume, so none of it is dropped for what comes after it.
        let room = entry.inner.lock().and_then(|g| {
            entry.changed.wait_while(g, |g| g.tx_buf_bytes >= RESUMABLE_TX_BUF_MAX_BYTES && !g.closed)
        });
        if room.map_or(true, |g| g.closed) {
            return;
        }
        match tcp_r.read(&mut buf) {
            Ok(0) | Err(_) => {
                // A host that is not connected now is told when it resumes the stream.
                if let Ok(mut g) = entry.inner.lock() {
                    entry.served.lock().unwrap_or_else(PoisonError::into_inner).take();
                    g.is_program_done = true;
                    g.send_fin();
                }
                return;
            }
            Ok(n) => {
                let chunk = buf[..n].to_vec();
                let mut g = match entry.inner.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                if g.closed {
                    return;
                }
                let seq = g.tx_next_seq;
                g.tx_next_seq = g.tx_next_seq.saturating_add(1);
                g.tx_buf_bytes = g.tx_buf_bytes.saturating_add(chunk.len());
                g.tx_buf.push_back((seq, chunk.clone()));
                let ack_seq = g.rx_highest_seq;
                if let Some(ref mut tx) = g.active_tx {
                    let frame = StreamRelayFrame::Data {
                        seq,
                        ack_seq,
                        payload: chunk,
                    };
                    if write_frame(&mut **tx, &frame).and_then(|()| tx.flush()).is_err() {
                        // Detach dropped host vsock without closing guest TCP; chunk stays in tx_buf.
                        g.active_tx = None;
                    }
                }
            }
        }
    }
}

fn serve_tcp_dial_resumable<S: DuplexStream>(
    mut stream: S,
    addr: &str,
    stream_id: [u8; 16],
    resume_key: [u8; 32],
    resume: bool,
    ack_seq: u64,
    resume_mac: [u8; 32],
) -> io::Result<()> {
    let (entry, my_gen) = if resume {
        let existing = resumable_streams()
            .lock()
            .ok()
            .and_then(|m| m.get(&stream_id).cloned());
        let Some(entry) = existing else {
            let _ = write_frame(
                &mut stream,
                &GuestAgentResp::Error {
                    message: "unknown resumable stream_id".into(),
                },
            );
            return Ok(());
        };
        let my_gen = {
            let mut g = entry
                .inner
                .lock()
                .map_err(|_| io::Error::other("resumable stream lock poisoned"))?;
            let expected = compute_stream_resume_mac(&g.resume_key, &stream_id, ack_seq);
            if expected != resume_mac {
                drop(g);
                let _ = write_frame(
                    &mut stream,
                    &GuestAgentResp::Error {
                        message: "invalid STREAM_RESUME MAC".into(),
                    },
                );
                return Ok(());
            }
            g.acknowledge(ack_seq);
            entry.changed.notify_all();
            g.active_gen = g.active_gen.saturating_add(1);
            g.active_tx = None;
            g.active_gen
        };
        let mut tx_writer: Box<dyn Write + Send> = Box::new(stream.try_clone_stream()?);
        write_frame(&mut stream, &GuestAgentResp::StreamReady)?;
        let _ = stream.flush();
        if let Ok(mut g) = entry.inner.lock() {
            if g.active_gen == my_gen {
                let rx_ack = g.rx_highest_seq;
                let mut ok = true;
                for (seq, payload) in &g.tx_buf {
                    let frame = StreamRelayFrame::Data {
                        seq: *seq,
                        ack_seq: rx_ack,
                        payload: payload.clone(),
                    };
                    if write_frame(&mut *tx_writer, &frame).is_err() {
                        ok = false;
                        break;
                    }
                }
                if ok && tx_writer.flush().is_ok() {
                    g.active_tx = Some(tx_writer);
                    if g.is_program_done {
                        g.send_fin();
                    }
                }
            }
        }
        (entry, my_gen)
    } else {
        let tcp = match TcpStream::connect(addr) {
            Ok(t) => t,
            Err(e) => {
                let _ = write_frame(
                    &mut stream,
                    &GuestAgentResp::Error {
                        message: format!("connect {addr}: {e}"),
                    },
                );
                return Ok(());
            }
        };
        let _ = tcp.set_nodelay(true);
        let tx_writer: Box<dyn Write + Send> = Box::new(stream.try_clone_stream()?);
        let entry = Arc::new(ResumableGuestStream {
            stream_id,
            served: Mutex::new(Some(Served::dial(addr))),
            tcp,
            writing: Mutex::new(()),
            inner: Mutex::new(ResumableStreamInner {
                resume_key,
                tx_buf: VecDeque::new(),
                tx_buf_bytes: 0,
                tx_next_seq: 1,
                rx_highest_seq: 0,
                active_gen: 1,
                active_tx: Some(tx_writer),
                is_host_done: false,
                is_program_done: false,
                closed: false,
            }),
            changed: Condvar::new(),
        });
        if let Ok(mut map) = resumable_streams().lock() {
            map.insert(stream_id, entry.clone());
        }
        write_frame(&mut stream, &GuestAgentResp::StreamReady)?;
        let _ = stream.flush();
        let reader_entry = entry.clone();
        std::thread::spawn(move || run_resumable_tcp_reader(reader_entry));
        (entry, 1)
    };

    let mut tcp_w = entry.tcp.try_clone()?;
    loop {
        let frame: StreamRelayFrame = match read_frame(&mut stream) {
            Ok(f) => f,
            Err(_) => {
                // The host may be moving the VM or have failed, so the program keeps its connection for a resume, unless the host was done with the stream. A connection that was replaced by a resumed one says nothing.
                let is_over = entry.inner.lock().is_ok_and(|mut g| {
                    if g.active_gen != my_gen {
                        return false;
                    }
                    g.active_tx = None;
                    g.is_host_done
                });
                if is_over {
                    entry.close();
                }
                return Ok(());
            }
        };
        match frame {
            StreamRelayFrame::Data {
                seq,
                ack_seq: host_ack,
                payload,
            } => {
                let writing = entry.writing.lock().unwrap_or_else(PoisonError::into_inner);
                let write_it = if let Ok(mut g) = entry.inner.lock() {
                    g.acknowledge(host_ack);
                    entry.changed.notify_all();
                    if seq > g.rx_highest_seq {
                        g.rx_highest_seq = seq;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if write_it && tcp_w.write_all(&payload).and_then(|()| tcp_w.flush()).is_err() {
                    entry.close();
                    return Ok(());
                }
                drop(writing);
                if let Ok(mut g) = entry.inner.lock() {
                    if g.active_gen == my_gen {
                        let rx_ack = g.rx_highest_seq;
                        if let Some(ref mut tx) = g.active_tx {
                            let _ = write_frame(&mut **tx, &StreamRelayFrame::Ack { ack_seq: rx_ack })
                                .and_then(|()| tx.flush());
                        }
                    }
                }
            }
            StreamRelayFrame::Ack { ack_seq: host_ack } => {
                let is_end_known = entry.inner.lock().is_ok_and(|mut g| {
                    g.acknowledge(host_ack);
                    g.is_end_known(host_ack)
                });
                entry.changed.notify_all();
                if is_end_known {
                    remove_resumable_stream(&stream_id);
                }
            }
            StreamRelayFrame::Fin => {
                let is_over = entry.inner.lock().is_ok_and(|mut g| {
                    g.is_host_done = true;
                    g.is_program_done
                });
                if is_over {
                    entry.close();
                    return Ok(());
                }
                // The program can still answer what it got.
                let _writing = entry.writing.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = tcp_w.shutdown(std::net::Shutdown::Write);
            }
        }
    }
}

fn serve_tcp_dial<S: DuplexStream>(mut stream: S, addr: &str) -> io::Result<()> {
    let _served = Served::dial(addr);
    let mut tcp = match TcpStream::connect(addr) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_frame(
                &mut stream,
                &GuestAgentResp::Error {
                    message: format!("connect {addr}: {e}"),
                },
            );
            return Ok(());
        }
    };
    write_frame(&mut stream, &GuestAgentResp::StreamReady)?;

    let mut tcp_r = tcp.try_clone()?;
    let mut vsock_w = stream.try_clone_stream()?;
    let t1 = std::thread::spawn(move || {
        let _ = io::copy(&mut tcp_r, &mut vsock_w);
        vsock_w.shutdown_write();
    });
    let _ = io::copy(&mut stream, &mut tcp);
    let _ = tcp.shutdown(std::net::Shutdown::Write);
    let _ = t1.join();
    Ok(())
}

fn serve_exec<S: DuplexStream>(
    stream: &mut S,
    command: &GuestCommand,
    stdin: Vec<u8>,
    workspace_mounted: bool,
) -> io::Result<()> {
    match execute_oneshot(command, stdin, workspace_mounted) {
        Ok(resp) => write_frame(stream, &resp),
        Err(e) => refuse(stream, &e),
    }
}

#[cfg(target_os = "linux")]
fn advance_rootfs(epoch: u64, digest: Digest32) -> io::Result<u64> {
    crate::rootfs::advance(epoch, digest)
}

#[cfg(not(target_os = "linux"))]
fn advance_rootfs(_epoch: u64, _digest: Digest32) -> io::Result<u64> {
    Err(io::ErrorKind::Unsupported.into())
}

const fn starts_command(request: &GuestAgentReq) -> bool {
    matches!(
        request,
        GuestAgentReq::Exec { .. }
            | GuestAgentReq::ExecProcess { .. }
            | GuestAgentReq::ExecIsolated { .. }
            | GuestAgentReq::ExecIsolatedProcess { .. }
            | GuestAgentReq::ShellStart { .. }
            | GuestAgentReq::ShellStartProcess { .. }
    )
}

/// Serve a single host-initiated `GuestAgentReq` connection over `stream`.
pub fn serve_guest_agent_stream<S: DuplexStream>(
    mut stream: S,
    workspace_mounted: bool,
    kernel: &str,
    shutdown_tx: Option<Sender<()>>,
) -> io::Result<()> {
    let mut surroundings = GuestCommand::default();
    let mut req: GuestAgentReq =
        read_frame(&mut stream).map_err(|e| io::Error::new(e.kind(), format!("read the request: {e}")))?;
    loop {
        match req {
            GuestAgentReq::InRoot { root, request } if surroundings.root.is_none() => {
                surroundings.root = Some(root);
                req = *request;
            }
            GuestAgentReq::InPidNamespace { request } if surroundings.pids.is_none() => {
                surroundings.pids = Some(RequestedPids::Own);
                req = *request;
            }
            GuestAgentReq::JoinPidNamespace { exec_id, request } if surroundings.pids.is_none() => {
                surroundings.pids = Some(RequestedPids::Of(exec_id));
                req = *request;
            }
            _ => break,
        }
    }
    if (surroundings.root.is_some() || surroundings.pids.is_some()) && !starts_command(&req) {
        let message =
            "only a request that starts a command takes a root or a PID namespace, and only one of each"
                .to_string();
        return write_frame(&mut stream, &GuestAgentResp::Error { message });
    }
    match req {
        GuestAgentReq::InRoot { .. }
        | GuestAgentReq::InPidNamespace { .. }
        | GuestAgentReq::JoinPidNamespace { .. } => {
            unreachable!("their requests are taken out above")
        }
        GuestAgentReq::Ping => {
            write_frame(
                &mut stream,
                &GuestAgentResp::Pong {
                    pid: std::process::id(),
                    os: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    kernel: kernel.to_string(),
                    workspace_mounted,
                },
            )?;
        }
        GuestAgentReq::Exec {
            argv,
            cwd,
            env,
            stdin,
        } => {
            let command = GuestCommand { argv, cwd, env, ..surroundings };
            serve_exec(&mut stream, &command, stdin, workspace_mounted)?;
        }
        GuestAgentReq::ExecProcess {
            argv,
            cwd,
            env,
            stdin,
            exec_id,
            process,
        } => {
            let command = GuestCommand { argv, cwd, env, exec_id, process, ..surroundings };
            serve_exec(&mut stream, &command, stdin, workspace_mounted)?;
        }
        GuestAgentReq::ExecIsolated {
            argv,
            cwd,
            env,
            stdin,
            rootfs_epoch,
        } => {
            let isolated_at_epoch = Some(rootfs_epoch);
            let command = GuestCommand { argv, cwd, env, isolated_at_epoch, ..surroundings };
            serve_exec(&mut stream, &command, stdin, workspace_mounted)?;
        }
        GuestAgentReq::ExecIsolatedProcess {
            argv,
            cwd,
            env,
            stdin,
            rootfs_epoch,
            exec_id,
            process,
        } => {
            let isolated_at_epoch = Some(rootfs_epoch);
            let command = GuestCommand { argv, cwd, env, exec_id, process, isolated_at_epoch, ..surroundings };
            serve_exec(&mut stream, &command, stdin, workspace_mounted)?;
        }
        GuestAgentReq::ShellStart {
            argv,
            cwd,
            tty,
            rows,
            cols,
        } => {
            let command = GuestCommand { argv, cwd, ..surroundings };
            serve_shell_session(stream, &command, workspace_mounted, tty, rows, cols)?;
        }
        GuestAgentReq::ShellStartProcess {
            argv,
            cwd,
            tty,
            rows,
            cols,
            env,
            exec_id,
            process,
        } => {
            let command = GuestCommand { argv, cwd, env, exec_id, process, ..surroundings };
            serve_shell_session(stream, &command, workspace_mounted, tty, rows, cols)?;
        }
        GuestAgentReq::Signal {
            exec_id,
            signal,
            all,
        } => acknowledge(&mut stream, commands::signal(exec_id, signal, all))?,
        GuestAgentReq::ReplaceSecrets { secrets } => acknowledge(&mut stream, crate::secrets::replace(&secrets))?,
        GuestAgentReq::AttachBind { bind } => acknowledge(&mut stream, crate::binds::attach(&bind))?,
        GuestAgentReq::DetachBind { target, root } => acknowledge(&mut stream, crate::binds::detach(&target, root.as_deref()))?,
        GuestAgentReq::ConfigureNetwork { network } => acknowledge(&mut stream, configure_network(&network))?,
        GuestAgentReq::JoinFabric { address, mtu, granted } => {
            acknowledge(&mut stream, crate::fabric_net::join(address.into(), mtu, &granted))?;
        }
        GuestAgentReq::TcpDial { addr } => {
            serve_tcp_dial(stream, &addr)?;
        }
        GuestAgentReq::TcpDialResumable {
            addr,
            stream_id,
            resume_key,
            resume,
            ack_seq,
            resume_mac,
        } => {
            serve_tcp_dial_resumable(
                stream,
                &addr,
                stream_id,
                resume_key,
                resume,
                ack_seq,
                resume_mac,
            )?;
        }
        GuestAgentReq::AdvanceRootfs { epoch, digest } => match advance_rootfs(epoch, digest) {
            Ok(epoch) => write_frame(&mut stream, &GuestAgentResp::RootfsAdvanced { epoch })?,
            Err(e) => refuse(&mut stream, &e)?,
        },
        GuestAgentReq::FsQuiesce => {
            // Not a command: an image without `sync` would acknowledge a flush that did not happen.
            #[cfg(target_os = "linux")]
            rustix::fs::sync();
            write_frame(&mut stream, &GuestAgentResp::Ack)?;
        }
        GuestAgentReq::RotateIdentity { fabric_id, hw_pubkey, session_id, workload_group } => {
            let identity = match workload_group {
                None => rotate_clone_identity(fabric_id, &hw_pubkey, &session_id),
                Some(group) => rotate_replica_identity(fabric_id, group, &hw_pubkey, &session_id),
            };
            let adopted = identity.map_err(io::Error::other).and_then(adopt_identity);
            let answer = match adopted {
                Ok(()) => GuestAgentResp::Ack,
                Err(e) => GuestAgentResp::Error { message: format!("rotate the identity: {e}") },
            };
            write_frame(&mut stream, &answer)?;
        }
        GuestAgentReq::SetOnlineVcpus { count } => acknowledge(&mut stream, set_online_vcpus(count))?,
        GuestAgentReq::SetActiveVcpus { count } => {
            #[cfg(target_os = "linux")]
            let held = crate::active_vcpus::set_active_vcpus(count);
            #[cfg(not(target_os = "linux"))]
            let held = Err(io::Error::other(format!("only Linux holds its processes to {count} vCPUs")));
            acknowledge(&mut stream, held)?;
        }
        GuestAgentReq::FreezeWorkloads => {
            #[cfg(target_os = "linux")]
            let frozen = crate::freeze::freeze_workloads();
            #[cfg(not(target_os = "linux"))]
            let frozen = Err(io::Error::other("only Linux stops its workloads"));
            acknowledge(&mut stream, frozen)?;
        }
        GuestAgentReq::ThawWorkloads { unix_ms } => {
            #[cfg(target_os = "linux")]
            let thawed = crate::template::thaw(unix_ms);
            #[cfg(not(target_os = "linux"))]
            let thawed = Err(io::Error::other(format!("only Linux starts its workloads again, at {unix_ms}")));
            acknowledge(&mut stream, thawed)?;
        }
        GuestAgentReq::Diverge { seed, addresses } => {
            #[cfg(target_os = "linux")]
            let diverged = crate::clone::diverge(&seed, &addresses);
            #[cfg(not(target_os = "linux"))]
            let diverged = Err(io::Error::other(format!("only Linux takes a seed of {} bytes and {} addresses", seed.len(), addresses.len())));
            acknowledge(&mut stream, diverged)?;
        }
        GuestAgentReq::RequestAddresses => {
            #[cfg(target_os = "linux")]
            let asked = crate::pid1::configure_guest_virtio_net();
            #[cfg(not(target_os = "linux"))]
            let asked = Err(io::Error::other("only a Linux guest has an interface for the bridge"));
            acknowledge(&mut stream, asked)?;
        }
        GuestAgentReq::PrepareTemplate => {
            #[cfg(target_os = "linux")]
            let prepared = crate::template::prepare(Path::new(fabric_schema::guest_rpc::TEMPLATE_READY_PATH));
            #[cfg(not(target_os = "linux"))]
            let prepared = Err(io::Error::other("only Linux makes a template of itself"));
            acknowledge(&mut stream, prepared)?;
        }
        GuestAgentReq::Telemetry => {
            let (online_vcpus, total_vcpus) = {
                #[cfg(target_os = "linux")]
                {
                    let mut total = 1u32;
                    let mut online = 1u32;
                    if let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") {
                        let mut found = 0u32;
                        let mut on = 0u32;
                        for e in entries.flatten() {
                            if let Some(num) = e
                                .file_name()
                                .to_str()
                                .and_then(|s| s.strip_prefix("cpu"))
                                .and_then(|s| s.parse::<u32>().ok())
                            {
                                found += 1;
                                if num == 0 {
                                    on += 1;
                                } else {
                                    let p = format!("/sys/devices/system/cpu/cpu{num}/online");
                                    if std::fs::read_to_string(p)
                                        .is_ok_and(|s| s.trim() == "1")
                                    {
                                        on += 1;
                                    }
                                }
                            }
                        }
                        if found > 0 {
                            total = found;
                            online = on.max(1);
                        }
                    }
                    (online, total)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    (1u32, 1u32)
                }
            };
            let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
            let parse_kib = |key: &str| -> u64 {
                meminfo
                    .lines()
                    .find_map(|l| l.strip_prefix(key))
                    .and_then(|r| r.split_whitespace().next())
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
                    .saturating_mul(1024)
            };
            let mem_total_bytes = parse_kib("MemTotal:");
            let mem_available_bytes = parse_kib("MemAvailable:");
            let swap_total_bytes = parse_kib("SwapTotal:");
            let swap_free_bytes = parse_kib("SwapFree:");
            let swap_used_bytes = swap_total_bytes.saturating_sub(swap_free_bytes);
            let psi_cpu_bp = crate::remexec_ctl::pressure_bp("cpu");
            let psi_mem_bp = crate::remexec_ctl::pressure_bp("memory");
            #[cfg(target_os = "linux")]
            let posix_locks = crate::posix_locks::held();
            #[cfg(not(target_os = "linux"))]
            let posix_locks = None;
            write_frame(
                &mut stream,
                &GuestAgentResp::Telemetry {
                    online_vcpus,
                    total_vcpus,
                    mem_total_bytes,
                    mem_available_bytes,
                    swap_total_bytes,
                    swap_used_bytes,
                    psi_cpu_bp,
                    psi_mem_bp,
                    posix_locks,
                },
            )?;
        }
        GuestAgentReq::Shutdown => {
            let _ = write_frame(&mut stream, &GuestAgentResp::Ack);
            let _ = stream.flush();
            if let Some(tx) = shutdown_tx {
                let _ = tx.send(());
            }
        }
    }
    Ok(())
}

/// Print what came of a command that ran elsewhere and end the way it did.
fn end_command(answer: io::Result<(GuestFleetResp, SentSignals)>) -> i32 {
    match answer {
        Ok((GuestFleetResp::ExecResult { executed_on_node, exit_code, stdout, stderr }, sent)) => {
            eprintln!("[fabric-offload: executed on {executed_on_node}]");
            end_with(&stdout, &stderr, exit_code, sent)
        }
        Ok((GuestFleetResp::Error { message } | GuestFleetResp::NotStarted { message }, _)) => {
            eprintln!("fabric-offload error: {message}");
            1
        }
        Ok((other, _)) => {
            eprintln!("fabric-offload unexpected response: {other:?}");
            1
        }
        Err(e) => {
            eprintln!("fabric-offload transport error: {e}");
            1
        }
    }
}

/// Run the guest-side `fabric-offload` CLI (multi-call entry from `fabric-guest-init`).
pub fn run_offload_cli(args: &[String]) -> i32 {
    let mut unix_sock: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--unix" && i + 1 < args.len() {
            unix_sock = Some(args[i + 1].clone());
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    let Some((sub, tail)) = rest.split_first() else {
        eprintln!("usage: fabric-offload [--unix PATH] <status|exec|sync|gpu|dial> ...");
        return 2;
    };

    let req = match sub.as_str() {
        "status" => GuestFleetReq::FleetStatus,
        "exec" => {
            let mut peer = None;
            let mut arch = None;
            let mut sync_workspace = false;
            let mut argv = Vec::new();
            let mut j = 0;
            while j < tail.len() {
                match tail[j].as_str() {
                    "--peer" if j + 1 < tail.len() => {
                        peer = Some(tail[j + 1].clone());
                        j += 2;
                    }
                    "--arch" if j + 1 < tail.len() => {
                        arch = Some(tail[j + 1].clone());
                        j += 2;
                    }
                    "--sync" => {
                        sync_workspace = true;
                        j += 1;
                    }
                    "--" => {
                        argv.extend(tail[j + 1..].iter().cloned());
                        break;
                    }
                    other => {
                        argv.push(other.to_string());
                        j += 1;
                    }
                }
            }
            if argv.is_empty() {
                eprintln!("fabric-offload exec: command required");
                return 2;
            }
            let plain = || GuestFleetReq::FleetExec {
                peer: peer.clone(),
                arch: arch.clone(),
                argv: argv.clone(),
                sync_workspace,
                require_gpu: None,
            };
            let with_state = |exec_id, process| GuestFleetReq::FleetExecProcess {
                peer: peer.clone(),
                arch: arch.clone(),
                argv: argv.clone(),
                sync_workspace,
                exec_id: Some(exec_id),
                process: Some(process),
            };
            return end_command(ask_for_command(unix_sock.as_deref(), with_state, plain));
        }
        "sync" => GuestFleetReq::WorkspaceSync {
            target_peer: tail.first().cloned(),
        },
        "gpu" => {
            let mut peer = None;
            let mut backend = None;
            let mut op = "probe".to_string();
            let mut j = 0;
            while j < tail.len() {
                match tail[j].as_str() {
                    "--peer" if j + 1 < tail.len() => {
                        peer = Some(tail[j + 1].clone());
                        j += 2;
                    }
                    "--backend" if j + 1 < tail.len() => {
                        backend = Some(tail[j + 1].clone());
                        j += 2;
                    }
                    other => {
                        op = other.to_string();
                        j += 1;
                    }
                }
            }
            GuestFleetReq::GpuDispatch { peer, backend, op }
        }
        "dial" => {
            let Some((peer, rest_dial)) = tail.split_first() else {
                eprintln!("usage: fabric-offload dial <peer> <host:port> [--vm <vm_id>]");
                return 2;
            };
            let Some((addr, opt)) = rest_dial.split_first() else {
                eprintln!("usage: fabric-offload dial <peer> <host:port> [--vm <vm_id>]");
                return 2;
            };
            let vm_id = if opt.first().map(String::as_str) == Some("--vm") {
                opt.get(1).cloned()
            } else {
                None
            };
            GuestFleetReq::FleetTcpConnect {
                peer: peer.clone(),
                vm_id,
                addr: addr.clone(),
            }
        }
        "pipe-exec" => {
            let joined = tail.join(" ");
            let stages: Vec<Vec<String>> = joined
                .split('|')
                .map(|seg| seg.split_whitespace().map(str::to_string).collect::<Vec<_>>())
                .filter(|v| !v.is_empty())
                .collect();
            if stages.len() < 2 {
                eprintln!("usage: fabric-ctl pipe-exec <stage1 ...> | <stage2 ...>");
                return 2;
            }
            let plain = || GuestFleetReq::PipeExec {
                stages: stages.clone(),
                peer_a: None,
                peer_b: None,
                sync_workspace: false,
            };
            let with_state = |process| GuestFleetReq::PipeExecProcess {
                stages: stages.clone(),
                peer_a: None,
                peer_b: None,
                process,
            };
            let answer = ask_with_state(unix_sock.as_deref(), with_state, plain);
            return end_command(answer.map(|answer| (answer, SentSignals::default())));
        }
        "udp-exchange" => {
            let Some((peer, rest_u)) = tail.split_first() else {
                eprintln!("usage: fabric-ctl udp-exchange <peer> <port> <msg>");
                return 2;
            };
            let Some((port_s, rest_m)) = rest_u.split_first() else {
                eprintln!("usage: fabric-ctl udp-exchange <peer> <port> <msg>");
                return 2;
            };
            let Ok(port) = port_s.parse::<u16>() else {
                eprintln!("invalid port: {port_s}");
                return 2;
            };
            GuestFleetReq::FleetUdpExchange {
                peer: peer.clone(),
                vm_id: None,
                port,
                payload: rest_m.join(" ").into_bytes(),
            }
        }
        "unix-dial" => {
            let Some((peer, rest_u)) = tail.split_first() else {
                eprintln!("usage: fabric-ctl unix-dial <peer> <sun_path>");
                return 2;
            };
            let Some(sun_path) = rest_u.first() else {
                eprintln!("usage: fabric-ctl unix-dial <peer> <sun_path>");
                return 2;
            };
            GuestFleetReq::FleetUnixConnect {
                peer: peer.clone(),
                vm_id: None,
                sun_path: sun_path.clone(),
            }
        }
        "gpu-devices" => GuestFleetReq::FleetStatus,
        "metal-compute" => {
            let mut msl_source = String::from(
                "#include <metal_stdlib>\n\
                 using namespace metal;\n\
                 kernel void vec_add(\n\
                     device const float* a [[buffer(0)]],\n\
                     device const float* b [[buffer(1)]],\n\
                     device float* out [[buffer(2)]],\n\
                     uint gid [[thread_position_in_grid]]) {\n\
                     out[gid] = a[gid] + b[gid];\n\
                 }\n",
            );
            let mut fn_name = "vec_add".to_string();
            let mut input_a = vec![1.5f32, 2.25, 3.0, 4.75];
            let mut input_b = vec![10.0f32, 20.0, 30.0, 40.0];
            let mut target_peer: Option<String> = None;
            let mut multi_inputs: Vec<RawBuffer> = Vec::new();
            let mut multi_out_lens: Vec<u32> = Vec::new();
            let mut grid_dim: Option<[u32; 3]> = None;
            let mut tg_dim: Option<[u32; 3]> = None;
            let parse_dims = |s: &str| -> [u32; 3] {
                let mut d = [1u32; 3];
                for (i, part) in s.split(',').take(3).enumerate() {
                    if let Ok(v) = part.trim().parse::<u32>() {
                        d[i] = v.max(1);
                    }
                }
                d
            };
            let mut j = 0;
            while j < tail.len() {
                match tail[j].as_str() {
                    "--peer" if j + 1 < tail.len() => {
                        target_peer = Some(tail[j + 1].clone());
                        j += 2;
                    }
                    "--msl" if j + 1 < tail.len() => {
                        msl_source = tail[j + 1].clone();
                        j += 2;
                    }
                    "--msl-file" if j + 1 < tail.len() => {
                        match std::fs::read_to_string(&tail[j + 1]) {
                            Ok(s) => msl_source = s,
                            Err(e) => {
                                eprintln!("fabric-ctl metal-compute: read {}: {e}", tail[j + 1]);
                                return 2;
                            }
                        }
                        j += 2;
                    }
                    "--fn" if j + 1 < tail.len() => {
                        fn_name = tail[j + 1].clone();
                        j += 2;
                    }
                    "--a" if j + 1 < tail.len() => {
                        input_a = tail[j + 1]
                            .split(',')
                            .filter_map(|s| s.trim().parse::<f32>().ok())
                            .collect();
                        j += 2;
                    }
                    "--b" if j + 1 < tail.len() => {
                        input_b = tail[j + 1]
                            .split(',')
                            .filter_map(|s| s.trim().parse::<f32>().ok())
                            .collect();
                        j += 2;
                    }
                    "--in-f32" if j + 1 < tail.len() => {
                        let bytes: Vec<u8> = tail[j + 1]
                            .split(',')
                            .filter_map(|s| s.trim().parse::<f32>().ok())
                            .flat_map(f32::to_le_bytes)
                            .collect();
                        multi_inputs.push(RawBuffer { data: bytes });
                        j += 2;
                    }
                    "--out-f32" if j + 1 < tail.len() => {
                        let cnt = tail[j + 1].trim().parse::<u32>().unwrap_or(0);
                        if cnt == 0 {
                            eprintln!("fabric-ctl metal-compute: --out-f32 must be > 0");
                            return 2;
                        }
                        multi_out_lens.push(cnt.saturating_mul(4));
                        j += 2;
                    }
                    "--grid" if j + 1 < tail.len() => {
                        grid_dim = Some(parse_dims(&tail[j + 1]));
                        j += 2;
                    }
                    "--tg" if j + 1 < tail.len() => {
                        tg_dim = Some(parse_dims(&tail[j + 1]));
                        j += 2;
                    }
                    _ => {
                        j += 1;
                    }
                }
            }
            if !multi_inputs.is_empty() || !multi_out_lens.is_empty() || target_peer.is_some() {
                if multi_inputs.is_empty() {
                    multi_inputs.push(RawBuffer {
                        data: input_a.iter().flat_map(|v| v.to_le_bytes()).collect(),
                    });
                    multi_inputs.push(RawBuffer {
                        data: input_b.iter().flat_map(|v| v.to_le_bytes()).collect(),
                    });
                }
                if multi_out_lens.is_empty() {
                    multi_out_lens.push((input_a.len().max(1) as u32).saturating_mul(4));
                }
                let default_grid = [
                    (multi_out_lens[0] / 4).max(1),
                    1,
                    1,
                ];
                let g = grid_dim.unwrap_or(default_grid);
                let tg = tg_dim.unwrap_or([g[0].clamp(1, 64), g[1].clamp(1, 16), g[2].clamp(1, 4)]);
                GuestFleetReq::MetalComputeMulti {
                    peer: target_peer,
                    msl_source,
                    fn_name,
                    input_buffers: multi_inputs,
                    output_buffer_lens: multi_out_lens,
                    grid_dim: g,
                    threadgroup_dim: tg,
                }
            } else {
                if input_a.is_empty() || input_a.len() != input_b.len() {
                    eprintln!("fabric-ctl metal-compute: --a and --b must be non-empty and equal length");
                    return 2;
                }
                GuestFleetReq::MetalCompute {
                    msl_source,
                    fn_name,
                    input_a_bits: input_a.into_iter().map(f32::to_bits).collect(),
                    input_b_bits: input_b.into_iter().map(f32::to_bits).collect(),
                }
            }
        }
        other => {
            eprintln!("fabric-offload: unknown subcommand '{other}'");
            return 2;
        }
    };

    let res = if let Some(path) = unix_sock {
        send_fleet_unix(&path, &req)
    } else {
        send_fleet_vsock(&req)
    };
    match res {
        Ok(GuestFleetResp::Peers(peers)) => {
            for p in peers {
                println!(
                    "{}\t{}/{}\t{}\tgpus={}",
                    p.node_name,
                    p.os,
                    p.arch,
                    p.listen_addr,
                    p.gpus.join(",")
                );
            }
            0
        }
        Ok(GuestFleetResp::WorkspaceSynced {
            files_synced,
            root_digest_hex,
        }) => {
            println!("synced {files_synced} file(s), root={root_digest_hex}");
            0
        }
        Ok(GuestFleetResp::GpuResult {
            executed_on_node,
            backend,
            device_name,
            payload,
        }) => {
            println!("node={executed_on_node} backend={backend} device={device_name} payload={payload}");
            0
        }
        Ok(GuestFleetResp::StreamReady) => 0,
        Ok(GuestFleetResp::DnsResolved { ips }) => {
            for ip in ips {
                println!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
            }
            0
        }
        Ok(GuestFleetResp::LoopbackRoutes(routes)) => {
            for r in routes {
                println!("{}\t{}\t{}", r.port, r.owner_node, r.vm_id_hex);
            }
            0
        }
        Ok(GuestFleetResp::SwapAck) => 0,
        Ok(GuestFleetResp::SwapData(bytes)) => {
            let _ = io::stdout().write_all(&bytes);
            0
        }
        Ok(GuestFleetResp::UdpReply(bytes)) => {
            let _ = io::stdout().write_all(&bytes);
            0
        }
        Ok(GuestFleetResp::CudaRpcResult {
            executed_on_node,
            reply,
        }) => {
            println!("node={executed_on_node} reply={reply:?}");
            0
        }
        Ok(GuestFleetResp::MetalComputeResult {
            executed_on_node,
            device_name,
            output_bits,
        }) => {
            let vals: Vec<String> = output_bits
                .into_iter()
                .map(|b| format!("{}", f32::from_bits(b)))
                .collect();
            println!("node={executed_on_node} device={device_name} out={}", vals.join(","));
            0
        }
        Ok(GuestFleetResp::MetalComputeMultiResult {
            executed_on_node,
            device_name,
            outputs,
        }) => {
            let parts: Vec<String> = outputs
                .into_iter()
                .enumerate()
                .map(|(i, buf)| {
                    let vals: Vec<String> = buf
                        .data
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|&c| format!("{}", f32::from_le_bytes(c)))
                        .collect();
                    format!("out{i}={}", vals.join(","))
                })
                .collect();
            println!("node={executed_on_node} device={device_name} {}", parts.join(" "));
            0
        }
        Ok(GuestFleetResp::Error { message }) => {
            eprintln!("fabric-offload error: {message}");
            1
        }
        Ok(other) => {
            eprintln!("fabric-offload unexpected response: {other:?}");
            1
        }
        Err(e) => {
            eprintln!("fabric-offload transport error: {e}");
            1
        }
    }
}

#[cfg(unix)]
fn send_fleet_unix(path: &str, req: &GuestFleetReq) -> io::Result<GuestFleetResp> {
    let mut s = std::os::unix::net::UnixStream::connect(path)?;
    write_frame(&mut s, req)?;
    if matches!(
        req,
        GuestFleetReq::FleetTcpConnect { .. } | GuestFleetReq::FleetUnixConnect { .. }
    ) {
        let resp: GuestFleetResp = read_frame(&mut s)?;
        if matches!(resp, GuestFleetResp::StreamReady) {
            bridge_stdio_stream(s)?;
            return Ok(GuestFleetResp::StreamReady);
        }
        return Ok(resp);
    }
    read_frame(&mut s)
}

#[cfg(not(unix))]
fn send_fleet_unix(_path: &str, _req: &GuestFleetReq) -> io::Result<GuestFleetResp> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "unix sockets unavailable",
    ))
}

#[cfg(target_os = "linux")]
fn send_fleet_vsock(req: &GuestFleetReq) -> io::Result<GuestFleetResp> {
    let mut s = crate::host_link::connect()?;
    write_frame(&mut s, req)?;
    if matches!(
        req,
        GuestFleetReq::FleetTcpConnect { .. } | GuestFleetReq::FleetUnixConnect { .. }
    ) {
        let resp: GuestFleetResp = read_frame(&mut s)?;
        if matches!(resp, GuestFleetResp::StreamReady) {
            bridge_stdio_stream(s)?;
            return Ok(GuestFleetResp::StreamReady);
        }
        return Ok(resp);
    }
    read_frame(&mut s)
}

#[cfg(not(target_os = "linux"))]
fn send_fleet_vsock(_req: &GuestFleetReq) -> io::Result<GuestFleetResp> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_VSOCK host proxy requires Linux guest (use --unix for tests)",
    ))
}

fn bridge_stdio_stream<S: DuplexStream>(mut stream: S) -> io::Result<()> {
    let mut w = stream.try_clone_stream()?;
    let t = std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let _ = io::copy(&mut stdin, &mut w);
        w.shutdown_write();
    });
    let mut stdout = io::stdout().lock();
    let _ = io::copy(&mut stream, &mut stdout);
    let _ = stdout.flush();
    drop(t);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\nbroken line\napp:x:1000:1000::/srv/app:/bin/sh\n";

    #[test]
    fn a_user_has_the_home_directory_the_guest_lists() {
        assert_eq!(
            Account::listed(PASSWD, 1000),
            Some(Account { name: Some("app".into()), home: "/srv/app".into() })
        );
        assert_eq!(Account::listed(PASSWD, 1001), None);
    }

    #[test]
    fn a_user_of_another_root_has_the_home_directory_listed_there() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("etc")).unwrap();
        std::fs::write(root.path().join("etc/passwd"), PASSWD).unwrap();
        assert_eq!(Account::of(1000, root.path()).home, "/srv/app");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_host_that_is_away_is_served_until_the_program_closes_the_connection() {
        let program = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = program.local_addr().unwrap().to_string();
        let stream_id = *b"closed by itself";
        let (mut host, guest) = std::os::unix::net::UnixStream::pair().unwrap();
        let dialled = address.clone();
        let agent = std::thread::spawn(move || {
            serve_tcp_dial_resumable(guest, &dialled, stream_id, [0; 32], false, 0, [0; 32])
        });
        assert_eq!(read_frame::<_, GuestAgentResp>(&mut host).unwrap(), GuestAgentResp::StreamReady);
        let (connection, _) = program.accept().unwrap();
        drop(host);
        agent.join().unwrap().unwrap();
        let is_served = || served().contains(&format!("a connection from outside to {address}"));
        assert!(is_served());

        drop(connection);
        // The host can still come back for the end of the stream, so the stream itself stays.
        let stream = Arc::clone(&resumable_streams().lock().unwrap()[&stream_id]);
        while !stream.inner.lock().unwrap().is_program_done {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(!is_served());
    }

    #[test]
    fn helpers_read_back_the_state_they_are_given() {
        let admission = Admission { slot: CommandSlot::reserve(None).unwrap(), pids: None };
        let none = GuestCommand::default().start_argument(&admission).unwrap();
        apply_start_argument(&mut Command::new("true"), &none).unwrap();

        // The value is refused, which shows that the helper got it.
        let nobody = ProcessAttributes { uid: u32::MAX, ..Default::default() };
        let command = GuestCommand { process: Some(nobody), ..Default::default() };
        let argument = command.start_argument(&admission).unwrap();
        let refused = apply_start_argument(&mut Command::new("true"), &argument).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);

        // So is a root that is not there.
        let command = GuestCommand { root: Some("/missing".into()), ..Default::default() };
        let argument = command.start_argument(&admission).unwrap();
        let refused = apply_start_argument(&mut Command::new("true"), &argument).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);

        assert!(apply_start_argument(&mut Command::new("true"), "null").is_err());
    }
}
