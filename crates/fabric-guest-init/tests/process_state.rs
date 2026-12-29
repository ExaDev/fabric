#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! A command started by the guest agent has the identity, limits and signal state its request asks for, as the kernel reports them for the command itself, and can be signalled while it runs.
//!
//! Every way of starting a command is covered. The tests that need root to give it up are ignored by default; run them with `sudo` as the test runner.

mod common;

use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::thread::JoinHandle;
use std::time::Duration;

use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
use fabric_guest_init::devtrap::DEVTRAP_SOCK_PATH;
use fabric_guest_init::seams::FABRIC_STUB_EXEC_PATH;
use fabric_guest_init::{rotate_clone_identity, rotate_replica_identity};
use fabric_linux_ffi::seccomp::{TrapAnswer, run_devtrap_supervisor};
use fabric_schema::exec::{DroppedCapabilities, ProcessAttributes, ResourceLimit, SignalState};
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, GuestExecId, ShellFrame};
use fabric_schema::identity::{EntityId, FabricId};
use rustix::thread::{
    CapabilitySet, capabilities, configure_capability_in_ambient_set, set_capabilities,
};

const SIGUSR1: u32 = 10;
const SIGTERM: u32 = 15;
const SIGCONT: u32 = 18;
const SIGKILL: u32 = 9;

/// How a request has the agent start its command.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Start {
    Exec,
    /// In a mount namespace of its own, as in a warm microVM that takes the commands of others.
    Isolated,
    Pipes,
    Terminal,
}

const EVERY_START: [Start; 4] = [Start::Exec, Start::Isolated, Start::Pipes, Start::Terminal];

/// Those that an agent without root has too.
const UNPRIVILEGED_STARTS: [Start; 3] = [Start::Exec, Start::Pipes, Start::Terminal];

/// A connection to an agent serving one request on a thread of its own, which has the capabilities of the calling thread.
fn connect() -> UnixStream {
    static HELPER: Once = Once::new();
    HELPER.call_once(|| {
        std::env::set_var("FABRIC_PTY_HELPER_BIN", env!("CARGO_BIN_EXE_fabric-guest-init"));
    });
    let (client, server) = UnixStream::pair().unwrap();
    // A lost command fails its test instead of stalling the run.
    client.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    std::thread::spawn(move || serve_guest_agent_stream(server, false, "test", None));
    client
}

fn call(request: &GuestAgentReq) -> GuestAgentResp {
    let mut agent = connect();
    write_frame(&mut agent, request).unwrap();
    read_frame(&mut agent).unwrap()
}

#[derive(Debug, Clone, Default)]
struct Run {
    argv: Vec<String>,
    env: Vec<(String, String)>,
    exec_id: Option<GuestExecId>,
    process: Option<ProcessAttributes>,
    /// `/` when absent.
    cwd: Option<String>,
    root: Option<PathBuf>,
    own_pids: bool,
    joined: Option<GuestExecId>,
}

impl Run {
    fn new(argv: &[&str]) -> Self {
        Self { argv: argv.iter().map(ToString::to_string).collect(), ..Self::default() }
    }

    fn with_process(self, process: &ProcessAttributes) -> Self {
        Self { process: Some(process.clone()), ..self }
    }

    fn named(self, id: u8) -> Self {
        Self { exec_id: Some(GuestExecId([id; 16])), ..self }
    }

    fn in_root(self, root: &Path) -> Self {
        Self { root: Some(root.into()), ..self }
    }

    /// The command is the first process of a PID namespace.
    fn with_own_pids(self) -> Self {
        Self { own_pids: true, ..self }
    }

    /// The command is in the PID namespace of the running command `id`.
    fn joining(self, id: u8) -> Self {
        Self { joined: Some(GuestExecId([id; 16])), ..self }
    }

    /// `request` with the root and the PID namespace of the command around it.
    fn in_surroundings(&self, request: GuestAgentReq) -> GuestAgentReq {
        let mut request = request;
        if let Some(root) = &self.root {
            let root = root.to_str().unwrap().into();
            request = GuestAgentReq::InRoot { root, request: Box::new(request) };
        }
        if self.own_pids {
            request = GuestAgentReq::InPidNamespace { request: Box::new(request) };
        }
        if let Some(exec_id) = self.joined {
            request = GuestAgentReq::JoinPidNamespace { exec_id, request: Box::new(request) };
        }
        request
    }

    /// The request for a shell session, on a terminal if `start` is that.
    fn shell_request(&self, start: Start) -> GuestAgentReq {
        self.in_surroundings(GuestAgentReq::ShellStartProcess {
            argv: self.argv.clone(),
            cwd: self.cwd.clone().or(Some("/".to_string())),
            tty: Some(start == Start::Terminal),
            rows: None,
            cols: None,
            env: self.env.clone(),
            exec_id: self.exec_id,
            process: self.process.clone(),
        })
    }

    /// Exit code and output of the command, or why the agent did not start it.
    fn start(self, start: Start) -> Result<(i32, String), String> {
        let mut agent = connect();
        if matches!(start, Start::Exec | Start::Isolated) {
            let Self { argv, env, exec_id, process, cwd, .. } = self.clone();
            let cwd = cwd.or(Some("/".to_string()));
            let stdin = Vec::new();
            let request = if start == Start::Exec {
                GuestAgentReq::ExecProcess { argv, cwd, env, stdin, exec_id, process }
            } else {
                let rootfs_epoch = 1;
                GuestAgentReq::ExecIsolatedProcess {
                    argv,
                    cwd,
                    env,
                    stdin,
                    rootfs_epoch,
                    exec_id,
                    process,
                }
            };
            write_frame(&mut agent, &self.in_surroundings(request)).unwrap();
            return match read_frame(&mut agent).unwrap() {
                GuestAgentResp::ExecResult { exit_code, stdout, stderr } => {
                    Ok((exit_code, String::from_utf8([stdout, stderr].concat()).unwrap()))
                }
                GuestAgentResp::Error { message } => Err(message),
                other => panic!("unexpected response {other:?}"),
            };
        }
        write_frame(&mut agent, &self.shell_request(start)).unwrap();
        match read_frame(&mut agent).unwrap() {
            GuestAgentResp::StreamReady => {}
            GuestAgentResp::Error { message } => return Err(message),
            other => panic!("unexpected response {other:?}"),
        }
        // Two threads of the agent send these, so their order is not that of the command.
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        loop {
            match read_frame(&mut agent).unwrap() {
                ShellFrame::Stdout(bytes) => stdout.extend(bytes),
                ShellFrame::Stderr(bytes) => stderr.extend(bytes),
                // A terminal ends its lines with a carriage return as well.
                ShellFrame::Exit(code) => {
                    let output = String::from_utf8([stdout, stderr].concat()).unwrap();
                    return Ok((code, output.replace('\r', "")));
                }
                other => panic!("unexpected frame {other:?}"),
            }
        }
    }

    fn in_background(self, start: Start) -> JoinHandle<Result<(i32, String), String>> {
        std::thread::spawn(move || self.start(start))
    }
}

/// Send a signal to the command `id`, waiting for the agent to start it first.
fn signal_running(id: u8, signal: u32, all: bool) {
    let request = GuestAgentReq::Signal { exec_id: GuestExecId([id; 16]), signal, all };
    for _ in 0..1000 {
        match call(&request) {
            GuestAgentResp::Ack => return,
            GuestAgentResp::Error { .. } => std::thread::sleep(Duration::from_millis(10)),
            other => panic!("unexpected response {other:?}"),
        }
    }
    panic!("the command {id} was never there to be signalled");
}

fn wait_for(file: &Path) {
    for _ in 0..1000 {
        if file.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the command never created {}", file.display());
}

/// A directory for files that a command creates and the test sees. A command in a namespace of its own shares only a few mounts with the test, `/dev` among them.
fn shared_dir() -> tempfile::TempDir {
    tempfile::tempdir_in("/dev/shm").unwrap()
}

/// The words after `name` in a report of `/proc/<pid>/status` or `/proc/<pid>/limits`.
fn field<'a>(report: &'a str, name: &str) -> Vec<&'a str> {
    let line = report.lines().find_map(|line| line.strip_prefix(name));
    line.unwrap_or_else(|| panic!("no {name} in {report}")).split_whitespace().collect()
}

/// A field that holds one set of capabilities or signals.
fn mask(report: &str, name: &str) -> u64 {
    u64::from_str_radix(field(report, name)[0], 16).unwrap()
}

/// What the kernel says of a process started with `process`.
fn status(start: Start, process: &ProcessAttributes) -> String {
    let run = Run::new(&["cat", "/proc/self/status"]).with_process(process);
    let (code, report) = run.start(start).unwrap();
    assert_eq!(code, 0, "{start:?}: {report}");
    report
}

/// Without root the tests below would show nothing.
fn assert_root() {
    let own = std::fs::read_to_string("/proc/self/status").unwrap();
    assert_eq!(field(&own, "Uid:")[1], "0", "run this test as root");
}

#[test]
#[ignore = "needs root to give it up"]
fn the_command_runs_as_the_user_and_groups_asked_for() {
    assert_root();
    let process =
        ProcessAttributes { uid: 1000, gid: 1001, groups: vec![10, 20], ..Default::default() };
    for start in EVERY_START {
        let report = status(start, &process);
        assert_eq!(field(&report, "Uid:"), ["1000"; 4], "{start:?}");
        assert_eq!(field(&report, "Gid:"), ["1001"; 4], "{start:?}");
        assert_eq!(field(&report, "Groups:"), ["10", "20"], "{start:?}");
        assert_eq!(mask(&report, "CapEff:"), 0, "{start:?}: a user has no capabilities");
        assert_eq!(mask(&report, "CapPrm:"), 0, "{start:?}: a user has no capabilities");
        // The groups of the agent do not carry over.
        let alone = status(start, &ProcessAttributes { groups: Vec::new(), ..process.clone() });
        assert!(field(&alone, "Groups:").is_empty(), "{start:?}: {alone}");
    }
}

#[test]
#[ignore = "needs root to give it up"]
fn a_user_can_open_its_standard_streams_by_name() {
    assert_root();
    let process = ProcessAttributes { uid: 1000, gid: 1000, ..Default::default() };
    for start in EVERY_START {
        let script = "id -u; echo out > /dev/stdout; echo err > /dev/stderr";
        let run = Run::new(&["sh", "-c", script]);
        let (code, output) = run.with_process(&process).start(start).unwrap();
        assert_eq!((code, output.as_str()), (0, "1000\nout\nerr\n"), "{start:?}");
    }
}

#[test]
#[ignore = "needs root to give it up"]
fn the_command_starts_with_the_umask() {
    assert_root();
    for start in EVERY_START {
        for (umask, shown) in [(0o027, "0027"), (0, "0000")] {
            let report = status(start, &ProcessAttributes { umask, ..Default::default() });
            assert_eq!(field(&report, "Umask:"), [shown], "{start:?}");
        }
    }
}

#[test]
#[ignore = "needs root to give it up"]
fn the_command_starts_with_the_resource_limits() {
    assert_root();
    let own = std::fs::read_to_string("/proc/self/limits").unwrap();
    let process = ProcessAttributes {
        // The limits hold for a user, who could not have set the second one.
        uid: 1000,
        gid: 1000,
        rlimits: vec![
            ResourceLimit { resource: 7, soft: 256, hard: 512 },
            ResourceLimit { resource: 8, soft: u64::MAX, hard: u64::MAX },
        ],
        ..Default::default()
    };
    for start in EVERY_START {
        let run = Run::new(&["cat", "/proc/self/limits"]).with_process(&process);
        let (code, report) = run.start(start).unwrap();
        assert_eq!(code, 0, "{start:?}: {report}");
        assert_eq!(field(&report, "Max open files"), ["256", "512", "files"], "{start:?}");
        let locked = field(&report, "Max locked memory");
        assert_eq!(locked, ["unlimited", "unlimited", "bytes"], "{start:?}");
        let unlisted = "Max stack size";
        assert_eq!(field(&report, unlisted), field(&own, unlisted), "{start:?}");
    }
}

#[test]
#[ignore = "needs root to give it up"]
fn the_command_starts_without_the_dropped_capabilities() {
    assert_root();
    // The agent thread inherits these from this one, so that there is something to drop from every set.
    let held = CapabilitySet::CHOWN | CapabilitySet::KILL | CapabilitySet::NET_RAW;
    let mut sets = capabilities(None).unwrap();
    sets.inheritable = held;
    set_capabilities(None, sets).unwrap();
    for capability in held {
        configure_capability_in_ambient_set(capability, true).unwrap();
    }

    for start in EVERY_START {
        let before = status(start, &ProcessAttributes::default());
        assert_eq!(mask(&before, "CapInh:"), held.bits(), "{start:?}");
        assert_eq!(mask(&before, "CapAmb:"), held.bits(), "{start:?}");
        let bounding = mask(&before, "CapBnd:");

        let sys_admin = CapabilitySet::SYS_ADMIN.bits();
        assert_ne!(bounding & sys_admin, 0, "{start:?}: nothing to drop");
        let dropped_caps = DroppedCapabilities {
            bounding: sys_admin,
            inheritable: CapabilitySet::KILL.bits(),
            ambient: CapabilitySet::NET_RAW.bits(),
        };
        let after = status(start, &ProcessAttributes { dropped_caps, ..Default::default() });
        let left = [CapabilitySet::CHOWN, CapabilitySet::NET_RAW].map(|set| set.bits());
        assert_eq!(mask(&after, "CapBnd:"), bounding & !sys_admin, "{start:?}");
        assert_eq!(mask(&after, "CapInh:"), left[0] | left[1], "{start:?}");
        assert_eq!(mask(&after, "CapAmb:"), left[0], "{start:?}");
        assert_eq!(mask(&after, "CapEff:") & sys_admin, 0, "{start:?}: root still has it");

        let every = DroppedCapabilities { bounding: u64::MAX, inheritable: u64::MAX, ambient: u64::MAX };
        let none = status(start, &ProcessAttributes { dropped_caps: every, ..Default::default() });
        for set in ["CapBnd:", "CapInh:", "CapAmb:", "CapPrm:", "CapEff:"] {
            assert_eq!(mask(&none, set), 0, "{start:?}: {set}");
        }
    }
}

#[test]
#[ignore = "needs root to give it up"]
fn the_command_starts_with_the_signal_dispositions_and_mask() {
    assert_root();
    // SIGPIPE is the one the Rust runtime changes by itself, and 64 the last there is.
    let asked = SignalState { blocked: 1 << (SIGUSR1 - 1), ignored: 1 << (13 - 1) | 1 << (64 - 1) };
    for start in EVERY_START {
        for signals in [asked, SignalState::default()] {
            let report = status(start, &ProcessAttributes { signals, ..Default::default() });
            assert_eq!(mask(&report, "SigIgn:"), signals.ignored, "{start:?}");
            assert_eq!(mask(&report, "SigBlk:"), signals.blocked, "{start:?}");
        }
    }
}

/// Without root, or with its state applied too early, a command stays in the namespace of the agent.
#[test]
#[ignore = "needs root to make a mount namespace"]
fn an_isolated_command_of_a_user_has_a_mount_namespace_of_its_own() {
    assert_root();
    let user = ProcessAttributes { uid: 1000, gid: 1000, ..Default::default() };
    let own = std::fs::read_link("/proc/self/ns/mnt").unwrap();
    let namespace = |start| {
        let run = Run::new(&["readlink", "/proc/self/ns/mnt"]).with_process(&user);
        let (code, output) = run.start(start).unwrap();
        assert_eq!(code, 0, "{start:?}: {output}");
        output.trim().to_string()
    };
    assert_eq!(namespace(Start::Exec), own.to_str().unwrap());
    assert_ne!(namespace(Start::Isolated), own.to_str().unwrap());
}

#[test]
#[ignore = "needs root to make a mount namespace"]
fn a_command_in_a_mount_namespace_of_its_own_receives_signals() {
    assert_root();
    assert_signals_reach_a_command(Start::Isolated, 50);
    assert_signals_reach_all_of_a_command(Start::Isolated, 51);
}

/// A root with the programs that the tests below run, their libraries, and a file named `marker`. It is on the root file system, which a command in a namespace of its own shares.
fn image() -> tempfile::TempDir {
    let image = tempfile::tempdir_in("/var/tmp").unwrap();
    let open = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(image.path(), open).unwrap();
    let place = |file: &str| {
        let target = image.path().join(file.trim_start_matches('/'));
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        common::copy_program(Path::new(file), &target);
    };
    for program in ["/bin/sh", "/bin/cat"] {
        place(program);
        let ldd = std::process::Command::new("ldd").arg(program).output().unwrap();
        let libraries = String::from_utf8(ldd.stdout).unwrap();
        for library in libraries.split_whitespace().filter(|word| word.starts_with('/')) {
            place(library);
        }
    }
    // It has the name of no program outside.
    std::fs::rename(image.path().join("bin/sh"), image.path().join("bin/only-here")).unwrap();
    std::fs::create_dir(image.path().join("work")).unwrap();
    std::fs::write(image.path().join("work/marker"), "inside\n").unwrap();
    image
}

/// Root, and a user of an unprivileged container, neither of whom could enter a root by itself.
fn users_without_chroot() -> [ProcessAttributes; 2] {
    let bounding = CapabilitySet::SYS_CHROOT.bits();
    let dropped_caps = DroppedCapabilities { bounding, ..Default::default() };
    let root = ProcessAttributes { dropped_caps, ..Default::default() };
    let user = ProcessAttributes { uid: 1000, gid: 1001, groups: vec![10, 20], ..root.clone() };
    [root, user]
}

#[test]
#[ignore = "needs root to enter another"]
fn the_command_runs_in_the_root_asked_for() {
    assert_root();
    let image = image();
    let outside = tempfile::NamedTempFile::new_in("/var/tmp").unwrap();
    let script = r#"
        cat marker
        [ -e "$1" ] && echo "sees outside"
        echo "$PWD"
        echo null > /dev/null && [ -d /sys/kernel ] && echo "has the system"
        cat /proc/self/status
    "#;
    for start in EVERY_START {
        for process in users_without_chroot() {
            let mut run = Run::new(&["only-here", "-c", script, "sh"]);
            run.argv.push(outside.path().to_str().unwrap().into());
            run.cwd = Some("/work".into());
            let run = run.with_process(&process).in_root(image.path());
            let (code, output) = run.start(start).unwrap();
            assert_eq!(code, 0, "{start:?}: {output}");
            let status = output.strip_prefix("inside\n/work\nhas the system\n");
            let status = status.unwrap_or_else(|| panic!("{start:?}: {output}"));
            assert_eq!(field(status, "Uid:"), [process.uid.to_string().as_str(); 4], "{start:?}");
            let chroot = CapabilitySet::SYS_CHROOT.bits();
            assert_eq!(mask(status, "CapBnd:") & chroot, 0, "{start:?}");
            assert_eq!(mask(status, "CapEff:") & chroot, 0, "{start:?}");
        }
    }
    // What a command is given to see is gone with it.
    assert_eq!(std::fs::read_dir(image.path().join("proc")).unwrap().count(), 0);
}

#[test]
#[ignore = "needs root to enter another"]
fn a_command_that_cannot_enter_its_directory_does_not_run() {
    assert_root();
    let image = image();
    for start in EVERY_START {
        let mut run = Run::new(&["only-here", "-c", "echo ran"]).in_root(image.path());
        assert_eq!(run.clone().start(start), Ok((0, "ran\n".into())), "{start:?}");
        // It is there only outside.
        run.cwd = Some("/var/tmp".into());
        match run.start(start) {
            Ok((code, output)) => {
                assert_eq!(code, 127, "{start:?}: {output}");
                assert!(!output.lines().any(|line| line == "ran"), "{start:?}: {output}");
            }
            Err(refusal) => assert!(refusal.contains("No such file"), "{start:?}: {refusal}"),
        }
    }
}

/// The `/proc` directories of the processes of the machine that have `word` among their arguments.
fn processes(word: &str) -> Vec<PathBuf> {
    let entries = std::fs::read_dir("/proc").unwrap().flatten().map(|entry| entry.path());
    let has_word = |process: &PathBuf| {
        // A process may end in the meantime.
        let arguments = std::fs::read(process.join("cmdline")).unwrap_or_default();
        arguments.split(|&byte| byte == 0).any(|argument| argument == word.as_bytes())
    };
    entries.filter(has_word).collect()
}

/// Whether a process of the machine has `word` among its arguments.
fn is_running(word: &str) -> bool {
    !processes(word).is_empty()
}

/// The process that runs `program` itself with `word` among its arguments. The shells and helpers that start it have both words as well, but run another program, and have no arguments at all for a moment while they replace themselves with it.
fn running_as(program: &str, word: &str) -> Option<PathBuf> {
    processes(word).into_iter().find(|process| {
        let arguments = std::fs::read(process.join("cmdline")).unwrap_or_default();
        arguments.split(|&byte| byte == 0).next() == Some(program.as_bytes())
    })
}

fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("never happened: {what}");
}

#[test]
#[ignore = "needs root to make a PID namespace"]
fn the_end_of_a_command_with_its_own_pids_kills_everything_it_started() {
    assert_root();
    let dir = shared_dir();
    let ready = dir.path().join("ready");
    // The child leaves the session and the process group of the command, and its output.
    let script = r#"
        setsid sh -c ': > "$1"; exec sleep "$2"' sh "$1" "$2" < /dev/null > /dev/null 2>&1 &
        while [ ! -e "$1" ]; do sleep 0.01; done
        echo "$$"
    "#;
    for (seconds, start) in (3_000_001..).zip(EVERY_START) {
        let seconds = seconds.to_string();
        let run = Run::new(&["sh", "-c", script, "sh", ready.to_str().unwrap(), &seconds]);
        let (code, output) = run.with_own_pids().start(start).unwrap();
        assert_eq!((code, output.as_str()), (0, "1\n"), "{start:?}");
        assert!(ready.exists(), "{start:?}: the child never ran");
        assert!(!is_running(&seconds), "{start:?}: the child is still there");
        std::fs::remove_file(&ready).unwrap();
    }
}

#[test]
#[ignore = "needs root to make a PID namespace"]
fn a_command_with_its_own_pids_sees_only_its_own_processes() {
    assert_root();
    let image = image();
    let other = Run::new(&["sleep", "3000100"]).with_own_pids().named(60);
    let other = other.in_background(Start::Exec);
    while !is_running("3000100") {
        assert!(!other.is_finished(), "the other command has ended");
        std::thread::sleep(Duration::from_millis(10));
    }

    let user = ProcessAttributes { uid: 1000, gid: 1000, ..Default::default() };
    let script = r#"for process in /proc/[0-9]*; do cat "$process/cmdline"; echo; done"#;
    let list = Run::new(&["only-here", "-c", script]).with_process(&user).in_root(image.path());
    for start in EVERY_START {
        let (code, all) = list.clone().start(start).unwrap();
        assert_eq!(code, 0, "{start:?}: {all}");
        assert!(all.contains("3000100"), "{start:?}: nothing to hide");
        let (code, own) = list.clone().with_own_pids().start(start).unwrap();
        assert_eq!(code, 0, "{start:?}: {own}");
        assert!(!own.contains("3000100"), "{start:?}: {own}");
        assert!(own.contains("only-here"), "{start:?}: {own}");

        // Without a root of its own as well.
        let own = Run::new(&["sh", "-c", script]).with_own_pids().start(start).unwrap().1;
        assert!(!own.contains("3000100"), "{start:?}: {own}");
    }

    signal_running(60, SIGKILL, false);
    assert_eq!(other.join().unwrap(), Ok((128 + 9, String::new())));
}

#[test]
#[ignore = "needs root to make a PID namespace"]
fn a_command_with_its_own_pids_receives_signals_it_handles() {
    assert_root();
    for (id, start) in (70..).zip(EVERY_START) {
        let dir = shared_dir();
        let ready = dir.path().join("ready");
        let script = r#"trap 'echo caught; exit 3' USR1; : > "$1"; while :; do sleep 0.1; done"#;
        let run = Run::new(&["sh", "-c", script, "sh", ready.to_str().unwrap()]).named(id);
        let running = run.with_own_pids().in_background(start);
        wait_for(&ready);
        signal_running(id, SIGUSR1, false);
        assert_eq!(running.join().unwrap(), Ok((3, "caught\n".into())), "{start:?}");
    }
}

/// A command that runs until it is killed, in a PID namespace of its own, with a child. The command has `marker` among its arguments and the child has `child`.
struct Container {
    id: u8,
    marker: String,
    child: String,
    running: JoinHandle<Result<(i32, String), String>>,
    /// Its PID namespace, as `/proc/<pid>/ns/pid` names it.
    namespace: PathBuf,
}

impl Container {
    fn start(id: u8, start: Start) -> Self {
        let [marker, child] = [4_000_000, 5_000_000].map(|base| (base + u32::from(id)).to_string());
        let script = r#"sleep "$1" & exec sleep "$2""#;
        let run = Run::new(&["sh", "-c", script, "sh", &child, &marker]).with_own_pids().named(id);
        let running = run.in_background(start);
        let last = |word: &str| running_as("sleep", word);
        wait_until("a container has started", || last(&marker).is_some() && last(&child).is_some());
        // The agent may not have it under its name yet.
        signal_running(id, SIGCONT, false);
        let namespace = std::fs::read_link(last(&marker).unwrap().join("ns/pid")).unwrap();
        assert_ne!(namespace, std::fs::read_link("/proc/self/ns/pid").unwrap());
        Self { id, marker, child, running, namespace }
    }

    /// End its first process.
    fn kill(self) {
        signal_running(self.id, SIGKILL, false);
        let (code, _) = self.running.join().unwrap().unwrap();
        assert_eq!(code, 128 + 9);
    }
}

#[test]
#[ignore = "needs root to enter a PID namespace"]
fn a_command_that_joins_another_is_among_its_processes_and_no_others() {
    assert_root();
    let image = image();
    let other = Container::start(90, Start::Exec);
    let user = ProcessAttributes { uid: 1000, gid: 1000, ..Default::default() };
    let list = r#"for process in /proc/[0-9]*; do cat "$process/cmdline"; echo; done"#;
    let mut wrong = Vec::new();
    let mut check = |holds: bool, what: String| {
        if !holds {
            wrong.push(what);
        }
    };
    for (id, started) in (91..).zip(EVERY_START) {
        let container = Container::start(id, started);
        for start in EVERY_START {
            let label = format!("{start:?} into {started:?}");
            let script = "readlink /proc/self/ns/pid; tr '\\0' ' ' < /proc/1/cmdline; echo; echo $$";
            let run = Run::new(&["sh", "-c", script]).joining(id);
            let (code, output) = run.start(start).unwrap();
            assert_eq!(code, 0, "{label}: {output}");
            let lines: Vec<&str> = output.lines().collect();
            let [namespace, first, own] = lines[..] else { panic!("{label}: {output}") };
            let asked = container.namespace.to_str().unwrap();
            check(namespace == asked, format!("{label}: in {namespace}, not {asked}"));
            let is_first = first.trim() == format!("sleep {}", container.marker);
            check(is_first, format!("{label}: process 1 is {first}"));
            check(own != "1", format!("{label}: it is process 1 itself"));

            let bare = Run::new(&["sh", "-c", list]);
            let contained = Run::new(&["only-here", "-c", list]).with_process(&user);
            for run in [bare, contained.in_root(image.path())] {
                let label = format!("{label} with root {:?}", run.root);
                let (code, seen) = run.joining(id).start(start).unwrap();
                assert_eq!(code, 0, "{label}: {seen}");
                let sees = |word: &str| seen.contains(word);
                check(sees(&container.marker), format!("{label}: does not see the one it joined"));
                check(sees(&container.child), format!("{label}: does not see the child of that"));
                check(!sees(&other.marker), format!("{label}: sees a process of another namespace"));
            }
        }
        container.kill();
    }
    other.kill();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
#[ignore = "needs root to enter a PID namespace"]
fn commands_that_joined_a_namespace_end_with_its_first_process() {
    assert_root();
    for (id, start) in (100..).step_by(10).zip(EVERY_START) {
        let container = Container::start(id, start);
        let [left, joined, chained, signalled] =
            [1, 2, 3, 4].map(|n: u32| (6_000_000 + u32::from(id) + n).to_string());
        // One that ends and leaves a child behind, which left its session and holds none of its output.
        let dir = shared_dir();
        let ready = dir.path().join("ready");
        let script = r#"
            setsid sh -c ': > "$1"; exec sleep "$2"' sh "$1" "$2" < /dev/null > /dev/null 2>&1 &
            while [ ! -e "$1" ]; do sleep 0.01; done
        "#;
        let run = Run::new(&["sh", "-c", script, "sh", ready.to_str().unwrap(), &left]).joining(id);
        assert_eq!(run.start(start), Ok((0, String::new())), "{start:?}");

        let sleep = |seconds: &str, name: u8, target: u8| {
            let running = Run::new(&["sleep", seconds]).named(name).joining(target);
            let running = running.in_background(start);
            wait_until("a command has joined", || is_running(seconds) || running.is_finished());
            // The name can be joined, or signalled, only now.
            signal_running(name, SIGCONT, false);
            running
        };
        let first = sleep(&joined, id + 1, id);
        // A command that joined can be joined as well.
        let second = sleep(&chained, id + 2, id + 1);
        // It is not the first process of the namespace, so a signal it does not handle ends it, and it alone.
        let third = sleep(&signalled, id + 3, id);
        signal_running(id + 3, SIGTERM, false);
        assert_eq!(third.join().unwrap(), Ok((128 + 15, String::new())), "{start:?}");
        for running in [&left, &joined, &chained, &container.marker] {
            assert!(is_running(running), "{start:?}: {running} is not there");
        }

        container.kill();
        for ended in [first, second] {
            assert_eq!(ended.join().unwrap(), Ok((128 + 9, String::new())), "{start:?}");
        }
        for ended in [&left, &joined, &chained] {
            assert!(!is_running(ended), "{start:?}: {ended} is still there");
        }
    }
}

/// The kernel completes the end of the first process only once every process of the namespace is reaped, those that joined it included.
#[test]
#[ignore = "needs root to enter a PID namespace"]
fn a_client_that_reads_nothing_does_not_hold_up_the_end_of_what_its_command_joined() {
    assert_root();
    for (id, start) in [(150, Start::Pipes), (151, Start::Terminal)] {
        let container = Container::start(id, Start::Exec);
        let mut client = connect();
        let run = Run::new(&["dd", "if=/dev/zero", "bs=1024"]).joining(id);
        write_frame(&mut client, &run.shell_request(start)).unwrap();
        let answer: GuestAgentResp = read_frame(&mut client).unwrap();
        assert_eq!(answer, GuestAgentResp::StreamReady);
        // Whatever is between the command and the client fills up, and then the command completes no more of its small writes.
        let mut command = None;
        wait_until("the command has started", || {
            command = running_as("dd", "if=/dev/zero");
            command.is_some()
        });
        let command = command.unwrap();
        let written = || {
            let report = std::fs::read_to_string(command.join("io")).unwrap();
            field(&report, "wchar:")[0].parse::<u64>().unwrap()
        };
        wait_until("the command is held up", || {
            let before = written();
            std::thread::sleep(Duration::from_millis(100));
            before > 0 && written() == before
        });
        container.kill();
        assert!(!is_running("if=/dev/zero"), "{start:?}: the command is still there");
    }
}

/// A command that is not reaped keeps the first process of its namespace from ending, so one whose client has gone away before the answer has to be reaped as well.
#[test]
#[ignore = "needs root to enter a PID namespace"]
fn a_client_that_leaves_at_once_does_not_hold_up_the_end_of_what_its_command_joined() {
    assert_root();
    for (id, start) in [(180, Start::Pipes), (181, Start::Terminal)] {
        let container = Container::start(id, Start::Exec);
        let seconds = (7_000_000 + u32::from(id)).to_string();
        let mut client = connect();
        let run = Run::new(&["sleep", &seconds]).joining(id);
        write_frame(&mut client, &run.shell_request(start)).unwrap();
        drop(client);
        wait_until("the command has started", || is_running(&seconds));
        container.kill();
        assert!(!is_running(&seconds), "{start:?}: the command is still there");
    }
}

#[test]
fn a_command_does_not_join_one_that_is_not_running() {
    let dir = shared_dir();
    let [number, end, ran] = ["number", "end", "ran"].map(|name| dir.path().join(name));
    // Its first process ends, and another holds its output open, so that its answer is still to come.
    let script = r#"sleep 1000 & echo "$$" > "$1"; while [ ! -e "$2" ]; do sleep 0.01; done"#;
    let paths = [&number, &end].map(|path| path.to_str().unwrap());
    let run = Run::new(&["sh", "-c", script, "sh", paths[0], paths[1]]).named(160);
    let ended = run.in_background(Start::Exec);
    signal_running(160, SIGCONT, false);
    let first = || std::fs::read_to_string(&number).is_ok_and(|text| text.ends_with('\n'));
    wait_until("the command has started", first);
    let first = std::fs::read_to_string(&number).unwrap();
    std::fs::write(&end, "").unwrap();
    let first = Path::new("/proc").join(first.trim()).join("status");
    wait_until("its first process has ended", || {
        field(&std::fs::read_to_string(&first).unwrap(), "State:")[0] == "Z"
    });
    let over = Run::new(&["true"]).named(161).start(Start::Exec);
    assert_eq!(over, Ok((0, String::new())));

    let mut wrong = Vec::new();
    for start in EVERY_START {
        let touch = Run::new(&["touch", ran.to_str().unwrap()]);
        for (why, run) in [
            ("no command had the id", touch.clone().joining(162)),
            ("the command has ended", touch.clone().joining(161)),
            ("its first process has ended", touch.clone().joining(160)),
            ("it is the command itself", touch.clone().named(163).joining(163)),
        ] {
            let answer = run.start(start);
            let refused = "no command with this id is running";
            if !matches!(&answer, Err(refusal) if refusal.contains(refused)) {
                wrong.push(format!("{start:?}: {why}, and the answer is {answer:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(!ran.exists(), "a refused command ran");
    // The command with an ended first process is still there to be signalled.
    signal_running(160, SIGKILL, true);
    assert_eq!(ended.join().unwrap(), Ok((0, String::new())));
}

/// The agent of these tests has the privilege to enter a namespace only as root.
#[test]
fn a_command_that_cannot_join_another_does_not_run() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let other = Run::new(&["sleep", "1000"]).named(170).in_background(Start::Exec);
    signal_running(170, SIGCONT, false);
    for start in EVERY_START {
        match Run::new(&["echo", "ran"]).joining(170).start(start) {
            Ok((code, output)) => assert_eq!((code, output.contains("not permitted")), (127, true)),
            Err(refusal) => assert!(refusal.contains("not permitted"), "{start:?}: {refusal}"),
        }
    }
    signal_running(170, SIGKILL, false);
    assert_eq!(other.join().unwrap(), Ok((128 + 9, String::new())));
}

/// The agent of these tests has the privilege to make a namespace only as root.
#[test]
fn a_command_that_cannot_have_its_own_pids_does_not_run() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    for start in EVERY_START {
        match Run::new(&["echo", "ran"]).with_own_pids().start(start) {
            Ok((code, output)) => assert_eq!((code, output.contains("not permitted")), (127, true)),
            Err(refusal) => assert!(refusal.contains("not permitted"), "{start:?}: {refusal}"),
        }
    }
}

#[test]
fn only_a_request_that_starts_a_command_takes_surroundings() {
    let in_root = |request| {
        GuestAgentReq::InRoot { root: "/".into(), request: Box::new(request) }
    };
    let in_pids = |request| GuestAgentReq::InPidNamespace { request: Box::new(request) };
    let joining = |request| {
        let exec_id = GuestExecId([171; 16]);
        GuestAgentReq::JoinPidNamespace { exec_id, request: Box::new(request) }
    };
    let command =
        GuestAgentReq::ShellStart { argv: vec!["true".into()], cwd: None, tty: None, rows: None, cols: None };
    for request in [
        in_root(GuestAgentReq::Ping),
        in_root(in_root(GuestAgentReq::Ping)),
        in_pids(GuestAgentReq::Ping),
        in_pids(in_pids(GuestAgentReq::Ping)),
        in_pids(in_root(GuestAgentReq::Ping)),
        joining(GuestAgentReq::Ping),
        // A command is in one namespace: these two exclude each other.
        joining(in_pids(command.clone())),
        in_pids(joining(command.clone())),
        joining(joining(command)),
    ] {
        let answer = call(&request);
        assert!(
            matches!(&answer, GuestAgentResp::Error { message } if message.contains("only one of each")),
            "{request:?}: {answer:?}"
        );
    }
}

#[test]
fn a_root_that_is_not_a_directory_is_refused() {
    let file = tempfile::NamedTempFile::new().unwrap();
    for root in [file.path(), Path::new("/missing"), Path::new("tmp")] {
        for start in EVERY_START {
            let refusal = Run::new(&["echo", "ran"]).in_root(root).start(start).unwrap_err();
            assert!(refusal.contains("not an absolute path"), "{start:?}: {refusal}");
        }
    }
}

/// Set for the run of a test inside a mount namespace of its own.
const IN_NAMESPACE: &str = "FABRIC_TEST_IN_NAMESPACE";

/// The test runs itself again with a copy of `/etc/machine-id`, because the request changes the file.
#[test]
#[ignore = "needs root for a mount namespace"]
fn commands_of_a_clone_have_its_identity_and_not_that_of_the_snapshot() {
    assert_root();
    if std::env::var_os(IN_NAMESPACE).is_none() {
        let copy = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(copy.path(), "snapshot\n").unwrap();
        let again = std::process::Command::new("unshare")
            .args(["--mount", "sh", "-ec", "mount --bind \"$1\" /etc/machine-id; shift; exec \"$@\"", "sh"])
            .arg(copy.path())
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "--ignored", "--nocapture"])
            .arg("commands_of_a_clone_have_its_identity_and_not_that_of_the_snapshot")
            .env(IN_NAMESPACE, "1")
            .status()
            .unwrap();
        assert!(again.success());
        return;
    }

    let variables = "echo \"${FABRIC_MEMBER_ID-none} ${OTEL_RESOURCE_ATTRIBUTES-none}\"";
    let assert_identity = |machine_id: &str, environment: &str| {
        for start in EVERY_START {
            let run = Run::new(&["sh", "-c", variables]).start(start);
            assert_eq!(run, Ok((0, format!("{environment}\n"))), "{start:?}");
        }
        // The overlay of an isolated command does not have the mounts of this test in it.
        let read = Run::new(&["cat", "/etc/machine-id"]).start(Start::Exec);
        assert_eq!(read, Ok((0, format!("{machine_id}\n"))));
    };
    assert_identity("snapshot", "none none");

    let fabric_id = FabricId([1, 2, 3, 4, 5]);
    let group = EntityId([9; 32]);
    let fork = rotate_clone_identity(fabric_id, b"hw", b"fork").unwrap();
    let replica = rotate_replica_identity(fabric_id, group, b"hw", b"replica").unwrap();
    for (session, workload_group, identity) in [("fork", None, fork), ("replica", Some(group), replica)] {
        let request = GuestAgentReq::RotateIdentity {
            fabric_id,
            hw_pubkey: b"hw".to_vec(),
            session_id: session.into(),
            workload_group,
        };
        assert_eq!(call(&request), GuestAgentResp::Ack);
        let [(_, member), (_, resource)] = identity.environment();
        assert_identity(&identity.machine_id, &format!("{member} {resource}"));
    }

    let mut asked = Run::new(&["sh", "-c", "echo $FABRIC_MEMBER_ID"]);
    asked.env = vec![("FABRIC_MEMBER_ID".into(), "of the caller".into())];
    assert_eq!(asked.start(Start::Exec), Ok((0, "of the caller\n".into())));
}

/// In a guest, `Exec` has a helper install a filter that reports the opening of files to a supervisor. The agent looks for both under `/run`, so the test runs itself again with an empty one.
#[test]
#[ignore = "needs root to give it up"]
fn a_command_with_a_file_supervisor_has_its_state_and_signals() {
    assert_root();
    if std::env::var_os(IN_NAMESPACE).is_none() {
        let again = std::process::Command::new("unshare")
            .args(["--mount", "sh", "-ec", "mount -t tmpfs tmpfs /run; exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "--ignored", "--nocapture"])
            .arg("a_command_with_a_file_supervisor_has_its_state_and_signals")
            .env(IN_NAMESPACE, "1")
            .status()
            .unwrap();
        assert!(again.success());
        return;
    }

    let helper = Path::new(FABRIC_STUB_EXEC_PATH);
    std::fs::create_dir_all(helper.parent().unwrap()).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_fabric-guest-init"), helper).unwrap();
    let supervisor = UnixListener::bind(DEVTRAP_SOCK_PATH).unwrap();
    std::thread::spawn(move || run_devtrap_supervisor(supervisor, |_| TrapAnswer::Continue));

    let process = ProcessAttributes {
        uid: 1000,
        gid: 1001,
        groups: vec![10, 20],
        umask: 0o027,
        signals: SignalState { blocked: 1 << (SIGUSR1 - 1), ignored: 1 << (13 - 1) },
        rlimits: vec![ResourceLimit { resource: 7, soft: 256, hard: 512 }],
        dropped_caps: DroppedCapabilities {
            bounding: CapabilitySet::SYS_ADMIN.bits(),
            ..Default::default()
        },
    };
    let run = Run::new(&["cat", "/proc/self/status", "/proc/self/limits"]).with_process(&process);
    let (code, report) = run.start(Start::Exec).unwrap();
    assert_eq!(code, 0, "{report}");
    assert_eq!(field(&report, "Seccomp:"), ["2"], "the command has no filter");
    assert_eq!(field(&report, "Uid:"), ["1000"; 4]);
    assert_eq!(field(&report, "Gid:"), ["1001"; 4]);
    assert_eq!(field(&report, "Groups:"), ["10", "20"]);
    assert_eq!(field(&report, "Umask:"), ["0027"]);
    assert_eq!(mask(&report, "SigBlk:"), process.signals.blocked);
    assert_eq!(mask(&report, "SigIgn:"), process.signals.ignored);
    assert_eq!(field(&report, "Max open files"), ["256", "512", "files"]);
    assert_eq!(mask(&report, "CapBnd:") & process.dropped_caps.bounding, 0);

    let image = image();
    let mut run = Run::new(&["cat", "marker"]).with_process(&process).in_root(image.path());
    run.cwd = Some("/work".into());
    assert_eq!(run.start(Start::Exec), Ok((0, "inside\n".into())));
    let run = Run::new(&["only-here", "-c", "echo $$"]).with_process(&process);
    let run = run.in_root(image.path()).with_own_pids();
    assert_eq!(run.start(Start::Exec), Ok((0, "1\n".into())));

    let container = Container::start(41, Start::Exec);
    let script = r#"cat /proc/1/cmdline; echo; cat /proc/self/status"#;
    let run = Run::new(&["only-here", "-c", script]).with_process(&process);
    let (code, report) = run.in_root(image.path()).joining(41).start(Start::Exec).unwrap();
    assert_eq!(code, 0, "{report}");
    assert!(report.starts_with("sleep") && report.contains(&container.marker), "{report}");
    assert_eq!(field(&report, "Seccomp:"), ["2"], "the command has no filter");
    assert_eq!(field(&report, "Uid:"), ["1000"; 4]);
    container.kill();

    // The supervisor opens nothing itself, so the user gets no further than its permissions.
    let user = ProcessAttributes { uid: 1000, gid: 1000, ..Default::default() };
    let roots = tempfile::NamedTempFile::new().unwrap();
    let cat = Run::new(&["cat", roots.path().to_str().unwrap()]).with_process(&user);
    let (code, output) = cat.start(Start::Exec).unwrap();
    assert_eq!(code, 1);
    assert!(output.contains("Permission denied"), "{output}");

    let running = Run::new(&["sleep", "1000"]).named(40).in_background(Start::Exec);
    signal_running(40, SIGTERM, false);
    assert_eq!(running.join().unwrap(), Ok((128 + 15, String::new())));
}

#[test]
fn a_command_whose_state_cannot_be_applied_does_not_run() {
    let nobody = ProcessAttributes { uid: u32::MAX, ..Default::default() };
    for start in EVERY_START {
        let refusal = Run::new(&["echo", "ran"]).with_process(&nobody).start(start).unwrap_err();
        assert!(refusal.contains("not a user"), "{start:?}: {refusal}");
    }
}

/// The agent of these tests has the privilege to make a namespace only as root.
#[test]
fn a_command_that_cannot_have_its_own_mounts_does_not_run() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (code, output) = Run::new(&["echo", "ran"]).start(Start::Isolated).unwrap();
    assert!(output.contains("no mount namespace of its own"), "{output}");
    assert_eq!((code, output.contains("ran\n")), (127, false), "{output}");
}

/// The agent of this test has a root that `pivot_root` cannot replace, or one that cannot have an overlay. A command that ran anyway would write to the files of the guest.
#[test]
#[ignore = "needs root to make a mount namespace"]
fn a_command_whose_root_cannot_be_replaced_does_not_run() {
    assert_root();
    let Some(failed_step) = std::env::var_os(IN_NAMESPACE) else {
        // The second one is on the disk of the runner, and there is no place in it for the writes of the command.
        let on_disk = tempfile::tempdir_in("/var/tmp").unwrap();
        let on_disk = on_disk.path().to_str().unwrap();
        for (root, make, seal, failed_step) in [
            ("/mnt/root", "mount -t tmpfs tmpfs /mnt; mkdir \"$root\"", ":", "mount /:"),
            (on_disk, "mount --bind \"$root\" \"$root\"", "mount -o remount,bind,ro \"$root\"", "mkdir /tmp:"),
        ] {
            let script = format!(
                r#"
                root=$1
                shift
                {make}
                for entry in /*; do
                    if [ -L "$entry" ]; then
                        cp -P "$entry" "$root$entry"
                    elif [ -d "$entry" ] && [ "$entry" != /mnt ] && [ "$entry" != /tmp ]; then
                        mkdir "$root$entry"
                        mount --rbind "$entry" "$root$entry"
                    fi
                done
                {seal}
                exec chroot "$root" "$@"
            "#
            );
            let again = std::process::Command::new("unshare")
                .args(["--mount", "sh", "-ec", &script, "sh", root])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "--ignored", "--nocapture"])
                .arg("a_command_whose_root_cannot_be_replaced_does_not_run")
                .env(IN_NAMESPACE, failed_step)
                .status()
                .unwrap();
            assert!(again.success(), "{failed_step}");
        }
        return;
    };
    let (code, output) = Run::new(&["echo", "ran"]).start(Start::Isolated).unwrap();
    let why = format!("no mount namespace of its own: {}", failed_step.to_str().unwrap());
    assert!(output.contains(&why), "{output}");
    assert_eq!((code, output.contains("ran\n")), (127, false), "{output}");
}

#[test]
#[ignore = "needs root to make a mount namespace"]
fn the_writes_of_an_isolated_command_end_with_it() {
    assert_root();
    let run = |script: &str| Run::new(&["sh", "-c", script]).start(Start::Isolated);
    // Neither the root nor `/tmp` is one of the few mounts that it shares.
    let write = "echo x > /isolated-file && echo x > /tmp/isolated-file && cat /isolated-file /tmp/isolated-file";
    assert_eq!(run(write), Ok((0, "x\nx\n".into())));
    for file in ["/isolated-file", "/tmp/isolated-file"] {
        assert!(!Path::new(file).exists(), "{file} is in the guest");
        assert_eq!(run(&format!("[ ! -e {file} ]")), Ok((0, String::new())), "{file} is there for the next command");
    }
    let old_root = r#"awk '$5 == "/" { count++ } END { print count }' /proc/self/mountinfo"#;
    assert_eq!(run(old_root), Ok((0, "1\n".into())), "the root of the guest is still mounted");
}

#[test]
#[ignore = "needs root to make a mount namespace"]
fn an_isolated_command_runs_in_the_directory_asked_for_or_not_at_all() {
    assert_root();
    let mut run = Run::new(&["pwd"]);
    run.cwd = Some("/usr/bin".into());
    assert_eq!(run.clone().start(Start::Isolated), Ok((0, "/usr/bin\n".into())));
    // It is in a mount of the guest that the command does not share.
    let guest_only = tempfile::tempdir_in("/run").unwrap();
    run.cwd = Some(guest_only.path().to_str().unwrap().into());
    let (code, output) = run.start(Start::Isolated).unwrap();
    assert_eq!((code, output.contains("No such file")), (127, true), "{output}");
}

/// The same as for the other ways of starting a command, which do not need root.
#[test]
#[ignore = "needs root to make a mount namespace"]
fn an_isolated_command_starts_as_any_other() {
    assert_root();
    has_the_environment_asked_for(&[Start::Isolated]);
    inherits_no_descriptor_of_the_agent(&[Start::Isolated]);
    has_its_own_arguments(&[Start::Isolated]);
}

#[test]
fn the_command_has_the_environment_asked_for() {
    has_the_environment_asked_for(&UNPRIVILEGED_STARTS);
}

fn has_the_environment_asked_for(starts: &[Start]) {
    for &start in starts {
        let mut run = Run::new(&["sh", "-c", "echo \"$MARK $HOME $PATH\""]);
        run.env = [("MARK", "here"), ("HOME", "/elsewhere"), ("PATH", "/usr/bin:/bin")]
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .to_vec();
        let (code, output) = run.start(start).unwrap();
        assert_eq!((code, output.as_str()), (0, "here /elsewhere /usr/bin:/bin\n"), "{start:?}");
    }
}

/// The exec hook of the guest kernel runs a command here if it inherits a descriptor above standard error, so one that leaks into a session keeps everything in that session here.
#[test]
fn a_command_inherits_no_descriptor_of_the_agent() {
    inherits_no_descriptor_of_the_agent(&UNPRIVILEGED_STARTS);
}

fn inherits_no_descriptor_of_the_agent(starts: &[Start]) {
    // `dup` leaves out close-on-exec, and this process is the agent.
    let leaked = rustix::io::dup(std::io::stderr()).unwrap();
    assert!(!rustix::io::fcntl_getfd(&leaked).unwrap().contains(rustix::io::FdFlags::CLOEXEC));
    // `test` and `[` are part of the shell, which opens nothing for them.
    let script = format!("[ -e /proc/$$/fd/2 ] && [ ! -e /proc/$$/fd/{} ]", leaked.as_raw_fd());
    for &start in starts {
        let ran = Run::new(&["/bin/sh", "-c", &script]).start(start);
        assert_eq!(ran, Ok((0, String::new())), "{start:?}");
    }
}

/// The program that prepares a terminal has options of its own, which are not those of the command.
#[test]
fn arguments_of_a_command_do_not_reach_the_helper() {
    has_its_own_arguments(&UNPRIVILEGED_STARTS);
}

fn has_its_own_arguments(starts: &[Start]) {
    for &start in starts {
        let (code, output) = Run::new(&["echo", "--check-policy"]).start(start).unwrap();
        assert_eq!((code, output.as_str()), (0, "--check-policy\n"), "{start:?}");
    }
}

#[test]
fn a_running_command_receives_a_signal() {
    for (id, start) in (10..).zip(UNPRIVILEGED_STARTS) {
        assert_signals_reach_a_command(start, id);
    }
}

fn assert_signals_reach_a_command(start: Start, id: u8) {
    let dir = shared_dir();
    let ready = dir.path().join("ready");
    let script = r#"trap 'echo caught; exit 3' USR1; : > "$1"; while :; do sleep 0.1; done"#;
    let run = Run::new(&["sh", "-c", script, "sh", ready.to_str().unwrap()]).named(id);
    let running = run.in_background(start);
    wait_for(&ready);
    signal_running(id, SIGUSR1, false);
    assert_eq!(running.join().unwrap(), Ok((3, "caught\n".into())), "{start:?}");
}

#[test]
fn a_signal_to_all_reaches_what_the_command_started() {
    for (id, start) in (20..).zip(UNPRIVILEGED_STARTS) {
        assert_signals_reach_all_of_a_command(start, id);
    }
}

fn assert_signals_reach_all_of_a_command(start: Start, id: u8) {
    let dir = shared_dir();
    let ready = dir.path().join("ready");
    let script = r#"sleep 1000 & : > "$1"; wait"#;
    let run = Run::new(&["sh", "-c", script, "sh", ready.to_str().unwrap()]).named(id);
    let running = run.in_background(start);
    wait_for(&ready);
    // The end of its first process hangs up a terminal, which ends the rest by itself.
    if start != Start::Terminal {
        signal_running(id, SIGTERM, false);
        // The rest holds the output open, so the command is still there to be signalled.
        signal_running(id, SIGKILL, true);
    } else {
        signal_running(id, SIGTERM, true);
    }
    let (code, _) = running.join().unwrap().unwrap();
    // Two signals in a row may find the first process still ending from the earlier one.
    assert!([128 + 15, 128 + 9].contains(&code), "{start:?}: {code}");
}

#[test]
fn a_command_is_signalled_only_by_its_own_id_while_it_runs() {
    let signal = |id: u8, signal| {
        call(&GuestAgentReq::Signal { exec_id: GuestExecId([id; 16]), signal, all: false })
    };
    let is_refused = |response| matches!(response, GuestAgentResp::Error { .. });
    let dir = shared_dir();
    let ready = dir.path().join("ready");
    let script = r#": > "$1"; exec sleep 1000"#;
    let run = Run::new(&["sh", "-c", script, "sh", ready.to_str().unwrap()]).named(30);
    let running = run.in_background(Start::Exec);
    wait_for(&ready);

    for start in EVERY_START {
        let second = Run::new(&["echo", "ran"]).named(30).start(start).unwrap_err();
        assert!(second.contains("running already"), "{start:?}: {second}");
    }
    assert!(is_refused(signal(31, SIGTERM)), "no such command");
    assert!(is_refused(signal(30, 0)), "0 is not a signal");
    assert!(is_refused(signal(30, 65)), "65 is not a signal");
    signal_running(30, SIGTERM, false);
    assert_eq!(running.join().unwrap(), Ok((128 + 15, String::new())));

    assert!(is_refused(signal(30, SIGTERM)), "the command has ended");
    let again = Run::new(&["echo", "ran"]).named(30).start(Start::Exec);
    assert_eq!(again, Ok((0, "ran\n".into())), "the id is free again");
}
