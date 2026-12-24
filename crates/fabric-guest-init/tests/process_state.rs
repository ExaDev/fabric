#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! A command started by the guest agent has the identity, limits and signal state its request asks for, as the kernel reports them for the command itself, and can be signalled while it runs.
//!
//! Every way of starting a command is covered. The tests that need root to give it up are ignored by default; run them with `sudo` as the test runner.

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::thread::JoinHandle;
use std::time::Duration;

use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
use fabric_guest_init::devtrap::DEVTRAP_SOCK_PATH;
use fabric_guest_init::seams::FABRIC_STUB_EXEC_PATH;
use fabric_linux_ffi::seccomp::run_devtrap_supervisor;
use fabric_schema::exec::{DroppedCapabilities, ProcessAttributes, ResourceLimit, SignalState};
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, GuestExecId, ShellFrame};
use rustix::thread::{
    CapabilitySet, capabilities, configure_capability_in_ambient_set, set_capabilities,
};

const SIGUSR1: u32 = 10;
const SIGTERM: u32 = 15;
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

    /// Exit code and output of the command, or why the agent did not start it.
    fn start(self, start: Start) -> Result<(i32, String), String> {
        let Self { argv, env, exec_id, process, cwd, root, own_pids } = self;
        let cwd = cwd.or(Some("/".to_string()));
        let in_surroundings = |request| {
            let request = match &root {
                Some(root) => GuestAgentReq::InRoot {
                    root: root.to_str().unwrap().into(),
                    request: Box::new(request),
                },
                None => request,
            };
            if own_pids {
                GuestAgentReq::InPidNamespace { request: Box::new(request) }
            } else {
                request
            }
        };
        let mut agent = connect();
        if matches!(start, Start::Exec | Start::Isolated) {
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
            write_frame(&mut agent, &in_surroundings(request)).unwrap();
            return match read_frame(&mut agent).unwrap() {
                GuestAgentResp::ExecResult { exit_code, stdout, stderr } => {
                    Ok((exit_code, String::from_utf8([stdout, stderr].concat()).unwrap()))
                }
                GuestAgentResp::Error { message } => Err(message),
                other => panic!("unexpected response {other:?}"),
            };
        }
        let request = GuestAgentReq::ShellStartProcess {
            argv,
            cwd,
            tty: Some(start == Start::Terminal),
            rows: None,
            cols: None,
            env,
            exec_id,
            process,
        };
        write_frame(&mut agent, &in_surroundings(request)).unwrap();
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
        std::fs::copy(file, target).unwrap();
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

/// Whether a process of the machine has `word` among its arguments.
fn is_running(word: &str) -> bool {
    std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
        // A process may end in the meantime.
        let arguments = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
        arguments.split(|&byte| byte == 0).any(|argument| argument == word.as_bytes())
    })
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
    for request in [
        in_root(GuestAgentReq::Ping),
        in_root(in_root(GuestAgentReq::Ping)),
        in_pids(GuestAgentReq::Ping),
        in_pids(in_pids(GuestAgentReq::Ping)),
        in_pids(in_root(GuestAgentReq::Ping)),
    ] {
        let answer = call(&request);
        assert!(matches!(answer, GuestAgentResp::Error { .. }), "{request:?}: {answer:?}");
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
    std::thread::spawn(move || run_devtrap_supervisor(supervisor, |_, _| {}));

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

#[test]
fn the_command_has_the_environment_asked_for() {
    for start in EVERY_START {
        let mut run = Run::new(&["sh", "-c", "echo \"$MARK $HOME $PATH\""]);
        run.env = [("MARK", "here"), ("HOME", "/elsewhere"), ("PATH", "/usr/bin:/bin")]
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .to_vec();
        let (code, output) = run.start(start).unwrap();
        assert_eq!((code, output.as_str()), (0, "here /elsewhere /usr/bin:/bin\n"), "{start:?}");
    }
}

/// The program that prepares a terminal has options of its own, which are not those of the command.
#[test]
fn arguments_of_a_command_do_not_reach_the_helper() {
    for start in EVERY_START {
        let (code, output) = Run::new(&["echo", "--check-policy"]).start(start).unwrap();
        assert_eq!((code, output.as_str()), (0, "--check-policy\n"), "{start:?}");
    }
}

#[test]
fn a_running_command_receives_a_signal() {
    for (id, start) in (10..).zip(EVERY_START) {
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
    for (id, start) in (20..).zip(EVERY_START) {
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
