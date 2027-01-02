#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! A command that a guest hands to the fleet is asked for with the user, limits and signal state it was started with, and never runs without them.
//!
//! The tests that need root are ignored by default; run them with `sudo` as the test runner.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::Duration;

use common::copy_program;
use fabric_guest_init::agent::{read_frame, write_frame};
use fabric_schema::exec::ProcessAttributes;
use fabric_schema::guest_rpc::{
    GuestExecId, GuestFleetReq, GuestFleetResp, PoolExecNodeResult, PoolNodeRefusal,
};
use rustix::process::{Pid, Signal, WaitOptions, kill_process, kill_process_group, waitpid};
use tempfile::TempDir;

/// The program a guest puts in the place of commands that run elsewhere, and a fleet that gives every request the same answer. Every user can reach both.
struct Fleet {
    dir: TempDir,
    requests: mpsc::Receiver<GuestFleetReq>,
}

impl Fleet {
    fn answering(answer: impl Fn(&GuestFleetReq) -> GuestFleetResp + Send + Sync + 'static) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let open = |path: &Path| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777)).unwrap();
        };
        open(dir.path());
        copy_program(Path::new(env!("CARGO_BIN_EXE_fabric-guest-init")), &dir.path().join("stub"));
        let listener = UnixListener::bind(dir.path().join("fleet.sock")).unwrap();
        open(&dir.path().join("stub"));
        open(&dir.path().join("fleet.sock"));
        let (seen, requests) = mpsc::channel();
        let answer = Arc::new(answer);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (seen, answer) = (seen.clone(), Arc::clone(&answer));
                std::thread::spawn(move || {
                    let request: GuestFleetReq = read_frame(&mut stream).unwrap();
                    seen.send(request.clone()).unwrap();
                    write_frame(&mut stream, &answer(&request)).unwrap();
                });
            }
        });
        Self { dir, requests }
    }

    fn stub(&self) -> PathBuf {
        self.dir.path().join("stub")
    }

    /// Run `launcher` with the stub and `args` after its own arguments.
    fn run(&self, launcher: &[&str], args: &[&str]) -> Output {
        let (program, before) = launcher.split_first().unwrap();
        Command::new(program)
            .args(before)
            .arg(self.stub())
            .arg("__stub-exec")
            .args(args)
            .env("FABRIC_STUB_EXEC_UNIX", self.dir.path().join("fleet.sock"))
            .env_remove("FABRIC_REMEXEC_DEPTH")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Run `launcher` with the stub under the name `tool`, and `args`.
    fn run_tool(&self, launcher: &[&str], tool: &str, args: &[&str]) -> Output {
        let link = self.dir.path().join(tool);
        std::os::unix::fs::symlink(self.stub(), &link).unwrap();
        let socket = self.dir.path().join("fleet.sock");
        let (program, before) = launcher.split_first().unwrap();
        let mut command = Command::new(program);
        command.args(before).arg(link);
        if tool == "fabric-offload" {
            command.arg("--unix").arg(&socket);
        }
        command
            .args(args)
            .env("FABRIC_STUB_EXEC_UNIX", socket)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Start `launcher` with the stub and `args`, as a job of its own.
    fn start(&self, launcher: &mut Command, args: &[&str]) -> Child {
        launcher
            .arg(self.stub())
            .arg("__stub-exec")
            .args(args)
            .env("FABRIC_STUB_EXEC_UNIX", self.dir.path().join("fleet.sock"))
            .env_remove("FABRIC_REMEXEC_DEPTH")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Every request so far, once the stub has ended.
    fn requests(self) -> Vec<GuestFleetReq> {
        self.requests.try_iter().collect()
    }
}

/// Starts the stub as it is.
const DIRECTLY: &[&str] = &["env"];

fn ran_elsewhere() -> GuestFleetResp {
    GuestFleetResp::ExecResult {
        executed_on_node: "peer".into(),
        exit_code: 5,
        stdout: b"elsewhere\n".to_vec(),
        stderr: Vec::new(),
    }
}

fn not_started() -> GuestFleetResp {
    GuestFleetResp::NotStarted { message: "nobody can".into() }
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}

/// The state that `request` asks for, which has to be one that carries it.
fn process_of(request: &GuestFleetReq) -> &ProcessAttributes {
    match request {
        GuestFleetReq::FleetExecProcess { process: Some(process), .. }
        | GuestFleetReq::FleetExecBinaryProcess { process: Some(process), .. }
        | GuestFleetReq::PoolExecProcess { process, .. }
        | GuestFleetReq::PipeExecProcess { process, .. } => process,
        other => panic!("no process state in {other:?}"),
    }
}

/// The arguments of the stub for each way of handing a command to the fleet: by name, and as a binary.
const EVERY_WAY: [&[&str]; 2] = [&["--depth1", "--", "id"], &["/bin/true", "true"]];

#[test]
fn a_command_is_asked_for_with_the_state_it_was_started_with() {
    let script = r#"umask 027; ulimit -Sn 64; trap "" USR1; exec "$@""#;
    for args in EVERY_WAY {
        let fleet = Fleet::answering(|_| ran_elsewhere());
        let output = fleet.run(&["sh", "-c", script, "sh"], args);
        assert_eq!((output.status.code(), stdout(&output)), (Some(5), "elsewhere\n"), "{args:?}");

        let requests = fleet.requests();
        let [request] = &requests[..] else { panic!("{args:?}: {requests:?}") };
        let process = process_of(request);
        assert_eq!(process.uid, rustix::process::geteuid().as_raw(), "{args:?}");
        assert_eq!(process.gid, rustix::process::getegid().as_raw(), "{args:?}");
        assert_eq!(process.umask, 0o027, "{args:?}");
        let files = process.rlimits.iter().find(|limit| limit.resource == 7).unwrap();
        assert_eq!(files.soft, 64, "{args:?}");
        // SIGUSR1 is ignored, and SIGPIPE only by the runtime of the stub.
        assert_eq!(process.signals.ignored & (1 << 9 | 1 << 12), 1 << 9, "{args:?}");
        process.validate().unwrap();
    }
}

#[test]
fn a_command_that_nobody_can_start_runs_here_if_it_may() {
    let fleet = Fleet::answering(|_| not_started());
    let script = "umask; echo depth $FABRIC_REMEXEC_DEPTH; grep SigBlk /proc/self/status; exit 4";
    let launcher = ["sh", "-c", r#"umask 031; exec "$@""#, "sh"];
    let output = fleet.run(&launcher, &["--depth1", "--", "sh", "-c", script]);
    assert_eq!((output.status.code(), stdout(&output)), (Some(4), "0031\ndepth 1\nSigBlk:\t0000000000000000\n"));
    assert_eq!(fleet.requests().len(), 1);
}

#[test]
fn a_command_that_may_have_run_does_not_run_again() {
    for args in EVERY_WAY {
        let fleet = Fleet::answering(|_| GuestFleetResp::Error { message: "lost".into() });
        let output = fleet.run(DIRECTLY, args);
        assert!(!output.status.success(), "{args:?}");
        assert_eq!(stdout(&output), "", "{args:?}");
        assert_eq!(fleet.requests().len(), 1, "{args:?}");
    }
}

/// Each tool that a user can start commands on the fleet with.
const EVERY_TOOL: [(&str, &[&str]); 3] = [
    ("fabric-offload", &["exec", "--peer", "ran", "--", "id"]),
    ("fabric-offload", &["pipe-exec", "id", "|", "cat"]),
    ("fabric-pool", &["exec", "--all", "--", "id"]),
];

fn ran_on(node: &str) -> PoolExecNodeResult {
    PoolExecNodeResult {
        node_name: node.into(),
        exit_code: 5,
        stdout: b"elsewhere\n".to_vec(),
        stderr: Vec::new(),
    }
}

/// A fleet where the node `ran` can apply process state and the node `refused` cannot. Only the first gets a request with state that names no node.
fn mixed_fleet(state_is_applied: bool) -> Fleet {
    Fleet::answering(move |request| match request {
        GuestFleetReq::PoolExecProcess { .. } => GuestFleetResp::PoolExecProcessResult {
            results: vec![ran_on("ran")],
            not_started: vec![PoolNodeRefusal { node_name: "refused".into(), message: "no".into() }],
        },
        GuestFleetReq::PoolExec { nodes, .. } => {
            GuestFleetResp::PoolExecResult { results: nodes.iter().map(|name| ran_on(name)).collect() }
        }
        GuestFleetReq::FleetExecProcess { .. } | GuestFleetReq::PipeExecProcess { .. }
            if !state_is_applied =>
        {
            not_started()
        }
        _ => ran_elsewhere(),
    })
}

#[test]
fn every_tool_asks_with_the_state_it_was_started_with() {
    for (tool, args) in EVERY_TOOL {
        let fleet = mixed_fleet(true);
        let output = fleet.run_tool(&["sh", "-c", r#"umask 027; exec "$@""#, "sh"], tool, args);
        assert_eq!(output.status.code(), Some(5), "{args:?}: {output:?}");
        assert!(stdout(&output).contains("elsewhere\n"), "{args:?}: {output:?}");
        let requests = fleet.requests();
        let process = process_of(&requests[0]);
        assert_eq!(process.uid, rustix::process::geteuid().as_raw(), "{args:?}");
        assert_eq!(process.umask, 0o027, "{args:?}");
    }
}

#[test]
#[ignore = "needs root to give it up"]
fn no_tool_replaces_a_user_by_root() {
    assert_root();
    for (tool, args) in EVERY_TOOL {
        let fleet = mixed_fleet(false);
        let output = fleet.run_tool(AS_USER, tool, args);
        assert!(!output.status.success(), "{args:?}");
        let requests = fleet.requests();
        let [request] = &requests[..] else { panic!("{args:?}: {requests:?}") };
        assert_eq!(process_of(request).uid, 1000, "{args:?}");
    }
}

#[test]
#[ignore = "needs every capability of root"]
fn root_reaches_hosts_without_process_state_with_every_tool() {
    assert_root();
    for (tool, args) in EVERY_TOOL {
        let fleet = mixed_fleet(false);
        let output = fleet.run_tool(DIRECTLY, tool, args);
        assert_eq!(output.status.code(), Some(5), "{args:?}: {output:?}");
        let requests = fleet.requests();
        let [first, second] = &requests[..] else { panic!("{args:?}: {requests:?}") };
        process_of(first);
        if let GuestFleetReq::PoolExec { nodes, .. } = second {
            assert_eq!(nodes, &["refused"], "the others have run it");
            assert!(stdout(&output).contains("[ran exit=5]"), "{output:?}");
            assert!(stdout(&output).contains("[refused exit=5]"), "{output:?}");
        }
    }
}

/// A fleet whose command returns `exit_code` once it has got `signals` signals. It does not run yet at the first attempt to signal it.
fn running_until(signals: usize, exit_code: i32) -> Fleet {
    let attempts = (Mutex::new(0), Condvar::new());
    Fleet::answering(move |request| {
        let (attempts, changed) = &attempts;
        let mut attempts = attempts.lock().unwrap();
        if matches!(request, GuestFleetReq::FleetSignal { .. }) {
            *attempts += 1;
            changed.notify_all();
            return match *attempts {
                1 => GuestFleetResp::Error { message: "not yet".into() },
                _ => GuestFleetResp::Ack,
            };
        }
        let running = |attempts: &mut usize| signals > 0 && *attempts <= signals;
        drop(changed.wait_while(attempts, running).unwrap());
        GuestFleetResp::ExecResult {
            executed_on_node: "peer".into(),
            exit_code,
            stdout: b"elsewhere\n".to_vec(),
            stderr: Vec::new(),
        }
    })
}

/// The id and process state that `request` starts a command with.
fn started(request: &GuestFleetReq) -> (GuestExecId, &ProcessAttributes) {
    match request {
        GuestFleetReq::FleetExecProcess { exec_id: Some(id), .. }
        | GuestFleetReq::FleetExecBinaryProcess { exec_id: Some(id), .. } => (*id, process_of(request)),
        other => panic!("no id in {other:?}"),
    }
}

fn signal(child: &Child, signal: Signal) {
    kill_process(Pid::from_child(child), signal).unwrap();
}

/// Starts the stub in a process group of its own, without input.
fn as_job() -> Command {
    let mut command = Command::new("env");
    command.process_group(0).stdin(Stdio::null());
    command
}

#[test]
fn a_command_elsewhere_gets_the_signals_of_the_stub() {
    for args in EVERY_WAY {
        let fleet = running_until(1, 3);
        let stub = fleet.start(&mut as_job(), args);
        let start = fleet.requests.recv().unwrap();
        let (id, process) = started(&start);
        assert_eq!(process.signals.blocked, 0, "{args:?}");
        signal(&stub, Signal::USR1);
        let output = stub.wait_with_output().unwrap();
        assert_eq!((output.status.code(), stdout(&output)), (Some(3), "elsewhere\n"), "{args:?}");
        let sent = GuestFleetReq::FleetSignal { exec_id: id, signal: 10, all: false };
        assert_eq!(fleet.requests(), [sent.clone(), sent], "{args:?}");
    }
}

#[test]
fn the_stub_ends_by_the_signal_that_ended_its_command() {
    for args in EVERY_WAY {
        let fleet = running_until(1, 128 + 15);
        let stub = fleet.start(&mut as_job(), args);
        fleet.requests.recv().unwrap();
        signal(&stub, Signal::TERM);
        let output = stub.wait_with_output().unwrap();
        assert_eq!((output.status.signal(), stdout(&output)), (Some(15), "elsewhere\n"), "{args:?}");

        // Without a signal it is an exit code like any other.
        let fleet = running_until(0, 128 + 15);
        let output = fleet.start(&mut as_job(), args).wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(128 + 15), "{args:?}");
    }
}

#[test]
fn a_signal_to_a_command_that_nobody_starts_acts_here() {
    let (signalled, wait) = mpsc::channel();
    let (signalled, wait) = (Mutex::new(signalled), Mutex::new(wait));
    let fleet = Fleet::answering(move |request| {
        if matches!(request, GuestFleetReq::FleetSignal { .. }) {
            signalled.lock().unwrap().send(()).unwrap();
            return GuestFleetResp::Error { message: "no such command".into() };
        }
        wait.lock().unwrap().recv().unwrap();
        not_started()
    });
    let stub = fleet.start(&mut as_job(), &["--depth1", "--", "echo", "ran"]);
    fleet.requests.recv().unwrap();
    signal(&stub, Signal::TERM);
    let output = stub.wait_with_output().unwrap();
    assert_eq!((output.status.signal(), stdout(&output)), (Some(15), ""));
}

#[test]
fn the_stub_stops_and_continues_with_its_command() {
    let fleet = running_until(2, 3);
    let stub = fleet.start(&mut as_job(), &["--depth1", "--", "id"]);
    fleet.requests.recv().unwrap();
    signal(&stub, Signal::TSTP);
    let (_, status) = waitpid(Some(Pid::from_child(&stub)), WaitOptions::UNTRACED).unwrap().unwrap();
    assert!(status.stopped(), "{status:?}");
    signal(&stub, Signal::CONT);
    assert_eq!(stub.wait_with_output().unwrap().status.code(), Some(3));
    let signals = fleet.requests().into_iter().map(|request| match request {
        GuestFleetReq::FleetSignal { signal, .. } => signal,
        other => panic!("{other:?}"),
    });
    // The first attempt fails, and the next one is made once the stub continues.
    assert_eq!(signals.collect::<Vec<_>>(), [20, 20, 18]);
}

/// A key of the terminal is meant for everything in the foreground.
#[test]
fn a_key_of_the_terminal_signals_the_whole_group_of_the_command() {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    let terminal = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&terminal).unwrap();
    unlockpt(&terminal).unwrap();
    let name = ptsname(&terminal, Vec::new()).unwrap();
    let input = rustix::fs::open(name, OFlags::RDWR | OFlags::NOCTTY, Mode::empty()).unwrap();

    let fleet = running_until(1, 3);
    let mut launcher = Command::new("setsid");
    launcher.arg("--ctty").stdin(input);
    let stub = fleet.start(&mut launcher, &["--depth1", "--", "id"]);
    let start = fleet.requests.recv().unwrap();
    std::fs::File::from(terminal.try_clone().unwrap()).write_all(b"\x03").unwrap();
    assert_eq!(stub.wait_with_output().unwrap().status.code(), Some(3));
    let sent = GuestFleetReq::FleetSignal { exec_id: started(&start).0, signal: 2, all: true };
    assert_eq!(fleet.requests(), [sent.clone(), sent]);
}

/// Runs the stub as a user, with groups of its own.
const AS_USER: &[&str] = &["setpriv", "--reuid=1000", "--regid=1001", "--groups=10,20"];

/// The arguments of the stub for a command that cannot run in this guest, for each way of handing it over.
const EVERY_WAY_ELSEWHERE: [&[&str]; 2] =
    [&["--depth1", "--peer", "peer", "--", "id"], &["/bin/true", "true"]];

fn assert_root() {
    assert!(rustix::process::geteuid().is_root(), "run this test as root");
}

#[test]
#[ignore = "needs root to give it up"]
fn a_user_is_never_replaced_by_root() {
    assert_root();
    for args in EVERY_WAY_ELSEWHERE {
        let fleet = Fleet::answering(|_| not_started());
        let output = fleet.run(AS_USER, args);
        assert!(!output.status.success(), "{args:?}");
        let requests = fleet.requests();
        let [request] = &requests[..] else { panic!("{args:?}: {requests:?}") };
        let process = process_of(request);
        assert_eq!((process.uid, process.gid), (1000, 1001), "{args:?}");
        assert_eq!(process.groups, [10, 20], "{args:?}");
    }
}

#[test]
#[ignore = "needs root to give it up"]
fn root_without_a_capability_is_never_replaced_by_root_with_it() {
    assert_root();
    for args in EVERY_WAY_ELSEWHERE {
        let fleet = Fleet::answering(|_| not_started());
        let output = fleet.run(&["setpriv", "--bounding-set=-sys_admin"], args);
        assert!(!output.status.success(), "{args:?}");
        let requests = fleet.requests();
        let [request] = &requests[..] else { panic!("{args:?}: {requests:?}") };
        assert_ne!(process_of(request).dropped_caps.bounding & 1 << 21, 0, "{args:?}");
    }
}

/// A host that runs the command outside a microVM has always done so as itself, and root has nothing to lose by it.
#[test]
#[ignore = "needs every capability of root"]
fn root_still_reaches_a_host_without_process_state() {
    assert_root();
    for args in EVERY_WAY_ELSEWHERE {
        let fleet = Fleet::answering(|request| match request {
            GuestFleetReq::FleetExec { .. } | GuestFleetReq::FleetExecBinary { .. } => {
                ran_elsewhere()
            }
            _ => not_started(),
        });
        let output = fleet.run(DIRECTLY, args);
        assert_eq!((output.status.code(), stdout(&output)), (Some(5), "elsewhere\n"), "{args:?}");
        let requests = fleet.requests();
        assert_eq!(requests.len(), 2, "{args:?}: {requests:?}");
        process_of(&requests[0]);
    }
}

/// Runs `script` in a shell with the preload library, in a guest whose controller gives every command that asks the answer `decision`. The guest is this system with a `/run` of its own.
fn run_hooked(fleet: &Fleet, decision: &'static str, env: &[(&str, &str)], script: &str) -> Output {
    let run = fleet.dir.path().join("run");
    let seams = run.join("fabric");
    std::fs::create_dir_all(&seams).unwrap();
    copy_program(&fleet.stub(), &seams.join("stub-exec"));
    let controller = UnixListener::bind(seams.join("remexec.sock")).unwrap();
    std::thread::spawn(move || {
        for stream in controller.incoming() {
            let mut stream = stream.unwrap();
            let mut question = String::new();
            BufReader::new(&stream).read_line(&mut question).unwrap();
            stream.write_all(decision.as_bytes()).unwrap();
        }
    });
    // Cargo builds no library for a test, only the programs of its own package, and puts both in one directory.
    let library = Path::new(env!("CARGO_BIN_EXE_fabric-guest-init"))
        .with_file_name("libfabric_remexec_preload.so");
    assert!(library.is_file(), "run `cargo build -p fabric-remexec-preload` for {}", library.display());
    Command::new("unshare")
        .args(["--mount", "sh", "-c"])
        .arg(r#"mount --bind "$1" /run && exec env LD_PRELOAD="$2" sh -c "$3""#)
        .arg("sh")
        .args([&run, &library])
        .arg(script)
        .env("FABRIC_STUB_EXEC_UNIX", fleet.dir.path().join("fleet.sock"))
        .env_remove("FABRIC_REMEXEC_DEPTH")
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Prints what the commands of a hooked shell can see, and is itself one that the hook handles.
const SHOW_DEPTH: &str = "printenv FABRIC_REMEXEC_DEPTH; exit $?";

#[test]
#[ignore = "needs root to give the preload library a /run"]
fn the_preload_library_offloads_the_commands_that_the_controller_chooses() {
    assert_root();
    let fleet = Fleet::answering(|_| ran_elsewhere());
    let output = run_hooked(&fleet, "OFFLOAD\n", &[], SHOW_DEPTH);
    assert_eq!((output.status.code(), stdout(&output)), (Some(5), "elsewhere\n"), "{output:?}");
    let requests = fleet.requests();
    let [GuestFleetReq::FleetExecProcess { argv, process: Some(_), .. }] = &requests[..] else {
        panic!("{requests:?}")
    };
    let [program, name] = &argv[..] else { panic!("{argv:?}") };
    assert!(program.ends_with("/printenv"), "{argv:?}");
    assert_eq!(name, "FABRIC_REMEXEC_DEPTH");

    let fleet = Fleet::answering(|_| ran_elsewhere());
    let output = run_hooked(&fleet, "LOCAL\n", &[], SHOW_DEPTH);
    assert_eq!((output.status.code(), stdout(&output)), (Some(0), "1\n"), "{output:?}");
    assert_eq!(fleet.requests().len(), 0);
}

#[test]
#[ignore = "needs root to give the preload library a /run"]
fn the_preload_library_sends_native_gpu_commands_to_a_gpu_host() {
    assert_root();
    let fleet = Fleet::answering(|_| ran_elsewhere());
    let output = run_hooked(&fleet, "LOCAL\n", &[("FABRIC_GPU_NATIVE", "1")], SHOW_DEPTH);
    assert_eq!((output.status.code(), stdout(&output)), (Some(5), "elsewhere\n"), "{output:?}");
    let requests = fleet.requests();
    let [GuestFleetReq::FleetExecGpu { backend, .. }] = &requests[..] else {
        panic!("{requests:?}")
    };
    assert_eq!(backend, "cuda");
}

/// Start `script`, which needs a GPU, in a guest that gets one. Returns the command and the end of its connection that the host has. The host takes the GPU back when the connection closes.
fn start_with_gpu(script: &str) -> (Child, UnixStream) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("fleet.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let stub = Command::new(env!("CARGO_BIN_EXE_fabric-guest-init"))
        .args(["__stub-exec", "--gpu-native", "cuda", "--depth1", "--", "bash", "-c", script])
        .env("FABRIC_STUB_EXEC_UNIX", &socket)
        .env_remove("FABRIC_REMEXEC_DEPTH")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut host, _) = listener.accept().unwrap();
    let request: GuestFleetReq = read_frame(&mut host).unwrap();
    assert!(matches!(&request, GuestFleetReq::FleetExecGpu { backend, .. } if backend == "cuda"), "{request:?}");
    write_frame(&mut host, &GuestFleetResp::DeviceAttached).unwrap();
    (stub, host)
}

/// The process that holds the connection for the command lets go of it soon after the command has ended, so this waits for longer than that takes.
fn assert_stays_open(host: &mut UnixStream) {
    host.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let open = host.read(&mut [0]).expect_err("the connection was closed");
    assert_eq!(open.kind(), std::io::ErrorKind::WouldBlock);
    host.set_read_timeout(None).unwrap();
}

#[test]
fn a_gpu_stays_until_what_its_command_started_has_ended() {
    // It uses every descriptor that a script can name with one digit.
    let (mut stub, mut host) = start_with_gpu(
        "echo depth $FABRIC_REMEXEC_DEPTH; for fd in {3..9}; do eval \"exec $fd<&0\"; done; cat <&3 >/dev/null & exit 4",
    );
    let input = stub.stdin.take();
    let output = stub.wait_with_output().unwrap();
    assert_eq!((output.status.code(), stdout(&output)), (Some(4), "depth 1\n"));

    assert_stays_open(&mut host);
    drop(input);
    assert_eq!(host.read(&mut [0]).unwrap(), 0);
}

#[test]
fn a_command_that_closes_what_it_inherits_keeps_its_gpu() {
    let (mut stub, mut host) = start_with_gpu(
        r#"read -r children < /proc/$$/task/$$/children; echo "children: $children"
           for fd in /proc/$$/fd/*; do fd=${fd##*/}; if [ $fd -gt 2 ]; then eval "exec $fd>&-"; fi; done
           trap got=1 INT; echo closed; until [ $got ]; do sleep 0.01; done; echo signalled; read _; exit 4"#,
    );
    let input = stub.stdin.take();
    let mut output = BufReader::new(stub.stdout.take().unwrap()).lines();
    // The command finds no child that it did not start. It looks before it starts one, because the shell then waits for all.
    assert_eq!(output.next().unwrap().unwrap(), "children: ");
    assert_eq!(output.next().unwrap().unwrap(), "closed");
    // As a key of the terminal does it.
    kill_process_group(Pid::from_child(&stub), Signal::INT).unwrap();
    assert_eq!(output.next().unwrap().unwrap(), "signalled");
    assert_stays_open(&mut host);
    drop(input);
    assert_eq!(stub.wait().unwrap().code(), Some(4));
    assert_eq!(host.read(&mut [0]).unwrap(), 0);
}

/// The command that comes back is marked, or the hook would hand it to the fleet for ever.
#[test]
#[ignore = "needs root to give the preload library a /run"]
fn a_command_of_the_preload_library_that_nobody_can_start_runs_here_once() {
    assert_root();
    let fleet = Fleet::answering(|_| not_started());
    let output = run_hooked(&fleet, "OFFLOAD\n", &[], SHOW_DEPTH);
    assert_eq!((output.status.code(), stdout(&output)), (Some(0), "1\n"), "{output:?}");
    assert_eq!(fleet.requests().len(), 1);
}

#[test]
#[ignore = "needs root to give the preload library a /run"]
fn a_command_of_the_preload_library_runs_here_without_a_host() {
    assert_root();
    let fleet = Fleet::answering(|_| ran_elsewhere());
    std::fs::remove_file(fleet.dir.path().join("fleet.sock")).unwrap();
    let output = run_hooked(&fleet, "OFFLOAD\n", &[], SHOW_DEPTH);
    assert_eq!((output.status.code(), stdout(&output)), (Some(0), "1\n"), "{output:?}");
}
