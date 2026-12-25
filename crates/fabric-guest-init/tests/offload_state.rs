#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! A command that a guest hands to the fleet is asked for with the user, limits and signal state it was started with, and never runs without them.
//!
//! The tests that need root are ignored by default; run them with `sudo` as the test runner.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;

use common::copy_program;
use fabric_guest_init::agent::{read_frame, write_frame};
use fabric_schema::exec::ProcessAttributes;
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use tempfile::TempDir;

/// The program a guest puts in the place of commands that run elsewhere, and a fleet that gives every request the same answer. Every user can reach both.
struct Fleet {
    dir: TempDir,
    requests: mpsc::Receiver<GuestFleetReq>,
}

impl Fleet {
    fn answering(answer: impl Fn(&GuestFleetReq) -> GuestFleetResp + Send + 'static) -> Self {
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
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let request = read_frame(&mut stream).unwrap();
                let answer = answer(&request);
                seen.send(request).unwrap();
                write_frame(&mut stream, &answer).unwrap();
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
        | GuestFleetReq::FleetExecBinaryProcess { process: Some(process), .. } => process,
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
    let script = "umask; echo depth $FABRIC_REMEXEC_DEPTH; exit 4";
    let launcher = ["sh", "-c", r#"umask 031; exec "$@""#, "sh"];
    let output = fleet.run(&launcher, &["--depth1", "--", "sh", "-c", script]);
    assert_eq!((output.status.code(), stdout(&output)), (Some(4), "0031\ndepth 1\n"));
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
    let [GuestFleetReq::FleetExec { require_gpu: Some(backend), .. }] = &requests[..] else {
        panic!("{requests:?}")
    };
    assert_eq!(backend, "cuda");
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
