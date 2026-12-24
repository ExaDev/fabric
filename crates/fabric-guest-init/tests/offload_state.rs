#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! A command that a guest hands to the fleet is asked for with the user, limits and signal state it was started with, and never runs without them.
//!
//! The tests that need root are ignored by default; run them with `sudo` as the test runner.

mod common;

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
