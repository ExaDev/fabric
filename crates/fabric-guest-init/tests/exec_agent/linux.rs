use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use fabric_guest_init::agent::{read_frame, write_frame};
use fabric_guest_init::exec_agent::{ExecAgentConfig, serve};
use fabric_guest_init::remexec_ctl::Controller;
use fabric_linux_ffi::descriptors::start_with_standard_streams_only;
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use fabric_stub_exec::{
    DroppedCaps, FRAME_HEADER_LEN, PeerCred, StdFdKind, StdFdStat, StubHandoffRequest,
    decode_handoff_reply, encode_handoff, frame, frame_payload_len,
};
use rustix::process::{getgid, getgroups, getuid};
use tempfile::TempDir;

/// Exit code of [`stand_in`] when the command runs here.
const RAN_HERE: i32 = 99;

/// Setting of [`stand_in`]: the socket of the agent.
pub const AGENT: &str = "TEST_AGENT";

pub const TESTS: [(&str, fn()); 5] = [
    ("a_command_goes_to_a_peer_as_it_was_started_and_its_output_comes_back", a_command_goes_to_a_peer_as_it_was_started_and_its_output_comes_back),
    ("a_command_that_may_have_run_elsewhere_does_not_run_here", a_command_that_may_have_run_elsewhere_does_not_run_here),
    ("a_command_that_did_not_start_elsewhere_runs_here", a_command_that_did_not_start_elsewhere_runs_here),
    ("a_command_that_depends_on_its_guest_is_not_offered_to_a_peer", a_command_that_depends_on_its_guest_is_not_offered_to_a_peer),
    ("a_command_ends_with_its_caller", a_command_ends_with_its_caller),
];

/// The process that the exec hook starts in the place of a command. It exits with the code that the agent gives it, or with [`RAN_HERE`].
pub fn stand_in() -> ! {
    let setting = |name: &str| std::env::var(name).unwrap();
    let program = File::open(setting("TEST_PROGRAM")).unwrap();
    let kind = |fd: i32| {
        let about = fs::metadata(format!("/proc/self/fd/{fd}")).unwrap().file_type();
        if about.is_file() {
            StdFdKind::RegularFile { content_blake3: None }
        } else if about.is_fifo() {
            StdFdKind::Pipe
        } else if about.is_char_device() && std::env::var_os("TEST_TERMINAL").is_some() {
            StdFdKind::Tty { rows: 24, cols: 80 }
        } else {
            StdFdKind::DevNull
        }
    };
    let env = std::env::vars().filter(|(name, _)| !name.starts_with("TEST_"));
    let request = StubHandoffRequest {
        peer_cred: PeerCred {
            pid: std::process::id(),
            uid: getuid().as_raw(),
            gid: getgid().as_raw(),
        },
        execfd: program.as_raw_fd(),
        fd_cloexec_verified: true,
        argv: setting("TEST_ARGV").split(' ').map(String::from).collect(),
        env: env.collect(),
        cwd: std::env::current_dir().unwrap().to_str().unwrap().into(),
        umask: 0o027,
        sigprocmask: 0,
        dropped_caps: DroppedCaps { bounding: 0, inheritable: 0, ambient: 0 },
        tcgetpgrp: -1,
        groups: getgroups().unwrap().iter().map(|group| group.as_raw()).collect(),
        std_fds: (0..3).map(|fd| StdFdStat { fd, mode: 0, kind: kind(fd), o_append: false }).collect(),
        traceparent: None,
        tracestate: None,
        baggage: Vec::new(),
        binary_blake3: vec![0; 32],
        ignored_signals: 0,
        rlimits: Vec::new(),
        page_size: 4096,
        securebits: 0,
    };
    let mut agent = UnixStream::connect(setting(AGENT)).unwrap();
    agent.write_all(&frame(&encode_handoff(&request).unwrap()).unwrap()).unwrap();
    let mut header = [0; FRAME_HEADER_LEN];
    agent.read_exact(&mut header).unwrap();
    let mut reply = vec![0; frame_payload_len(header).unwrap()];
    agent.read_exact(&mut reply).unwrap();
    let reply = decode_handoff_reply(&reply).unwrap();
    if let Some(reason) = &reply.reason {
        eprintln!("{reason}");
    }
    std::process::exit(if reply.accepted_remote { reply.exit_code } else { RAN_HERE });
}

/// An agent in a guest whose workspace is a directory of this system, and a host that gives each request the answer of a test, or hangs up without one.
struct Guest {
    dir: TempDir,
    requests: mpsc::Receiver<GuestFleetReq>,
}

impl Guest {
    fn new(answer: impl Fn(&GuestFleetReq) -> Option<GuestFleetResp> + Send + Sync + 'static) -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("workspace")).unwrap();
        let host = UnixListener::bind(dir.path().join("fleet.sock")).unwrap();
        let (seen, requests) = mpsc::channel();
        let answer = Arc::new(answer);
        std::thread::spawn(move || {
            for stream in host.incoming() {
                let mut stream = stream.unwrap();
                let (seen, answer) = (seen.clone(), Arc::clone(&answer));
                std::thread::spawn(move || {
                    let request: GuestFleetReq = read_frame(&mut stream).unwrap();
                    seen.send(request.clone()).unwrap();
                    let answer = answer(&request);
                    if let Some(answer) = answer {
                        // A caller that was killed does not wait for it.
                        let _ = write_frame(&mut stream, &answer);
                    }
                });
            }
        });
        let agent = UnixListener::bind(dir.path().join("agent.sock")).unwrap();
        let config = ExecAgentConfig {
            fleet: Some(dir.path().join("fleet.sock").to_str().unwrap().into()),
            workspace: dir.path().join("workspace"),
            require_hook: false,
        };
        std::thread::spawn(move || serve(agent, Arc::new(Controller::default()), config).unwrap());
        Self { dir, requests }
    }

    fn answering(answer: GuestFleetResp) -> Self {
        Self::new(move |_| Some(answer.clone()))
    }

    fn workspace(&self) -> PathBuf {
        self.dir.path().join("workspace")
    }

    /// A caller that hands over `program` under the name and with the arguments in `argv`, and wants it to go to a peer.
    fn hand_over(&self, program: &Path, argv: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .current_dir(self.workspace())
            .env(AGENT, self.dir.path().join("agent.sock"))
            .env("TEST_PROGRAM", program)
            .env("TEST_ARGV", argv)
            .env("FABRIC_REMEXEC_FORCE_OFFLOAD", "1")
            .env_remove("FABRIC_REMEXEC_DEPTH")
            .stdin(Stdio::null());
        // The agent refuses a command that inherits another descriptor, and the program that runs the tests can pass some of its own to them.
        start_with_standard_streams_only(&mut command);
        command
    }

    fn requests(&self) -> Vec<GuestFleetReq> {
        self.requests.try_iter().collect()
    }
}

fn elsewhere() -> GuestFleetResp {
    GuestFleetResp::ExecResult {
        executed_on_node: "peer".into(),
        exit_code: 5,
        stdout: b"out\n".to_vec(),
        stderr: b"err\n".to_vec(),
    }
}

fn refused(message: &str) -> GuestFleetResp {
    GuestFleetResp::NotStarted { message: message.into() }
}

/// A program that is a file with one name, unlike the applets of some systems.
fn cat() -> PathBuf {
    let found = ["/usr/bin/cat", "/bin/cat"].into_iter().map(Path::new).find(|path| path.is_file());
    found.unwrap().canonicalize().unwrap()
}

/// Exit code and standard error of `command`.
fn run(command: &mut Command) -> (Option<i32>, String) {
    let output = command.output().unwrap();
    (output.status.code(), String::from_utf8(output.stderr).unwrap())
}

fn a_command_goes_to_a_peer_as_it_was_started_and_its_output_comes_back() {
    let guest = Guest::answering(elsewhere());
    let inner = guest.workspace().join("inner");
    fs::create_dir(&inner).unwrap();
    let path = guest.dir.path().join("files");
    fs::write(&path, "read already, and the rest").unwrap();
    let mut input = File::open(&path).unwrap();
    input.seek(SeekFrom::Start(14)).unwrap();
    let written = guest.dir.path().join("written");
    let mut output = File::create(&written).unwrap();
    output.write_all(b"before\n").unwrap();

    let status = guest
        .hand_over(&cat(), &format!("{} -u", cat().display()))
        .current_dir(&inner)
        .env("VARIABLE", "value")
        .stdin(input.try_clone().unwrap())
        .stdout(output.try_clone().unwrap())
        .stderr(output.try_clone().unwrap())
        .status()
        .unwrap();
    output.write_all(b"after\n").unwrap();

    assert_eq!(status.code(), Some(5));
    let written = fs::read_to_string(written).unwrap();
    assert!(written.starts_with("before\n") && written.ends_with("out\nerr\nafter\n"), "{written}");
    assert_eq!(input.stream_position().unwrap(), 26, "the command read its input");
    let requests = guest.requests();
    let [GuestFleetReq::FleetExecInWorkspace { argv, env, cwd, stdin, process, .. }] = &requests[..] else {
        panic!("{requests:?}")
    };
    assert_eq!(argv, &[cat().to_str().unwrap(), "-u"]);
    assert_eq!(cwd, inner.canonicalize().unwrap().to_str().unwrap());
    assert!(env.contains(&("VARIABLE".into(), "value".into())), "{env:?}");
    assert_eq!(stdin, b"and the rest");
    assert_eq!((process.uid, process.gid), (getuid().as_raw(), getgid().as_raw()));
    assert_eq!(process.umask, 0o027);
}

/// Whether the command ran is unknown, so it must not run again.
fn a_command_that_may_have_run_elsewhere_does_not_run_here() {
    for (answer, why) in [
        (None, "no answer from the host"),
        (Some(GuestFleetResp::Error { message: "it broke".into() }), "it broke"),
        (Some(GuestFleetResp::Ack), "the host answered"),
    ] {
        let guest = Guest::new(move |_| answer.clone());
        let (code, stderr) = run(&mut guest.hand_over(&cat(), "cat"));
        assert_eq!(code, Some(126), "{why}: {stderr}");
        assert!(stderr.contains(why), "{stderr}");
        assert_eq!(guest.requests().len(), 1);
    }
}

fn a_command_that_did_not_start_elsewhere_runs_here() {
    let undecodable = GuestFleetResp::Error { message: "decode GuestFleetReq: unknown variant 29".into() };
    for answer in [refused("no peer"), undecodable] {
        let guest = Guest::answering(answer);
        let path = guest.dir.path().join("input");
        fs::write(&path, "input").unwrap();
        let mut input = File::open(&path).unwrap();
        let (code, stderr) =
            run(guest.hand_over(&cat(), "cat").stdin(input.try_clone().unwrap()));
        assert_eq!(code, Some(RAN_HERE), "{stderr}");
        assert_eq!(input.stream_position().unwrap(), 0, "the command here has nothing left to read");
        assert_eq!(guest.requests().len(), 1);
    }

    let guest = Guest::answering(elsewhere());
    fs::remove_file(guest.dir.path().join("fleet.sock")).unwrap();
    let (code, stderr) = run(&mut guest.hand_over(&cat(), "cat"));
    assert_eq!(code, Some(RAN_HERE), "{stderr}");
}

fn a_command_that_depends_on_its_guest_is_not_offered_to_a_peer() {
    let guest = Guest::answering(elsewhere());
    let other = guest.workspace().join("cat");
    fs::write(&other, "#!/bin/true\n").unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
    let mount = guest.workspace().join("mount");
    fs::copy(cat(), &mount).unwrap();
    let system = std::env::var("PATH").unwrap();
    let shadowed = format!("{}:{system}", guest.workspace().display());

    type Change<'a> = &'a dyn Fn(&mut Command);
    let cases: [(&Path, &str, &str, Change<'_>); 7] = [
        (&cat(), "cat", "another command that was placed", &|c| {
            c.env("FABRIC_REMEXEC_DEPTH", "1");
        }),
        (&cat(), "cat", "outside the workspace", &|c| {
            c.current_dir("/");
        }),
        (&mount, "./mount", "acts on this guest", &|_| {}),
        (&cat(), "cat", "does not lead to its program", &|c| {
            c.env("PATH", &shadowed);
        }),
        (&cat(), "dog", "does not lead to its program", &|_| {}),
        (&cat(), "cat", "not a file", &|c| {
            c.stdin(Stdio::piped());
        }),
        (&cat(), "cat", "may read the terminal", &|c| {
            c.env("TEST_TERMINAL", "1").env_remove("FABRIC_REMEXEC_FORCE_OFFLOAD");
        }),
    ];
    for (program, argv, why, change) in cases {
        let mut command = guest.hand_over(program, argv);
        change(&mut command);
        let (code, stderr) = run(&mut command);
        assert_eq!(code, Some(RAN_HERE), "{why}: {stderr}");
        assert!(stderr.contains(why), "{why}: {stderr}");
    }
    let (code, stderr) =
        run(guest.hand_over(&cat(), "cat").env_remove("FABRIC_REMEXEC_FORCE_OFFLOAD"));
    assert_eq!(code, Some(RAN_HERE), "{stderr}");
    assert!(stderr.contains("room for it"), "{stderr}");
    assert!(guest.requests().is_empty());
}

fn a_command_ends_with_its_caller() {
    let (killed, wait_for_kill) = mpsc::sync_channel::<()>(1);
    let wait_for_kill = std::sync::Mutex::new(wait_for_kill);
    let attempts = std::sync::atomic::AtomicU32::new(0);
    let guest = Guest::new(move |request| match request {
        // The first signal comes before the command runs.
        GuestFleetReq::FleetSignal { .. }
            if attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 =>
        {
            Some(GuestFleetResp::Error { message: "no such command".into() })
        }
        GuestFleetReq::FleetSignal { .. } => {
            killed.send(()).unwrap();
            Some(GuestFleetResp::Ack)
        }
        _ => {
            wait_for_kill.lock().unwrap().recv().unwrap();
            Some(elsewhere())
        }
    });
    let mut caller = guest.hand_over(&cat(), "cat").stdout(Stdio::null()).spawn().unwrap();
    let next = || guest.requests.recv_timeout(Duration::from_secs(60)).unwrap();
    let GuestFleetReq::FleetExecInWorkspace { exec_id: id, .. } = next() else {
        panic!("the command comes first")
    };
    caller.kill().unwrap();
    caller.wait().unwrap();
    for _ in 0..2 {
        let request = next();
        assert!(
            matches!(request, GuestFleetReq::FleetSignal { exec_id, signal: 9, all: true } if exec_id == id),
            "{request:?}"
        );
    }
}
