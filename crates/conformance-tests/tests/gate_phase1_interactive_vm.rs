#![cfg(unix)]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Phase 1 gate tests: guest `AF_VSOCK` RPC protocol round-trips, `serve_guest_agent_stream`
//! (`Ping`, `Exec`, `ShellStart`, `TcpDial`, `Shutdown`), pure-Rust `cpio newc` initrd builder,
//! and live `core.kvm` / `core.vz` interactive VM verification (`#[ignore]`).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
use fabric_node::bundle::build_guest_initrd_cpio;
use fabric_node::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, VmCommand, VmTerminal,
    open_daemon_vm_shell, read_cbor_frame, send_daemon_request, write_cbor_frame,
};
use fabric_schema::exec::{DroppedCapabilities, ProcessAttributes, ResourceLimit};
use fabric_schema::guest_rpc::{
    GuestAgentReq, GuestAgentResp, GuestExecId, GuestFleetReq, GuestFleetResp,
    GuestPeerSummary, ShellFrame,
};

/// The ways that the daemon starts a command in a guest for a client.
#[derive(Debug, Clone, Copy)]
enum Start {
    Exec,
    ShellOnPipes,
    ShellOnTerminal,
}

const EVERY_START: [Start; 3] = [Start::Exec, Start::ShellOnPipes, Start::ShellOnTerminal];

/// Run `command` in the guest as `start` says, and return its exit code and its output, with `\n` for every line end.
async fn run_in_guest(sock: &Path, vm_id_hex: &str, start: Start, command: VmCommand) -> (i32, String) {
    let tty = match start {
        Start::Exec => {
            let VmCommand { argv, cwd, env, exec_id, process, root, pid_namespace, join_pid_namespace } =
                command;
            let request = DaemonControlReq::VmExec {
                vm_id_hex: vm_id_hex.to_string(),
                argv,
                cwd,
                env,
                stdin: Vec::new(),
                exec_id,
                process,
                root,
                pid_namespace: pid_namespace.then_some(true),
                join_pid_namespace,
            };
            return match send_daemon_request(sock, &request).await.unwrap() {
                DaemonControlResp::GuestExec { exit_code, stdout, .. } => {
                    (exit_code, String::from_utf8_lossy(&stdout).into_owned())
                }
                other => panic!("unexpected exec resp: {other:?}"),
            };
        }
        Start::ShellOnPipes => false,
        Start::ShellOnTerminal => true,
    };
    let terminal = VmTerminal { tty: Some(tty), rows: tty.then_some(24), cols: tty.then_some(80) };
    let stream = open_daemon_vm_shell(sock, vm_id_hex, command, terminal)
        .await
        .expect("open_daemon_vm_shell");
    let (mut reader, mut writer) = stream.into_split();
    write_cbor_frame(&mut writer, &ShellFrame::Eof).await.unwrap();
    let mut output = Vec::new();
    let code = loop {
        match read_cbor_frame::<_, ShellFrame>(&mut reader).await.unwrap() {
            ShellFrame::Stdout(data) => output.extend_from_slice(&data),
            ShellFrame::Exit(code) => break code,
            ShellFrame::Stderr(_) | ShellFrame::Stdin(_) | ShellFrame::Eof | ShellFrame::Resize { .. } => {}
        }
    };
    (code, String::from_utf8_lossy(&output).replace("\r\n", "\n"))
}

/// Run in a directory that holds `marker`, with the busybox of the guest and no other program. Writes what its surroundings are, and starts a child that leaves the session of the command; `$0` is the number of seconds that the child sleeps, which names it.
const SURROUNDINGS_SCRIPT: &str = r#"
/bin/busybox cat marker
echo "pid $$"
if [ -d /workspace ]; then echo outside-visible; else echo outside-hidden; fi
/bin/busybox setsid /bin/busybox sh -c ': > ready; exec /bin/busybox sleep "$0"' "$0" < /dev/null > /dev/null 2>&1 &
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -e ready ] && break
    /bin/busybox sleep 1
done
[ -e ready ] || { echo "the child never ran"; exit 3; }
"#;

/// The directory in the guest that is made the root of a command, with the busybox of the guest as its only program.
const IMAGE: &str = "/tmp/image";

#[test]
fn phase1_guest_rpc_and_initrd_bundle_roundtrip() {
    // 1. CBOR round-trips for GuestAgentReq, GuestAgentResp, ShellFrame, GuestFleetReq/Resp.
    let reqs = vec![
        GuestAgentReq::Ping,
        GuestAgentReq::Exec {
            argv: vec!["echo".into(), "hi".into()],
            cwd: Some("/workspace".into()),
            env: vec![("K".into(), "V".into())],
            stdin: b"in".to_vec(),
        },
        GuestAgentReq::ShellStart {
            argv: vec!["/bin/sh".into()],
            cwd: None,
            tty: None,
            rows: None,
            cols: None,
        },
        GuestAgentReq::TcpDial {
            addr: "127.0.0.1:8080".into(),
        },
        GuestAgentReq::Shutdown,
    ];
    for r in reqs {
        let enc = minicbor::to_vec(&r).unwrap();
        let dec: GuestAgentReq = minicbor::decode(&enc).unwrap();
        assert_eq!(r, dec);
    }

    let fleet_req = GuestFleetReq::FleetExec {
        peer: Some("node-a".into()),
        arch: Some("aarch64".into()),
        argv: vec!["uname".into(), "-sm".into()],
        sync_workspace: true,
        require_gpu: None,
    };
    let enc = minicbor::to_vec(&fleet_req).unwrap();
    let dec: GuestFleetReq = minicbor::decode(&enc).unwrap();
    assert_eq!(fleet_req, dec);

    let fleet_resp = GuestFleetResp::Peers(vec![GuestPeerSummary {
        node_name: "node-a".into(),
        os: "linux".into(),
        arch: "aarch64".into(),
        listen_addr: "100.70.112.58:17443".into(),
        gpus: vec!["NVIDIA GB10".into()],
    }]);
    let enc = minicbor::to_vec(&fleet_resp).unwrap();
    let dec: GuestFleetResp = minicbor::decode(&enc).unwrap();
    assert_eq!(fleet_resp, dec);

    // 2. Initrd cpio newc archive contains expected entries and TRAILER!!!.
    let tmp = tempfile::tempdir().unwrap();
    let init = tmp.path().join("init");
    let busybox = tmp.path().join("busybox");
    let mdir = tmp.path().join("mods");
    fs::create_dir_all(&mdir).unwrap();
    fs::write(&init, b"FAKEINIT").unwrap();
    fs::write(&busybox, b"FAKEBB").unwrap();
    fs::write(mdir.join("vsock.ko"), b"FAKEKO").unwrap();

    let cpio = build_guest_initrd_cpio(&init, &busybox, Some(&mdir)).unwrap();
    assert!(cpio.starts_with(b"070701"));
    let hay = String::from_utf8_lossy(&cpio);
    assert!(hay.contains("usr/bin/fabric-offload"));
    assert!(hay.contains("bin/sh"));
    assert!(hay.contains("lib/modules/vsock.ko"));
    assert!(hay.contains("TRAILER!!!"));
}

#[test]
fn phase1_guest_agent_stream_ping_exec_shell_dial_shutdown() {
    // Ping
    let (mut cli, srv) = UnixStream::pair().unwrap();
    let t = std::thread::spawn(move || serve_guest_agent_stream(srv, true, "7.0-test", None));
    write_frame(&mut cli, &GuestAgentReq::Ping).unwrap();
    match read_frame::<_, GuestAgentResp>(&mut cli).unwrap() {
        GuestAgentResp::Pong {
            kernel,
            workspace_mounted,
            ..
        } => {
            assert_eq!(kernel, "7.0-test");
            assert!(workspace_mounted);
        }
        other => panic!("unexpected ping resp: {other:?}"),
    }
    t.join().unwrap().unwrap();

    // Exec with stdin
    let (mut cli, srv) = UnixStream::pair().unwrap();
    let t = std::thread::spawn(move || serve_guest_agent_stream(srv, false, "7.0-test", None));
    write_frame(
        &mut cli,
        &GuestAgentReq::Exec {
            argv: vec!["/bin/sh".into(), "-c".into(), "cat; echo err >&2".into()],
            cwd: Some("/tmp".into()),
            env: Vec::new(),
            stdin: b"hello-exec\n".to_vec(),
        },
    )
    .unwrap();
    match read_frame::<_, GuestAgentResp>(&mut cli).unwrap() {
        GuestAgentResp::ExecResult {
            exit_code,
            stdout,
            stderr,
        } => {
            assert_eq!(exit_code, 0);
            assert_eq!(stdout, b"hello-exec\n");
            assert_eq!(stderr, b"err\n");
        }
        other => panic!("unexpected exec resp: {other:?}"),
    }
    t.join().unwrap().unwrap();

    // Interactive ShellStart
    let (mut cli, srv) = UnixStream::pair().unwrap();
    let t = std::thread::spawn(move || serve_guest_agent_stream(srv, false, "7.0-test", None));
    write_frame(
        &mut cli,
        &GuestAgentReq::ShellStart {
            argv: vec!["/bin/sh".into()],
            cwd: Some("/tmp".into()),
            tty: Some(false),
            rows: None,
            cols: None,
        },
    )
    .unwrap();
    assert_eq!(
        read_frame::<_, GuestAgentResp>(&mut cli).unwrap(),
        GuestAgentResp::StreamReady
    );
    write_frame(&mut cli, &ShellFrame::Stdin(b"echo shell-ok\nexit 0\n".to_vec())).unwrap();
    write_frame(&mut cli, &ShellFrame::Eof).unwrap();
    let mut out = Vec::new();
    let code = loop {
        match read_frame::<_, ShellFrame>(&mut cli).unwrap() {
            ShellFrame::Stdout(d) => out.extend_from_slice(&d),
            ShellFrame::Stderr(_) => {}
            ShellFrame::Exit(c) => break c,
            ShellFrame::Stdin(_) | ShellFrame::Eof | ShellFrame::Resize { .. } => {}
        }
    };
    assert_eq!(code, 0);
    assert_eq!(String::from_utf8_lossy(&out).trim(), "shell-ok");
    t.join().unwrap().unwrap();

    // TcpDial
    let tcp_srv = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = tcp_srv.local_addr().unwrap();
    let echo_t = std::thread::spawn(move || {
        let (mut s, _) = tcp_srv.accept().unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).unwrap();
        s.write_all(&buf).unwrap();
    });
    let (mut cli, srv) = UnixStream::pair().unwrap();
    let t = std::thread::spawn(move || serve_guest_agent_stream(srv, false, "7.0-test", None));
    write_frame(
        &mut cli,
        &GuestAgentReq::TcpDial {
            addr: tcp_addr.to_string(),
        },
    )
    .unwrap();
    assert_eq!(
        read_frame::<_, GuestAgentResp>(&mut cli).unwrap(),
        GuestAgentResp::StreamReady
    );
    cli.write_all(b"PING").unwrap();
    cli.flush().unwrap();
    let mut reply = [0u8; 4];
    cli.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"PING");
    drop(cli);
    echo_t.join().unwrap();
    t.join().unwrap().unwrap();

    // Shutdown signal
    let (tx, rx) = mpsc::channel();
    let (mut cli, srv) = UnixStream::pair().unwrap();
    let t =
        std::thread::spawn(move || serve_guest_agent_stream(srv, false, "7.0-test", Some(tx)));
    write_frame(&mut cli, &GuestAgentReq::Shutdown).unwrap();
    assert_eq!(
        read_frame::<_, GuestAgentResp>(&mut cli).unwrap(),
        GuestAgentResp::Ack
    );
    rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    t.join().unwrap().unwrap();
}

/// Boots a microVM and runs commands in it. It needs a host with KVM or Virtualization.framework, a guest kernel with `CONFIG_PID_NS` and a `busybox` with the `setsid` applet in the initrd, which `FABRIC_LIVE_PHASE1_KERNEL` and `FABRIC_LIVE_PHASE1_INITRD` name.
#[tokio::test]
#[ignore = "requires FABRIC_LIVE_PHASE1_KERNEL and FABRIC_LIVE_PHASE1_INITRD"]
async fn gate_phase1_live_interactive_vm_vsock_and_virtiofs() {
    let kernel = std::env::var("FABRIC_LIVE_PHASE1_KERNEL").expect("FABRIC_LIVE_PHASE1_KERNEL");
    let initrd = std::env::var("FABRIC_LIVE_PHASE1_INITRD").expect("FABRIC_LIVE_PHASE1_INITRD");
    assert!(PathBuf::from(&kernel).is_file(), "missing kernel {kernel}");
    assert!(PathBuf::from(&initrd).is_file(), "missing initrd {initrd}");

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("node");
    let ws_dir = tmp.path().join("shared-ws");
    fs::create_dir_all(&ws_dir).unwrap();
    fs::write(ws_dir.join("from_host.txt"), b"hello-from-host\n").unwrap();
    let sock = state_dir.join("fabricd.sock");

    let daemon = FabricDaemon::start(DaemonConfig {
        state_dir,
        node_name: "phase1-live".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        socket_path: sock.clone(),
        bootstrap_peers: Vec::new(),
    })
    .await
    .expect("start fabricd");

    let boot_resp = send_daemon_request(
        &sock,
        &DaemonControlReq::VmBootInteractive {
            kernel_path: kernel,
            initrd_path: Some(initrd),
            cmdline: "quiet".into(),
            vcpus: 1,
            memory_bytes: 256 * 1024 * 1024,
            runtime_id: None,
            workspace_dir: Some(ws_dir.display().to_string()),
            enable_rosetta: false,
            vm_name: None,
            rootfs_image: None,
            persistent: Some(false),
            unmodified: Some(false),
            enable_gpu: Some(false),
            network_namespace: None,
        },
    )
    .await
    .expect("VmBootInteractive rpc");
    let vm_id_hex = match boot_resp {
        DaemonControlResp::VmInfo(info) => info.vm_id_hex,
        other => panic!("unexpected boot resp: {other:?}"),
    };

    // 1. Ping confirms virtio-fs /workspace mount.
    match send_daemon_request(
        &sock,
        &DaemonControlReq::VmPing {
            vm_id_hex: vm_id_hex.clone(),
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::VmPong {
            kernel,
            arch,
            workspace_mounted,
            ..
        } => {
            assert!(
                workspace_mounted,
                "expected /workspace virtio-fs mount active on {arch}/{kernel}"
            );
            println!("PHASE1 PING OK: arch={arch} kernel={kernel} workspace_mounted=true");
        }
        other => panic!("unexpected ping resp: {other:?}"),
    }

    // 2. VmExec uname + read host file + write guest file.
    match send_daemon_request(
        &sock,
        &DaemonControlReq::VmExec {
            vm_id_hex: vm_id_hex.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "uname -sm; cat /workspace/from_host.txt; echo hello-from-guest > /workspace/from_guest.txt".into(),
            ],
            cwd: None,
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: None,
            process: None,
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::GuestExec {
            exit_code,
            stdout,
            stderr,
        } => {
            let out_s = String::from_utf8_lossy(&stdout);
            let err_s = String::from_utf8_lossy(&stderr);
            assert_eq!(exit_code, 0, "stderr={err_s}");
            assert!(out_s.contains("Linux "), "stdout={out_s}");
            assert!(out_s.contains("hello-from-host"), "stdout={out_s}");
            println!("PHASE1 EXEC OK: {}", out_s.trim().replace('\n', " | "));
        }
        other => panic!("unexpected exec resp: {other:?}"),
    }
    let from_guest = fs::read_to_string(ws_dir.join("from_guest.txt")).unwrap();
    assert_eq!(from_guest.trim(), "hello-from-guest");

    // 3. VmExec with a user, a umask, limits and a dropped capability, which the process itself reports.
    let process = ProcessAttributes {
        uid: 1000,
        gid: 1001,
        groups: vec![10, 20],
        umask: 0o027,
        rlimits: vec![ResourceLimit { resource: 7, soft: 256, hard: 512 }],
        dropped_caps: DroppedCapabilities { bounding: 1 << 21, ..Default::default() },
        ..Default::default()
    };
    match send_daemon_request(
        &sock,
        &DaemonControlReq::VmExec {
            vm_id_hex: vm_id_hex.clone(),
            argv: vec!["cat".into(), "/proc/self/status".into(), "/proc/self/limits".into()],
            cwd: Some("/".into()),
            env: Vec::new(),
            stdin: Vec::new(),
            exec_id: None,
            process: Some(process),
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::GuestExec { exit_code, stdout, stderr } => {
            let report = String::from_utf8_lossy(&stdout);
            assert_eq!(exit_code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
            let field = |name: &str| -> Vec<&str> {
                let line = report.lines().find(|line| line.starts_with(name));
                let line = line.unwrap_or_else(|| panic!("no {name} in {report}"));
                line[name.len()..].split_whitespace().collect()
            };
            assert_eq!(field("Uid:"), ["1000"; 4]);
            assert_eq!(field("Gid:"), ["1001"; 4]);
            assert_eq!(field("Groups:"), ["10", "20"]);
            assert_eq!(field("Umask:"), ["0027"]);
            assert_eq!(field("Max open files"), ["256", "512", "files"]);
            let bounding = u64::from_str_radix(field("CapBnd:")[0], 16).unwrap();
            assert_eq!(bounding & (1 << 21), 0, "CAP_SYS_ADMIN stays in the bounding set");
            println!("PHASE1 PROCESS STATE OK");
        }
        other => panic!("unexpected exec resp: {other:?}"),
    }

    // 4. A signal reaches a command that is still running.
    let exec_id = GuestExecId([7; 16]);
    let running = DaemonControlReq::VmExec {
        vm_id_hex: vm_id_hex.clone(),
        argv: vec!["sleep".into(), "1000".into()],
        cwd: None,
        env: Vec::new(),
        stdin: Vec::new(),
        exec_id: Some(exec_id),
        process: None,
        root: None,
        pid_namespace: None,
        join_pid_namespace: None,
    };
    let running = tokio::spawn({
        let sock = sock.clone();
        async move { send_daemon_request(&sock, &running).await.unwrap() }
    });
    let signal = DaemonControlReq::VmSignal {
        vm_id_hex: vm_id_hex.clone(),
        exec_id,
        signal: 15,
        all: false,
    };
    // The guest refuses the signal until it has started the command.
    while !matches!(send_daemon_request(&sock, &signal).await.unwrap(), DaemonControlResp::Ack) {
        assert!(!running.is_finished(), "the command ended before it was signalled");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    match running.await.unwrap() {
        DaemonControlResp::GuestExec { exit_code, .. } => assert_eq!(exit_code, 128 + 15),
        other => panic!("unexpected exec resp: {other:?}"),
    }
    println!("PHASE1 SIGNAL OK");

    assert_commands_join_a_pid_namespace(&sock, &vm_id_hex).await;
    println!("PHASE1 JOINED PID NAMESPACE OK");

    // 5. Interactive VmShell round-trip.
    let shell_stream = open_daemon_vm_shell(
        &sock,
        &vm_id_hex,
        VmCommand { argv: vec!["/bin/sh".into()], ..Default::default() },
        VmTerminal { tty: Some(false), ..Default::default() },
    )
        .await
        .expect("open_daemon_vm_shell");
    let (mut sr, mut sw) = shell_stream.into_split();
    write_cbor_frame(
        &mut sw,
        &ShellFrame::Stdin(b"echo shell-1\ncat /workspace/from_host.txt\nexit 0\n".to_vec()),
    )
    .await
    .unwrap();
    write_cbor_frame(&mut sw, &ShellFrame::Eof).await.unwrap();
    let mut shell_out = Vec::new();
    let shell_code = loop {
        match read_cbor_frame::<_, ShellFrame>(&mut sr).await.unwrap() {
            ShellFrame::Stdout(d) => shell_out.extend_from_slice(&d),
            ShellFrame::Stderr(_) => {}
            ShellFrame::Exit(c) => break c,
            ShellFrame::Stdin(_) | ShellFrame::Eof | ShellFrame::Resize { .. } => {}
        }
    };
    let shell_s = String::from_utf8_lossy(&shell_out);
    assert_eq!(shell_code, 0, "shell_out={shell_s}");
    assert!(shell_s.contains("shell-1") && shell_s.contains("hello-from-host"));
    println!("PHASE1 SHELL OK: {}", shell_s.trim().replace('\n', " | "));

    // 5b. A root and a PID namespace of their own, for every way that the daemon starts a command, and without them as the control.
    let image_setup = format!(
        "mkdir -p {IMAGE}/bin {IMAGE}/work && cp /bin/busybox {IMAGE}/bin/busybox && echo inside > {IMAGE}/work/marker && rm -f {IMAGE}/work/ready"
    );
    let (code, output) = run_in_guest(
        &sock,
        &vm_id_hex,
        Start::Exec,
        VmCommand { argv: vec!["/bin/sh".into(), "-c".into(), image_setup], ..Default::default() },
    )
    .await;
    assert_eq!(code, 0, "{output}");
    let mut seconds = 3_000_200_u32;
    for start in EVERY_START {
        for (root, own_pids) in [(false, false), (true, false), (false, true), (true, true)] {
            seconds += 1;
            let label = format!("{start:?} with root {root} and own PIDs {own_pids}");
            let command = VmCommand {
                argv: vec![
                    "/bin/busybox".into(),
                    "sh".into(),
                    "-c".into(),
                    SURROUNDINGS_SCRIPT.into(),
                    seconds.to_string(),
                ],
                cwd: Some(if root { "/work".into() } else { format!("{IMAGE}/work") }),
                root: root.then(|| IMAGE.to_string()),
                pid_namespace: own_pids,
                ..Default::default()
            };
            let (code, output) = run_in_guest(&sock, &vm_id_hex, start, command).await;
            assert_eq!(code, 0, "{label} (the guest busybox needs the setsid applet): {output}");
            let lines: Vec<&str> = output.lines().collect();
            let [marker, pid, outside] = lines[..] else { panic!("{label}: {output}") };
            assert_eq!(marker, "inside", "{label}");
            assert_eq!(pid == "pid 1", own_pids, "{label}: {pid}");
            assert_eq!(outside, if root { "outside-hidden" } else { "outside-visible" }, "{label}");

            // The child left the session of the command, so only the end of a PID namespace takes it along.
            // The brackets keep the pattern from matching the command that looks for it.
            let digits = seconds.to_string();
            let pattern = format!("[{}]{}", &digits[..1], &digits[1..]);
            let after = format!(
                "n=$(/bin/busybox ps | /bin/busybox grep -c '{pattern}'); echo \"$n\"; for p in $(/bin/busybox ps | /bin/busybox grep '{pattern}' | /bin/busybox awk '{{print $1}}'); do kill \"$p\"; done; rm -f {IMAGE}/work/ready"
            );
            let (code, left) = run_in_guest(
                &sock,
                &vm_id_hex,
                Start::Exec,
                VmCommand { argv: vec!["/bin/sh".into(), "-c".into(), after], ..Default::default() },
            )
            .await;
            assert_eq!(code, 0, "{label}: {left}");
            assert_eq!(left.trim(), if own_pids { "0" } else { "1" }, "{label}: children left");
        }
    }
    println!("PHASE1 ROOT AND PID NAMESPACE OK");

    // 6. Clean stop.
    assert_eq!(
        send_daemon_request(
            &sock,
            &DaemonControlReq::VmStop {
                vm_id_hex: vm_id_hex.clone(),
            },
        )
        .await
        .unwrap(),
        DaemonControlResp::Ack
    );
    daemon.shutdown();
    println!(
        "LIVE PHASE1 INTERACTIVE VM PASSED: os={} arch={}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
}

/// Start commands in the PID namespace of a running one, as `exec` into a container does, and check that they are among its processes and end with it. Needs a guest kernel with `CONFIG_PID_NS`.
async fn assert_commands_join_a_pid_namespace(sock: &Path, vm_id_hex: &str) {
    let [container, joined] = [0x51, 0x52].map(|id| GuestExecId([id; 16]));
    let exec = |argv: &[&str], exec_id, target: Option<GuestExecId>| DaemonControlReq::VmExec {
        vm_id_hex: vm_id_hex.to_string(),
        argv: argv.iter().map(ToString::to_string).collect(),
        cwd: Some("/".into()),
        env: Vec::new(),
        stdin: Vec::new(),
        exec_id,
        process: None,
        root: None,
        pid_namespace: target.is_none().then_some(true),
        join_pid_namespace: target,
    };
    let in_background = |request: DaemonControlReq| {
        let sock = sock.to_path_buf();
        tokio::spawn(async move { send_daemon_request(&sock, &request).await.unwrap() })
    };
    let signal = |exec_id, signal| DaemonControlReq::VmSignal {
        vm_id_hex: vm_id_hex.to_string(),
        exec_id,
        signal,
        all: false,
    };
    // The guest refuses a signal until it has started the command; 18 is `SIGCONT`, which changes nothing.
    let running = async |exec_id| {
        for _ in 0..200 {
            let answer = send_daemon_request(sock, &signal(exec_id, 18)).await.unwrap();
            if matches!(answer, DaemonControlResp::Ack) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the command {exec_id:?} was never there");
    };

    let first = in_background(exec(&["sleep", "4000001"], Some(container), None));
    running(container).await;
    let list = ["sh", "-c", "cat /proc/1/cmdline; echo; echo $$"];
    let seen = send_daemon_request(sock, &exec(&list, None, Some(container))).await.unwrap();
    let DaemonControlResp::GuestExec { exit_code: 0, stdout, .. } = seen else { panic!("{seen:?}") };
    let output = String::from_utf8(stdout).unwrap();
    assert!(output.starts_with("sleep") && output.contains("4000001"), "{output}");
    assert_ne!(output.lines().last(), Some("1"), "{output}");

    let command = VmCommand {
        argv: list.map(ToString::to_string).to_vec(),
        cwd: Some("/".into()),
        join_pid_namespace: Some(container),
        ..Default::default()
    };
    for tty in [false, true] {
        let terminal = VmTerminal { tty: Some(tty), ..Default::default() };
        let mut stream =
            open_daemon_vm_shell(sock, vm_id_hex, command.clone(), terminal).await.unwrap();
        let mut output = Vec::new();
        let code = loop {
            match read_cbor_frame::<_, ShellFrame>(&mut stream).await.unwrap() {
                ShellFrame::Stdout(data) => output.extend(data),
                ShellFrame::Exit(code) => break code,
                _ => {}
            }
        };
        let output = String::from_utf8(output).unwrap();
        assert_eq!(code, 0, "{output}");
        assert!(output.starts_with("sleep") && output.contains("4000001"), "{output}");
    }

    let second = in_background(exec(&["sleep", "4000002"], Some(joined), Some(container)));
    running(joined).await;
    let killed = send_daemon_request(sock, &signal(container, 9)).await.unwrap();
    assert!(matches!(killed, DaemonControlResp::Ack), "{killed:?}");
    for ended in [first, second] {
        let ended = ended.await.unwrap();
        assert!(matches!(ended, DaemonControlResp::GuestExec { exit_code: 137, .. }), "{ended:?}");
    }
    let refused = send_daemon_request(sock, &exec(&["true"], None, Some(container))).await.unwrap();
    assert!(matches!(refused, DaemonControlResp::Error { .. }), "{refused:?}");
}
