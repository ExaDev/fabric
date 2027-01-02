//! `fabric-vmm-worker` takes its first request in its jail.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;

use fabric_vmm::core_vmm::requests::{HostFiles, read_frame, send_request};
use fabric_vmm::core_vmm::{CoreVmmBootSpec, CoreVmmDriver, CoreVmmWorkerReq, CoreVmmWorkerResp};

const WORKER: &str = env!("CARGO_BIN_EXE_fabric-vmm-worker");

fn ask(socket: &std::path::Path, req: &CoreVmmWorkerReq) {
    let mut stream = UnixStream::connect(socket).unwrap();
    send_request(&mut stream, req, &HostFiles::open(req).unwrap()).unwrap();
    let answer: CoreVmmWorkerResp = read_frame(&mut stream).unwrap();
    assert!(matches!(answer, CoreVmmWorkerResp::Ack), "{answer:?}");
}

#[test]
fn the_worker_answers_from_its_jail() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("worker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut worker = Command::new(WORKER).stdin(OwnedFd::from(listener)).spawn().unwrap();
    ask(&socket, &CoreVmmWorkerReq::Ping);
    #[cfg(target_os = "linux")]
    {
        let proc = std::path::PathBuf::from(format!("/proc/{}", worker.id()));
        let status = std::fs::read_to_string(proc.join("status")).unwrap();
        let field = |name: &str| status.lines().find_map(|line| line.strip_prefix(name)).map(str::trim);
        assert_eq!(field("NoNewPrivs:"), Some("1"));
        assert_eq!(field("Seccomp:"), Some("2"), "2 is the mode of a filter");
        for set in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
            assert_eq!(field(set), Some("0000000000000000"), "{set}");
        }
    }
    ask(&socket, &CoreVmmWorkerReq::Shutdown);
    assert!(worker.wait().unwrap().success());
}

#[tokio::test]
async fn a_worker_ends_with_a_vm_that_does_not_boot() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("worker.sock");
    let driver = CoreVmmDriver::new(WORKER);
    let spec = CoreVmmBootSpec {
        kernel_path: dir.path().join("missing").display().to_string(),
        initrd_path: None,
        cmdline: String::new(),
        vcpus: 1,
        memory_bytes: 1 << 28,
        disk_path: None,
        disk_readonly: false,
        workspace_dir: None,
        vsock_socket: None,
        net_socket: None,
        serial_log: None,
        guest_cid: 3,
        enable_vsock: true,
        use_mmio_timer_24mhz: false,
        max_vcpus: None,
        max_memory_bytes: None,
        pool_limits: None,
        elasticity: None,
        swap_bytes: None,
        dax_image_path: None,
        dax_window_max: 0,
    };
    let error = driver.boot("app", &socket, spec).await.unwrap_err();
    assert!(error.to_string().contains("missing"), "{error}");
    assert!(!driver.is_worker_alive("app").await && !socket.exists());
}

#[test]
fn a_worker_that_cannot_enter_its_jail_does_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("worker.sock")).unwrap();
    let errors = dir.path().join("errors");
    let mut worker = unjailable();
    let status = worker.stdin(OwnedFd::from(listener)).stderr(File::create(&errors).unwrap()).status().unwrap();
    assert_eq!(status.code(), Some(1));
    let errors = std::fs::read_to_string(errors).unwrap();
    assert!(errors.contains("of the VMM"), "{errors}");
}

/// A worker for which one user namespace is the last.
#[cfg(target_os = "linux")]
fn unjailable() -> Command {
    let mut command = Command::new("unshare");
    let deny = "echo 0 >/proc/sys/user/max_user_namespaces && exec \"$0\"";
    command.args(["--user", "--map-root-user", "--", "setpriv", "--bounding-set", "-sys_admin", "--"]);
    command.args(["sh", "-c", deny, WORKER]);
    command
}

/// A worker that is in a sandbox which denies something, from which no process enters another.
#[cfg(target_os = "macos")]
fn unjailable() -> Command {
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.args(["-p", "(version 1)(allow default)(deny process-fork)", WORKER]);
    command
}
