#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
//! The guest agent mounts what the host binds to a running guest, and commands that run already see it. Mounting takes root; run this with `sudo` as the test runner. A `tmpfs` stands in for the virtio-fs device, which only a VM has.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
use fabric_guest_init::binds::DEVICES_DIR;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, GuestBind, BINDS_TAG};
use rustix::mount::{mount, mount_bind, mount_change, MountFlags, MountPropagationFlags};

/// Set for the run of the test inside a mount namespace of its own.
const IN_NAMESPACE: &str = "FABRIC_TEST_IN_NAMESPACE";

fn ask(request: &GuestAgentReq) -> GuestAgentResp {
    let (mut client, server) = UnixStream::pair().unwrap();
    std::thread::spawn(move || serve_guest_agent_stream(server, false, "test", None));
    write_frame(&mut client, request).unwrap();
    read_frame(&mut client).unwrap()
}

fn detach(root: Option<&Path>, target: &str) -> GuestAgentResp {
    let root = root.map(|root| root.to_str().unwrap().into());
    ask(&GuestAgentReq::DetachBind { target: target.into(), root })
}

fn attach(entry: &str, root: Option<&Path>, target: &str, read_only: bool) -> GuestAgentResp {
    let bind = GuestBind {
        tag: BINDS_TAG.into(),
        entry: entry.into(),
        target: target.into(),
        root: root.map(|root| root.to_str().unwrap().into()),
        read_only,
    };
    ask(&GuestAgentReq::AttachBind { bind })
}

fn mounts() -> usize {
    fs::read_to_string("/proc/self/mountinfo").unwrap().lines().count()
}

/// Whether this is the run of the test `name` in a mount namespace of its own, where mounts are as in a guest. If not, that run was made, and it passed.
fn is_in_a_guest(name: &str) -> bool {
    if std::env::var_os(IN_NAMESPACE).is_none() {
        let again = Command::new("unshare")
            .args(["--mount", "--propagation", "private"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "--ignored", "--nocapture", name])
            .env(IN_NAMESPACE, "1")
            .status()
            .unwrap();
        assert!(again.success());
        return false;
    }
    // As the first process of a guest does.
    mount_change("/", MountPropagationFlags::SHARED | MountPropagationFlags::REC).unwrap();
    true
}

/// Mount what stands in for the device that has the binds, and return where it is.
fn mount_device() -> PathBuf {
    let device = Path::new(DEVICES_DIR).join(BINDS_TAG);
    fs::create_dir_all(&device).unwrap();
    mount("tmpfs", &device, "tmpfs", MountFlags::empty(), None).unwrap();
    device
}

/// A directory for root file systems. It goes with the mount namespace: removing it as a directory would remove what is mounted below it.
fn mount_scratch() -> PathBuf {
    let dir = PathBuf::from("/run/fabric-test-roots");
    fs::create_dir_all(&dir).unwrap();
    mount("tmpfs", &dir, "tmpfs", MountFlags::empty(), None).unwrap();
    dir
}

/// Make the root file system `dir`, which has the programs of the guest.
fn image(dir: &Path) {
    fs::create_dir_all(dir.join("usr")).unwrap();
    mount_bind("/usr", dir.join("usr")).unwrap();
    for name in ["bin", "lib", "lib64"] {
        symlink(Path::new("usr").join(name), dir.join(name)).unwrap();
    }
}

/// What `script` prints in a new command with `root` as its root directory, which has a `/proc` of its own.
fn run(root: &Path, script: &str) -> String {
    let request = GuestAgentReq::Exec {
        argv: ["/bin/sh", "-c", script].map(String::from).to_vec(),
        cwd: None,
        env: vec![("PATH".into(), "/usr/bin:/bin".into())],
        stdin: Vec::new(),
    };
    let request = GuestAgentReq::InRoot { root: root.to_str().unwrap().into(), request: Box::new(request) };
    match ask(&GuestAgentReq::InPidNamespace { request: Box::new(request) }) {
        GuestAgentResp::ExecResult { stdout, .. } => String::from_utf8(stdout).unwrap(),
        other => panic!("{other:?}"),
    }
}

#[test]
#[ignore = "needs root"]
fn a_command_finds_what_is_bound_below_the_system_directories_of_its_root() {
    if !is_in_a_guest("a_command_finds_what_is_bound_below_the_system_directories_of_its_root") {
        return;
    }
    let device = mount_device();
    fs::create_dir(device.join("0")).unwrap();
    fs::write(device.join("0/inside"), "of the host").unwrap();
    let roots = mount_scratch();
    let [one, two] = ["one", "two"].map(|name| roots.join(name));
    for root in [&one, &two] {
        image(root);
    }
    let before = mounts();

    let target = format!("/dev/fabric-test-{}", std::process::id());
    let read = format!("cat {target}/inside; [ -c /dev/null ] && [ -d /sys/kernel ] && echo; ls /data");
    assert_eq!(attach("0", Some(&one), &target, false), GuestAgentResp::Ack);
    assert_eq!(attach("0", Some(&one), "/data", false), GuestAgentResp::Ack);
    assert_eq!(run(&one, &read), "of the host\ninside\n");
    // It is neither in another root nor in the guest, whose `/dev` both show.
    assert_eq!(attach("0", Some(&two), "/data", false), GuestAgentResp::Ack);
    assert_eq!(run(&two, &read), "\ninside\n");
    assert!(!Path::new(&target).join("inside").exists());

    for refused in ["/proc", "/proc/sys"] {
        assert!(matches!(attach("0", Some(&one), refused, false), GuestAgentResp::Error { .. }), "{refused}");
    }
    // A new one is in the way of nothing that is bound already, and leaves with what it replaced.
    assert_eq!(attach("0", Some(&one), "/data", true), GuestAgentResp::Ack);
    for left in ["ro", "rw", ""] {
        let how = run(&one, "[ -e /data/inside ] || exit; touch /data/new && printf rw || printf ro");
        assert_eq!(how, left);
        let detached = detach(Some(&one), "/data");
        assert_eq!(detached == GuestAgentResp::Ack, !left.is_empty(), "{detached:?}");
    }
    assert_eq!(run(&one, &format!("cat {target}/inside")), "of the host");
    assert!(matches!(detach(Some(&two), &target), GuestAgentResp::Error { .. }));
    assert_eq!(detach(Some(&one), &target), GuestAgentResp::Ack);
    assert_eq!(run(&one, "[ -c /dev/null ] && echo there"), "there\n");
    assert_eq!(detach(Some(&two), "/data"), GuestAgentResp::Ack);
    // The device was mounted before the first bind and left with the last one, as nothing of it is in use.
    assert_eq!(mounts(), before - 1, "the agent left a mount of its own");
    fs::remove_dir(&target).unwrap();
}

#[test]
#[ignore = "needs root"]
fn a_running_command_sees_what_is_bound_to_the_guest() {
    if !is_in_a_guest("a_running_command_sees_what_is_bound_to_the_guest") {
        return;
    }
    let device = mount_device();
    fs::create_dir(device.join("0")).unwrap();
    fs::write(device.join("0/inside"), "of the host").unwrap();
    fs::write(device.join("1"), "one file").unwrap();

    let root = &mount_scratch();
    // A command starts in a mount namespace of its own, which takes the later mounts of the guest.
    let mut running = Command::new("unshare")
        .args(["--mount", "--propagation", "slave", "sh", "-c"])
        .arg("echo; read line; cat \"$1/data/inside\"; echo; read line; ls \"$1/data\"")
        .arg("sh")
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    running.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();

    assert_eq!(attach("0", Some(root), "/data", false), GuestAgentResp::Ack);
    fs::write(root.join("data/new"), "of the guest").unwrap();
    assert_eq!(fs::read_to_string(device.join("0/new")).unwrap(), "of the guest");
    let mut input = running.stdin.take().unwrap();
    input.write_all(b"\n").unwrap();
    let mut seen = [0; "of the host\n".len()];
    running.stdout.as_mut().unwrap().read_exact(&mut seen).unwrap();
    assert_eq!(&seen, b"of the host\n");
    assert_eq!(attach("0", None, "/run/fabric-test-bind", false), GuestAgentResp::Ack);
    assert_eq!(detach(Some(root), "/data"), GuestAgentResp::Ack);
    drop(input);
    assert_eq!(running.wait_with_output().unwrap().stdout, b"", "the command still sees it");

    assert_eq!(attach("1", Some(root), "/kept", false), GuestAgentResp::Ack);
    let before = mounts();
    assert_eq!(attach("0", Some(root), "/ro", true), GuestAgentResp::Ack);
    assert_eq!(attach("1", Some(root), "/etc/file", true), GuestAgentResp::Ack);
    assert_eq!(mounts(), before + 2, "the agent left a mount of its own");
    assert_eq!(fs::read_to_string(root.join("ro/inside")).unwrap(), "of the host");
    assert_eq!(fs::read_to_string(root.join("etc/file")).unwrap(), "one file");
    for changed in ["ro/new", "etc/file"] {
        let refused = fs::write(root.join(changed), "x").unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::ReadOnlyFilesystem, "{changed}");
    }
    // What is read-only at one target stays writable for the others.
    fs::write(device.join("0/new"), "again").unwrap();

    let inside = root.join("in the guest");
    assert_eq!(attach("0", None, inside.to_str().unwrap(), false), GuestAgentResp::Ack);
    assert!(inside.join("inside").exists());

    for (entry, target) in [("absent", "/x"), ("../binds", "/x"), ("0", "x"), ("0", "/../x")] {
        let refused = attach(entry, Some(root), target, false);
        assert!(matches!(refused, GuestAgentResp::Error { .. }), "{entry} {target}: {refused:?}");
    }
}
