#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
//! The guest agent mounts what the host binds to a running guest, and commands that run already see it. Mounting takes root; run this with `sudo` as the test runner. A `tmpfs` stands in for the virtio-fs device, which only a VM has.

use std::fs;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};

use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
use fabric_guest_init::binds::DEVICES_DIR;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, GuestBind, BINDS_TAG};
use rustix::mount::{mount, mount_change, MountFlags, MountPropagationFlags};

/// Set for the run of the test inside a mount namespace of its own.
const IN_NAMESPACE: &str = "FABRIC_TEST_IN_NAMESPACE";

fn attach(entry: &str, root: Option<&Path>, target: &str, read_only: bool) -> GuestAgentResp {
    let (mut client, server) = UnixStream::pair().unwrap();
    std::thread::spawn(move || serve_guest_agent_stream(server, false, "test", None));
    let bind = GuestBind {
        tag: BINDS_TAG.into(),
        entry: entry.into(),
        target: target.into(),
        root: root.map(|root| root.to_str().unwrap().into()),
        read_only,
    };
    write_frame(&mut client, &GuestAgentReq::AttachBind { bind }).unwrap();
    read_frame(&mut client).unwrap()
}

fn mounts() -> usize {
    fs::read_to_string("/proc/self/mountinfo").unwrap().lines().count()
}

#[test]
#[ignore = "needs root"]
fn a_running_command_sees_what_is_bound_to_the_guest() {
    if std::env::var_os(IN_NAMESPACE).is_none() {
        let again = Command::new("unshare")
            .args(["--mount", "--propagation", "private"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "--ignored", "--nocapture", "a_running_command_sees_what_is_bound_to_the_guest"])
            .env(IN_NAMESPACE, "1")
            .status()
            .unwrap();
        assert!(again.success());
        return;
    }
    // As the first process of a guest does.
    mount_change("/", MountPropagationFlags::SHARED | MountPropagationFlags::REC).unwrap();
    let device = Path::new(DEVICES_DIR).join(BINDS_TAG);
    fs::create_dir_all(&device).unwrap();
    mount("tmpfs", &device, "tmpfs", MountFlags::empty(), None).unwrap();
    fs::create_dir(device.join("0")).unwrap();
    fs::write(device.join("0/inside"), "of the host").unwrap();
    fs::write(device.join("1"), "one file").unwrap();

    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    // A command starts in a mount namespace of its own, which takes the later mounts of the guest.
    let mut running = Command::new("unshare")
        .args(["--mount", "--propagation", "slave", "sh", "-c", "echo; read line; cat \"$1/data/inside\"", "sh"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Read::read_exact(running.stdout.as_mut().unwrap(), &mut [0]).unwrap();

    assert_eq!(attach("0", Some(root), "/data", false), GuestAgentResp::Ack);
    fs::write(root.join("data/new"), "of the guest").unwrap();
    assert_eq!(fs::read_to_string(device.join("0/new")).unwrap(), "of the guest");
    drop(running.stdin.take());
    assert_eq!(running.wait_with_output().unwrap().stdout, b"of the host");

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
