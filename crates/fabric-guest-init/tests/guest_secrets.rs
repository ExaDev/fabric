#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
//! The guest agent puts secrets on a `tmpfs` that no host can page out. Mounting it takes root; run this with `sudo` as the test runner.

use std::fs;
use std::os::unix::net::UnixStream;

use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
use fabric_guest_init::secrets::SECRETS_DIR;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, SecretFile};
use rustix::mount::{unmount, UnmountFlags};

fn replace(secrets: &[(&str, &str)]) -> GuestAgentResp {
    let (mut client, server) = UnixStream::pair().unwrap();
    std::thread::spawn(move || serve_guest_agent_stream(server, false, "test", None));
    let secrets = secrets
        .iter()
        .map(|(name, value)| SecretFile {
            name: (*name).into(),
            value: (*value).into(),
        })
        .collect();
    write_frame(&mut client, &GuestAgentReq::ReplaceSecrets { secrets }).unwrap();
    read_frame(&mut client).unwrap()
}

/// Mount options of [`SECRETS_DIR`], once for each time something is mounted there.
fn mounts() -> Vec<String> {
    let table = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let on_dir = table.lines().filter(|line| line.split(' ').nth(4) == Some(SECRETS_DIR));
    on_dir.map(ToOwned::to_owned).collect()
}

#[test]
#[ignore = "needs root"]
fn secrets_are_replaced_on_a_tmpfs_without_swap() {
    let read = |name: &str| fs::read_to_string(format!("{SECRETS_DIR}/{name}"));

    assert_eq!(replace(&[("token", "one"), ("gone", "x")]), GuestAgentResp::Ack);
    assert_eq!(read("token").unwrap(), "one");
    assert_eq!(replace(&[("token", "two")]), GuestAgentResp::Ack);
    assert_eq!(read("token").unwrap(), "two");
    assert!(read("gone").is_err());

    let refused = replace(&[("token", "three"), ("../escape", "x")]);
    assert!(matches!(refused, GuestAgentResp::Error { .. }), "{refused:?}");
    assert_eq!(read("token").unwrap(), "two");

    let mounts = mounts();
    assert_eq!(mounts.len(), 1, "{mounts:#?}");
    for option in ["nosuid", "nodev", "noexec", "- tmpfs", "noswap"] {
        assert!(mounts[0].contains(option), "{option}: {}", mounts[0]);
    }
    unmount(SECRETS_DIR, UnmountFlags::empty()).unwrap();
}
