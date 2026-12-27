//! What a node does for the commands that a microVM of another node hands over, with both nodes on this host and the microVMs booted.
//!
//! The requirements are those of `live_support`.
#![cfg(target_os = "linux")]

mod live_support;

use std::fs;

use fabric_schema::exec::{DroppedCapabilities, ProcessAttributes, ResourceLimit};
use live_support::{Fleet, Output};

/// A user other than root, with groups, a umask, a limit and a capability that the commands of it lack.
fn user() -> ProcessAttributes {
    ProcessAttributes {
        uid: 1000,
        gid: 1001,
        groups: vec![10, 20],
        umask: 0o027,
        rlimits: vec![ResourceLimit { resource: 7, soft: 256, hard: 512 }],
        dropped_caps: DroppedCapabilities { bounding: 1 << 21, ..Default::default() },
        ..Default::default()
    }
}

/// Run the shell script `script` on the peer, as `process` in the microVM `vm` of the first node asks it, with that workspace.
async fn offload(fleet: &Fleet, vm: &str, process: ProcessAttributes, script: &str) -> Output {
    let argv = ["/run/fabric/bin/fabric-offload", "exec", "--peer", "node-b", "--sync", "--", "/bin/sh", "-c", script];
    fleet.app.exec(vm, "/workspace", &argv, Some(process), None).await
}

/// The values after the name of a line of `report`.
fn field<'a>(report: &'a str, name: &str) -> Vec<&'a str> {
    let line = report.lines().find(|line| line.starts_with(name));
    let line = line.unwrap_or_else(|| panic!("no {name} in {report}"));
    line[name.len()..].split_whitespace().collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of this file"]
async fn an_offloaded_command_has_the_process_state_of_its_caller() {
    let fleet = Fleet::start().await;
    let app = fleet.app_id().await;

    let script = "cat /proc/sys/kernel/osrelease /proc/self/status /proc/self/limits";
    let ran = offload(&fleet, &app, user(), script).await;
    assert_eq!(ran.exit_code, 0, "{ran:?}");
    assert!(ran.stderr.contains("executed on node-b"), "{ran:?}");

    let report = ran.stdout;
    // The sandbox of the peer would be the kernel of this runner.
    let this_kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let kernel = report.lines().next().unwrap();
    assert_ne!(kernel, this_kernel.trim(), "the command ran on the host: {report}");
    assert!(fleet.peer.vm_named("warm-exec-app").await.is_some(), "the peer has no warm microVM");

    assert_eq!(field(&report, "Uid:"), ["1000"; 4]);
    assert_eq!(field(&report, "Gid:"), ["1001"; 4]);
    assert_eq!(field(&report, "Groups:"), ["10", "20"]);
    assert_eq!(field(&report, "Umask:"), ["0027"]);
    assert_eq!(field(&report, "Max open files"), ["256", "512", "files"]);
    let bounding = u64::from_str_radix(field(&report, "CapBnd:")[0], 16).unwrap();
    assert_eq!(bounding & (1 << 21), 0, "CAP_SYS_ADMIN stays in the bounding set");
}

