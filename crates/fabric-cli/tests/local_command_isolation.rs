#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn fabric(state: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_fabric"))
        .arg("--state-dir")
        .arg(state)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn assert_workspace_isolation(subcommand: &str) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("store");
    let outside = dir.path().join("outside");
    fs::write(&outside, "host file").unwrap();
    let script = "if test -r \"$1\" || (printf changed > \"$1\") 2>/dev/null; then exit 1; fi; printf workspace > inside";
    let mut args = vec![subcommand];
    let session;
    if subcommand == "exec" {
        session = fabric(&state, &["run"]);
        args.push(session["session_id"].as_str().unwrap());
    }
    args.extend(["--", "sh", "-c", script, "sh", outside.to_str().unwrap()]);
    let result = fabric(&state, &args);
    assert_eq!(fs::read_to_string(outside).unwrap(), "host file");
    let session_id = result["session_id"].as_str().unwrap();
    assert_eq!(fs::read_to_string(state.join("sessions").join(session_id).join("root/inside")).unwrap(), "workspace");
}

#[test]
fn run_confines_reads_and_writes_to_the_workspace() {
    assert_workspace_isolation("run");
}

#[test]
fn exec_confines_reads_and_writes_to_the_workspace() {
    assert_workspace_isolation("exec");
}

#[cfg(target_os = "linux")]
#[test]
fn run_refuses_to_start_a_command_when_its_sandbox_cannot_start() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new("/usr/bin/bwrap")
        .args(["--unshare-user", "--disable-userns", "--ro-bind", "/", "/", "--bind"])
        .arg(dir.path())
        .arg(dir.path())
        .arg("--")
        .arg(env!("CARGO_BIN_EXE_fabric"))
        .arg("--state-dir")
        .arg(dir.path().join("store"))
        .args(["run", "--", "sh", "-c", "echo command-started"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("no working process sandbox"), "{stderr}");
    assert!(output.stdout.is_empty(), "the command ran without a sandbox");
}

#[cfg(target_os = "linux")]
fn launch_with_broken_resolver(state: &Path, args: &[&str]) -> std::process::Output {
    // The probe leaves networking unshared. The real launcher also binds /etc/hosts, where the test's private mount namespace gives it a symlink loop.
    // Use the original root mount so the kernel lets both launchers create a user namespace.
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "--propagation", "private", "--"])
        .args([
            "/bin/sh",
            "-ec",
            r#"mount -t tmpfs tmpfs /etc
ln -s /etc/hosts /etc/hosts
exec "$@""#,
            "fabric-test",
        ])
        .arg(env!("CARGO_BIN_EXE_fabric"))
        .arg("--state-dir")
        .arg(state)
        .args(args)
        .args(["--", "sh", "-c", "echo command-started"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("/etc/hosts"), "{stderr}");
    assert!(!stderr.contains("no working process sandbox"), "{stderr}");
    assert!(output.stdout.is_empty(), "the command ran");
    output
}

#[cfg(target_os = "linux")]
#[test]
fn failed_sandbox_launch_creates_no_run_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("store");
    let output = launch_with_broken_resolver(&state, &["run"]);
    assert!(!state.join("checkpoints/dag.json").exists());
    assert!(!fs::read_dir(state.join("sessions")).unwrap().any(|entry| {
        entry.unwrap().path().extension().is_some_and(|ext| ext == "json")
    }));
    assert!(String::from_utf8_lossy(&output.stderr).contains("sandbox did not start the command"));
}

#[cfg(target_os = "linux")]
#[test]
fn failed_sandbox_launch_preserves_the_exec_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("store");
    let session = fabric(&state, &["run"]);
    let session_id = session["session_id"].as_str().unwrap();
    let dag = state.join("checkpoints/dag.json");
    let record = state.join("sessions").join(format!("{session_id}.json"));
    let before = (fs::read(&dag).unwrap(), fs::read(&record).unwrap());

    let output = launch_with_broken_resolver(&state, &["exec", session_id]);
    assert_eq!(fs::read(dag).unwrap(), before.0);
    assert_eq!(fs::read(record).unwrap(), before.1);
    assert!(String::from_utf8_lossy(&output.stderr).contains("sandbox did not start the command"));
}

#[test]
fn nonzero_commands_record_their_run_and_exec_checkpoints() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("store");
    let run = |args: &[&str], code: i32| {
        let output = Command::new(env!("CARGO_BIN_EXE_fabric"))
            .arg("--state-dir")
            .arg(&state)
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains(&format!("exited with code {code}")), "{stderr}");
    };
    // Use statuses which a launcher can also return.
    run(&["run", "--", "sh", "-c", "printf run > changed; exit 1"], 1);
    let record = fs::read_dir(state.join("sessions"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "json"))
        .unwrap();
    let session_id = record.file_stem().unwrap().to_str().unwrap();
    let checkpoint = || {
        fabric_checkpoint::CheckpointDag::open(&state, fabric_checkpoint::CheckpointDag::DEFAULT_RING_CAP)
            .unwrap()
            .latest_for_session(session_id)
            .unwrap()
            .clone()
    };
    let first = checkpoint();
    assert_eq!(first.metadata["exit_code"], "1");
    run(&["exec", session_id, "--", "sh", "-c", "printf exec > changed; exit 127"], 127);
    let next = checkpoint();
    assert_ne!(first.checkpoint_id, next.checkpoint_id);
    assert_eq!(next.metadata["exit_code"], "127");
    let saved: Value = serde_json::from_slice(&fs::read(record).unwrap()).unwrap();
    assert_eq!(saved["head_checkpoint_id"], next.checkpoint_id);
}

#[test]
fn bisect_blocks_egress_and_discards_workspace_writes() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("store");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let connect = "exec 3<>\"/dev/tcp/$1/$2\"";
    let address = Ipv4Addr::LOCALHOST.to_string();
    let good = fabric(&state, &["run", "--", "bash", "-c", connect, "bash", &address, &port]);
    let session_id = good["session_id"].as_str().unwrap();
    let middle = fabric(&state, &["exec", session_id, "--", "sh", "-c", "printf middle > state"]);
    let bad = fabric(&state, &["exec", session_id, "--", "sh", "-c", "printf bad > state"]);
    let good_id = good["head_checkpoint_id"].as_str().unwrap();
    let bad_id = bad["head_checkpoint_id"].as_str().unwrap();
    let script = format!("test \"$FABRIC_EGRESS\" = blocked && test \"$(cat state)\" = middle && printf worker > state && ! ({connect}) 2>/dev/null");
    let result = fabric(&state, &["bisect", good_id, bad_id, "--", "bash", "-c", &script, "bash", &address, &port]);
    assert_eq!(result["checked_steps"], 1);
    assert_eq!(result["isolated_cow_roots"][0][0], middle["head_checkpoint_id"]);
    assert_eq!(result["culprit_checkpoint_id"], bad_id, "the worker could reach the host listener");
    assert_eq!(fs::read_to_string(state.join("sessions").join(session_id).join("root/state")).unwrap(), "bad");
}
