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
