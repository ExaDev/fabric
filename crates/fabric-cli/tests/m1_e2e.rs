use std::fs;
use std::process::Command;

/// Guest memory `fabric run` requests for a claim.
const RUN_CLAIM_MEMORY_BYTES: u64 = 64 * 1024 * 1024;

/// The claim's manifest must be smaller than this fraction of the guest memory (one in a thousand): the work is the manifest alone, which does not grow with the guest.
const MANIFEST_TO_MEMORY_RATIO_LIMIT: u64 = 1_000;

fn fabric_bin() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_fabric") {
        return std::path::PathBuf::from(p);
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_fabric") {
        return std::path::PathBuf::from(p);
    }
    let name = if cfg!(windows) { "fabric.exe" } else { "fabric" };
    std::env::current_exe()
        .unwrap()
        .ancestors()
        .find_map(|d| {
            let cand = d.join(name);
            cand.is_file().then_some(cand)
        })
        .expect("locate fabric binary")
}

#[test]
fn m1_single_node_unikernel_claim() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("fabric-state");

    // 1. fabric init
    let init_out = Command::new(fabric_bin())
        .args(["--state-dir", state.to_str().unwrap(), "init", "--node-name", "dev-lap"])
        .output()
        .unwrap();
    assert!(init_out.status.success(), "{}", String::from_utf8_lossy(&init_out.stderr));
    let init_txt = String::from_utf8_lossy(&init_out.stdout);
    assert!(init_txt.contains("node=dev-lap"));

    // 2. Level 0 Unikraft declarative ELF payload run (warm claim + HostFlowAndProxy + wg_vip)
    let elf_path = dir.path().join("app.unikraft.elf");
    fs::write(&elf_path, b"\x7fELF\x02\x01\x01\x00unikraft-sample").unwrap();
    let uk_out = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--json",
            "run",
            "--unikernel",
            elf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(uk_out.status.success(), "{}", String::from_utf8_lossy(&uk_out.stderr));
    let uk_json: serde_json::Value = serde_json::from_slice(&uk_out.stdout).unwrap();
    assert_eq!(uk_json["runtime_id"], "core.kvm");
    assert_eq!(uk_json["liveness_source"], "HostFlowAndProxy");
    // The claim is bounded by its work, not by elapsed time: it takes one warm slot and writes
    // only the artifact manifest, a tiny fraction of the guest memory the run requests, so
    // nothing proportional to guest memory is touched. The reported latency is not asserted.
    let slots_dir = state.join("vmm").join("slots");
    let slots: Vec<_> = fs::read_dir(&slots_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(slots.len(), 1, "one claim must create one slot directory");
    let slot_files: Vec<_> = fs::read_dir(&slots[0])
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    assert_eq!(slot_files.len(), 1, "a claim writes the manifest and nothing else");
    assert_eq!(slot_files[0].file_name(), "artifact_root.cbor");
    let manifest_bytes = slot_files[0].metadata().unwrap().len();
    assert!(
        manifest_bytes * MANIFEST_TO_MEMORY_RATIO_LIMIT < RUN_CLAIM_MEMORY_BYTES,
        "the claim wrote {manifest_bytes} bytes for a {RUN_CLAIM_MEMORY_BYTES} byte guest"
    );
    assert!(uk_json["wg_vip"].as_str().unwrap().starts_with("fd"));
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[test]
fn run_refuses_local_commands_on_a_host_without_a_sandbox() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(fabric_bin())
        .arg("--state-dir")
        .arg(dir.path())
        .args(["run", "--", "sh", "-c", "echo command-started"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("no working process sandbox"), "{stderr}");
    assert!(output.stdout.is_empty(), "the command ran without a sandbox");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn m1_single_node_checkpoint_workflow() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("fabric-state");

    // Create three checkpoints, with the regression introduced in the third.
    let r1 = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--json",
            "run",
            "--",
            "sh",
            "-c",
            "echo v1 > state.txt",
        ])
        .output()
        .unwrap();
    assert!(r1.status.success(), "{}", String::from_utf8_lossy(&r1.stderr));
    let r1_json: serde_json::Value = serde_json::from_slice(&r1.stdout).unwrap();
    let sess = r1_json["session_id"].as_str().unwrap().to_string();
    let ckpt1 = r1_json["head_checkpoint_id"].as_str().unwrap().to_string();
    let trace_id = r1_json["trace_id"].as_str().unwrap().to_string();

    let r2 = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--json",
            "exec",
            &sess,
            "--",
            "sh",
            "-c",
            "echo v2 >> state.txt",
        ])
        .output()
        .unwrap();
    assert!(r2.status.success());

    let r3 = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--json",
            "exec",
            &sess,
            "--",
            "sh",
            "-c",
            "echo BUG >> state.txt",
        ])
        .output()
        .unwrap();
    assert!(r3.status.success());
    let r3_json: serde_json::Value = serde_json::from_slice(&r3.stdout).unwrap();
    let ckpt3 = r3_json["head_checkpoint_id"].as_str().unwrap().to_string();

    // Fork the session to check that its identity rotates and vault secrets are removed.
    let fk = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--json",
            "fork",
            &sess,
        ])
        .output()
        .unwrap();
    assert!(fk.status.success(), "{}", String::from_utf8_lossy(&fk.stderr));
    let fk_json: serde_json::Value = serde_json::from_slice(&fk.stdout).unwrap();
    assert_ne!(fk_json["wg_vip"], r1_json["wg_vip"]);
    assert!(fk_json["vault_secret_refs"].as_object().unwrap().is_empty());
    let member_id = fk_json["identity_env"]["FABRIC_MEMBER_ID"].as_str().unwrap();
    let fork_exec = Command::new(fabric_bin())
        .args(["--state-dir", state.to_str().unwrap(), "exec"])
        .arg(fk_json["session_id"].as_str().unwrap())
        .args(["--", "sh", "-c", "echo \"member=$FABRIC_MEMBER_ID\""])
        .output()
        .unwrap();
    let output = String::from_utf8_lossy(&fork_exec.stdout);
    assert!(output.contains(&format!("member={member_id}\n")), "{output}");

    // Diff the first and third checkpoints.
    let df = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--json",
            "diff",
            &ckpt1,
            &ckpt3,
        ])
        .output()
        .unwrap();
    assert!(df.status.success());
    let df_json: serde_json::Value = serde_json::from_slice(&df.stdout).unwrap();
    assert!(df_json["modified"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("state.txt")));

    // Bisect to locate the first failing checkpoint.
    let bs = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--json",
            "bisect",
            &ckpt1,
            &ckpt3,
            "--",
            "sh",
            "-c",
            "! grep -q BUG state.txt",
        ])
        .output()
        .unwrap();
    assert!(bs.status.success(), "{}", String::from_utf8_lossy(&bs.stderr));
    let bs_json: serde_json::Value = serde_json::from_slice(&bs.stdout).unwrap();
    assert_eq!(bs_json["culprit_checkpoint_id"], ckpt3);

    // Check that the run produced all four OTel signals.
    let ex = Command::new(fabric_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "--json",
            "explain",
            &trace_id,
        ])
        .output()
        .unwrap();
    assert!(ex.status.success());
    let ex_json: serde_json::Value = serde_json::from_slice(&ex.stdout).unwrap();
    assert_eq!(ex_json.as_array().unwrap().len(), 4);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_run_on_a_full_live_lower_stack_is_refused_before_its_command_starts() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("fabric-state");
    let run_on = |base: Option<&str>, script: &str| {
        let mut args = vec!["--state-dir", state.to_str().unwrap(), "--json", "run"];
        if let Some(base) = base {
            args.extend(["--overlay-of", base, "--overlay-mode", "live-lower"]);
        }
        args.extend(["--", "sh", "-c", script]);
        Command::new(fabric_bin()).args(args).output().unwrap()
    };
    let session_of = |out: &std::process::Output| {
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        json["session_id"].as_str().unwrap().to_string()
    };

    let mut head = session_of(&run_on(None, "true"));
    for _ in 0..16 {
        head = session_of(&run_on(Some(&head), "true"));
    }

    let refused = run_on(Some(&head), "echo command-started");
    assert!(!refused.status.success(), "the 17th live-lower overlay must be refused");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("max_overlay_depth"), "{stderr}");
    assert!(!String::from_utf8_lossy(&refused.stdout).contains("command-started"));
}

/// The session below keeps running commands of its own, so nothing that its overlay does may hold it up or reach it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_live_overlay_shows_what_the_session_below_writes_while_its_command_runs() {
    use std::io::{BufRead, BufReader};

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("fabric-state");
    let fabric = |args: &[&str], script: &str| {
        let mut command = Command::new(fabric_bin());
        command.args(["--state-dir", state.to_str().unwrap(), "--json"]).args(args);
        command.args(["--", "sh", "-c", script]);
        command
    };
    let session_of = |mut command: Command| {
        let out = command.output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        json["session_id"].as_str().unwrap().to_string()
    };
    let below = session_of(fabric(&["run"], "echo 1 > shared; echo 1 > deleted; echo 1 > written"));
    let live = ["run", "--overlay-of", &below, "--overlay-mode", "live-lower"];

    // It waits for what the session below has yet to write, and gives up if that never arrives.
    let script = "rm deleted; echo above > written; echo started
        for _ in $(seq 600); do grep -q 2 shared && test -e added && exit 0; sleep 0.1; done; exit 1";
    let mut above = fabric(&live, script).stdout(std::process::Stdio::piped()).spawn().unwrap();
    let mut stdout = BufReader::new(above.stdout.take().unwrap());
    let mut started = String::new();
    stdout.read_line(&mut started).unwrap();
    assert_eq!(started, "started\n");
    session_of(fabric(&["exec", &below], "echo 2 > shared; echo 2 > added; echo 2 > deleted; echo 2 > written"));
    let above: serde_json::Value = {
        let result = serde_json::from_reader(stdout);
        assert!(above.wait().unwrap().success(), "the overlay never showed the change below");
        result.unwrap()
    };
    let above = above["session_id"].as_str().unwrap();

    // Each has its own changes, and the overlay goes on showing those below.
    let unchanged = "test $(cat shared added deleted written | tr -d '\\n') = 2222; echo 3 > shared; echo 3 > deleted";
    session_of(fabric(&["exec", &below], unchanged));
    let own = "test $(cat shared added | tr -d '\\n') = 32 && test ! -e deleted && grep -q above written";
    session_of(fabric(&["exec", above], own));
}
