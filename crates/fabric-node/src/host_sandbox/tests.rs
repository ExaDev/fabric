use std::fs;
use std::path::Path;
use std::sync::Arc;

use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use fabric_schema::runtime::AttestationProfile;
use fabric_traits::{FabricError, FabricResult};

use super::HostSandbox;
use crate::daemon::{DaemonConfig, ExecBinaryPayload, ExecRunPayload, FabricDaemon};
use crate::offload::tests::ask;
use crate::warm_vms::WithHostKernel;
use crate::workspace::{LocalHostCapabilities, WorkspaceBundleManifest, WorkspaceFileEntry};

/// A daemon on a host with an NVIDIA GPU.
async fn daemon(dir: &Path) -> FabricDaemon {
    let config = DaemonConfig {
        node_name: "host".into(),
        state_dir: dir.join("state"),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        socket_path: dir.join("fabricd.sock"),
        bootstrap_peers: Vec::new(),
    };
    let host_caps = LocalHostCapabilities {
        gpus: vec!["NVIDIA".into()],
        default_kernel: None,
        default_initrd: None,
        ..LocalHostCapabilities::probe()
    };
    let warm_vms = Arc::new(WithHostKernel);
    FabricDaemon::start_on_host(config, None, Vec::new(), host_caps, warm_vms).await.unwrap()
}

fn sh(script: &str) -> Vec<String> {
    vec!["/bin/sh".into(), "-c".into(), script.into()]
}

fn run(command: Vec<String>) -> ExecRunPayload {
    ExecRunPayload {
        command,
        timeout_secs: 60,
        workspace_manifest: None,
        source_vm_name: None,
        rootfs_digest: None,
        rootfs_epoch: None,
        env: None,
        cwd: Some("/workspace".into()),
        gpu_native: None,
        exec_id: None,
        process: None,
        stdin: None,
        attestation: None,
    }
}

fn on_gpu(command: Vec<String>, backend: &str, attestation: Option<AttestationProfile>) -> ExecRunPayload {
    ExecRunPayload { gpu_native: Some(backend.into()), attestation, ..run(command) }
}

fn binary(script: &str, workspace_manifest: Option<WorkspaceBundleManifest>) -> ExecBinaryPayload {
    ExecBinaryPayload {
        binary_bytes: format!("#!/bin/sh\n{script}\n").into_bytes(),
        argv: vec!["tool".into(), "argument".into()],
        env: Vec::new(),
        cwd: None,
        stdin: b"input".to_vec(),
        workspace_manifest,
        exec_id: None,
        process: None,
    }
}

async fn workspace(daemon: &FabricDaemon, rel_path: &str, data: &[u8]) -> WorkspaceBundleManifest {
    let digest = daemon.cas.put_chunk(data).await.unwrap();
    WorkspaceBundleManifest {
        workspace_id: Some("ws".into()),
        root_digest: digest,
        files: vec![WorkspaceFileEntry {
            rel_path: rel_path.into(),
            mode: 0o644,
            digest,
            size_bytes: data.len() as u64,
            owner: None,
        }],
        dirs: None,
        owner: None,
    }
}

/// Every way in which a command of the fleet reaches this host itself.
#[tokio::test]
async fn a_command_that_cannot_be_sandboxed_does_not_run() {
    fn is_refused<T: std::fmt::Debug>(refused: &FabricResult<T>, route: &str) {
        assert!(
            matches!(refused, Err(FabricError::Unsupported(why)) if why.contains("no user namespaces")),
            "{route}: {refused:?}"
        );
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut host = daemon(tmp.path()).await;
    host.host_sandbox = Arc::new(HostSandbox::with_probe(|_| {
        Err(FabricError::Unsupported("no user namespaces".into()))
    }));
    let marker = tmp.path().join("ran");
    let script = format!("touch {}", marker.display());

    is_refused(&host.exec_remote(None, sh(&script), 10).await, "a command for this host");
    is_refused(&host.exec_remote(Some("host".into()), sh(&script), 10).await, "one that names it");
    is_refused(&host.run_on(None, &run(sh(&script))).await, "one of a guest");
    is_refused(
        &host.execute_in_rootfs_matched_warm_peer_vm(&run(sh(&script))).await,
        "one of a peer",
    );
    let signed = Some(AttestationProfile::SignedArtifactOnly);
    is_refused(&host.run_exec_on_host(&on_gpu(sh(&script), "cuda", signed)).await, "one for the GPU");
    is_refused(&host.run_local_exec_binary(&binary(&script, None)).await, "a binary of a guest");
    is_refused(
        &host.execute_in_warm_x86_peer_vm(&binary(&script, None)).await,
        "a binary of a peer",
    );
    // There is no node of this name, so the stage stays on this host.
    let peer_a = Some("host".to_string());
    let pipe = GuestFleetReq::PipeExec {
        stages: vec![sh(&script)],
        peer_a,
        peer_b: None,
        sync_workspace: false,
    };
    let answer = ask(&host, None, &pipe).await;
    assert!(
        matches!(&answer, GuestFleetResp::Error { message } if message.contains("no user namespaces")),
        "a stage of a pipe: {answer:?}"
    );
    assert!(!marker.exists(), "a command ran on the host itself");
}

#[tokio::test]
async fn a_command_can_reach_its_workspace_and_no_other_files() {
    let tmp = tempfile::tempdir().unwrap();
    let host = daemon(tmp.path()).await;
    let secret = tmp.path().join("state/secret");
    fs::write(&secret, "secret").unwrap();
    let marker = tmp.path().join("ran");
    let script = format!(
        "cat {}; touch {}; cat in.txt > out.txt; touch \"$HOME/home\" \"$TMPDIR/tmp\"; \
         echo \"${{CARGO_MANIFEST_DIR-unset}}|$FABRIC_REMEXEC_DEPTH|$A\"; cat",
        secret.display(),
        marker.display()
    );
    let request = ExecRunPayload {
        workspace_manifest: Some(workspace(&host, "sub/in.txt", b"from the guest").await),
        cwd: Some("/workspace/sub".into()),
        env: Some(vec![("A".into(), "1".into()), ("HOME".into(), "/root".into())]),
        stdin: Some(b"input".to_vec()),
        ..run(sh(&script))
    };
    // The test itself has the variable, so a command without it did not inherit it.
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());

    let outcome = host.run_on(None, &request).await.unwrap();
    let errors = String::from_utf8_lossy(&outcome.stderr);
    assert_eq!(String::from_utf8_lossy(&outcome.stdout), "unset|1|1\ninput", "{errors}");
    assert_eq!(outcome.exit_code, 0, "{errors}");
    assert!(!marker.exists(), "the command wrote outside its workspace");
    let changed = outcome.updated_workspace.unwrap();
    let files: Vec<&str> = changed.files.iter().map(|file| file.rel_path.as_str()).collect();
    assert_eq!(files, ["sub/in.txt", "sub/out.txt"]);
    let left = fs::read_dir(host.config.state_dir.join("exec-work")).unwrap().count();
    assert_eq!(left, 0, "the directory of the command is still there");
}

#[tokio::test]
async fn a_binary_runs_with_its_workspace_and_does_not_stay_in_it() {
    let tmp = tempfile::tempdir().unwrap();
    let host = daemon(tmp.path()).await;
    let request = binary("cat > out.txt; echo \"$1\"", Some(workspace(&host, "in.txt", b"in").await));
    let outcome = host.execute_in_warm_x86_peer_vm(&request).await.unwrap();
    let errors = String::from_utf8_lossy(&outcome.stderr);
    assert_eq!((outcome.exit_code, outcome.stdout), (0, b"argument\n".to_vec()), "{errors}");
    let changed = outcome.updated_workspace.unwrap();
    let files: Vec<&str> = changed.files.iter().map(|file| file.rel_path.as_str()).collect();
    assert_eq!(files, ["in.txt", "out.txt"]);
}

#[tokio::test]
async fn only_a_session_with_a_signed_artifact_shares_the_gpu() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = daemon(tmp.path()).await;
    let signed = Some(AttestationProfile::SignedArtifactOnly);
    let ran = host.run_exec_on_host(&on_gpu(sh("echo ran"), "cuda", signed.clone())).await.unwrap();
    assert_eq!(ran.stdout, b"ran\n", "{}", String::from_utf8_lossy(&ran.stderr));

    let confidential = AttestationProfile::HardwareTeeQuote { tee_kind: "sev-snp".into() };
    for (attestation, backend, why) in [
        (None, "cuda", "does not say how its session is attested"),
        (Some(confidential), "cuda", "ConfidentialWorkload"),
        (Some(AttestationProfile::SignedWorkerQuote), "cuda", "PoolNotTrusted"),
        (signed.clone(), "metal", "NoEligibleDevice"),
        (signed.clone(), "nvidia", "no sandbox shows such a GPU"),
    ] {
        let request = on_gpu(sh("echo ran"), backend, attestation);
        let refused = host.run_exec_on_host(&request).await;
        assert!(
            matches!(&refused, Err(FabricError::Unsupported(message)) if message.contains(why)),
            "{request:?}: {refused:?}"
        );
    }

    let mut without_gpu = (*host.host_caps).clone();
    without_gpu.gpus = Vec::new();
    host.host_caps = Arc::new(without_gpu);
    let refused = host.run_exec_on_host(&on_gpu(sh("echo ran"), "cuda", signed)).await;
    assert!(
        matches!(&refused, Err(FabricError::Unsupported(message)) if message.contains("NoEligibleDevice")),
        "{refused:?}"
    );
}
