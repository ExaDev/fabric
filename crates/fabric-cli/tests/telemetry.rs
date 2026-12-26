//! `fabric telemetry` as an operator runs it against a daemon.
#![cfg(unix)]

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use fabric_node::daemon::{DaemonConfig, FabricDaemon};

async fn fabric(dir: &Path, args: &[&str], input: &'static str) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fabric"));
    command.arg("--state-dir").arg(dir).arg("--socket").arg(dir.join("node.sock")).args(args);
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    tokio::task::spawn_blocking(move || {
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

async fn text(dir: &Path, args: &[&str], input: &'static str) -> String {
    let output = fabric(dir, args, input).await;
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_collector_is_named_shown_and_left() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let daemon = FabricDaemon::start(DaemonConfig {
        state_dir: dir.join("node"),
        node_name: "example-host".into(),
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        socket_path: dir.join("node.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let host: String = daemon.identity().host_id.0.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(text(dir, &["telemetry", "export"], "").await, "no collector");
    let export_to = ["telemetry", "export-to", "collector", "--link", "metered"];
    let refused = fabric(dir, &export_to, "").await;
    assert!(!refused.status.success(), "a route that is not there");

    let put = [
        "egress", "put", "collector", "--server", "collector.example", "--gateway", &host, "--holder",
        &host, "--threshold", "1",
    ];
    assert_eq!(text(dir, &put, "made-up-credential\n").await, "done");
    assert_eq!(text(dir, &export_to, "").await, "done");
    let shown = text(dir, &["telemetry", "export"], "").await;
    let mut lines = shown.lines();
    let first = lines.next().unwrap();
    assert!(first.starts_with("collector https://collector.example "), "{shown}");
    assert_eq!(text(dir, &["telemetry", "report-quota", "example-uplink", "1024"], "").await, "done");
    let reported = text(dir, &["telemetry", "export"], "").await;
    assert!(reported.contains("\nquota of example-uplink: 1024 bytes"), "{reported}");
    let signals: Vec<_> = lines.map(|line| line.split(' ').next().unwrap()).collect();
    assert_eq!(signals, ["Traces", "Metrics", "Logs", "Profiles"]);

    assert_eq!(text(dir, &["telemetry", "stop-export"], "").await, "done");
    assert_eq!(text(dir, &["telemetry", "export"], "").await, "no collector");
}
