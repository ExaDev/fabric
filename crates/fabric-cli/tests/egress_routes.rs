//! `fabric egress` as an operator runs it against a daemon.
#![cfg(unix)]

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use fabric_node::daemon::{DaemonConfig, FabricDaemon};

async fn fabric(dir: &Path, args: &[&str], input: &'static str) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fabric"));
    command
        .arg("--state-dir")
        .arg(dir)
        .arg("--socket")
        .arg(dir.join("node.sock"))
        .arg("egress")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    tokio::task::spawn_blocking(move || {
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_is_added_shown_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = FabricDaemon::start(DaemonConfig {
        state_dir: dir.path().join("node"),
        node_name: "example-host".into(),
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        socket_path: dir.path().join("node.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let host: String = daemon.identity().host_id.0.iter().map(|byte| format!("{byte:02x}")).collect();
    let put = [
        "put", "forge", "--server", "forge.example", "--base-path", "/team", "--vm", "builder",
        "--gateway", &host, "--holder", &host, "--threshold", "1",
    ];

    let refused = fabric(dir.path(), &put, "\n").await;
    assert!(!refused.status.success(), "a route without a credential");
    let added = fabric(dir.path(), &put, "made-up\n").await;
    assert!(added.status.success(), "{added:?}");

    let shown = fabric(dir.path(), &["list"], "").await;
    let shown = String::from_utf8(shown.stdout).unwrap();
    assert_eq!(shown.trim(), "forge https://forge.example/team vms=builder");

    let removed = fabric(dir.path(), &["remove", "forge"], "").await;
    assert!(removed.status.success(), "{removed:?}");
    let shown = fabric(dir.path(), &["list"], "").await;
    assert_eq!(String::from_utf8(shown.stdout).unwrap().trim(), "");
}
