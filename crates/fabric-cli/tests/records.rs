//! `fabric records` as an operator runs it against a daemon.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fabric_node::daemon::{DaemonConfig, FabricDaemon};
use fabric_schema::otel::OtelSignalKind;

async fn records(dir: &Path, args: &[&str]) -> Output {
    let (dir, args): (PathBuf, Vec<String>) = (dir.into(), args.iter().map(|arg| (*arg).into()).collect());
    tokio::task::spawn_blocking(move || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fabric"));
        command.arg("--state-dir").arg(&dir).arg("--socket").arg(dir.join("node.sock"));
        command.arg("records").args(args).output().unwrap()
    })
    .await
    .unwrap()
}

fn text(output: &Output) -> &str {
    assert!(output.status.success(), "{output:?}");
    std::str::from_utf8(&output.stdout).unwrap().trim()
}

#[tokio::test(flavor = "multi_thread")]
async fn records_are_read_with_a_grant_for_them() {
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
    daemon
        .telemetry()
        .record_structured(OtelSignalKind::Logs, Some([7; 16]), None, "node", "hello", false, BTreeMap::new())
        .await
        .unwrap();
    let trace = "07".repeat(16);

    let own = records(dir.path(), &["telemetry", "example-host", "--trace", &trace]).await;
    assert!(text(&own).ends_with("vm=none component=node event=hello error=false"), "{own:?}");

    let grant = records(dir.path(), &["grant", "example-host", "--permission", "otel.read", "--hours", "1"]).await;
    let grant = text(&grant);
    let read = records(dir.path(), &["telemetry", "example-host", "--trace", &trace, "--grant", grant]).await;
    assert_eq!(text(&read), text(&own));
    let refused = records(dir.path(), &["audit", "example-host", "--grant", grant]).await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("audit.read"), "{refused:?}");
    assert_eq!(text(&records(dir.path(), &["audit", "example-host"]).await), "");
}
