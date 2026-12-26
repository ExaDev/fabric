//! `fabric egress` and `fabric ingress` as an operator runs them against a daemon.
#![cfg(unix)]

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use fabric_node::daemon::{DaemonConfig, FabricDaemon};

async fn fabric(dir: &Path, args: &[&str], input: impl Into<String>) -> Output {
    let input = input.into();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fabric"));
    command
        .arg("--state-dir")
        .arg(dir)
        .arg("--socket")
        .arg(dir.join("node.sock"))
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

async fn start(dir: &Path) -> (FabricDaemon, String) {
    let daemon = FabricDaemon::start(DaemonConfig {
        state_dir: dir.join("node"),
        node_name: "example-host".into(),
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        socket_path: dir.join("node.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    let host = daemon.identity().host_id.0.iter().map(|byte| format!("{byte:02x}")).collect();
    (daemon, host)
}

async fn shown(dir: &Path, direction: &str) -> String {
    let listed = fabric(dir, &[direction, "list"], "").await;
    assert!(listed.status.success(), "{listed:?}");
    String::from_utf8(listed.stdout).unwrap().trim().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_egress_route_is_added_shown_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, host) = start(dir.path()).await;
    let put = [
        "egress", "put", "forge", "--server", "forge.example", "--base-path", "/team", "--vm", "builder",
        "--gateway", &host, "--holder", &host, "--threshold", "1",
    ];

    let refused = fabric(dir.path(), &put, "\n").await;
    assert!(!refused.status.success(), "a route without a credential");
    let added = fabric(dir.path(), &put, "made-up\n").await;
    assert!(added.status.success(), "{added:?}");
    assert_eq!(shown(dir.path(), "egress").await, "forge https://forge.example/team vms=builder");
    assert_eq!(shown(dir.path(), "ingress").await, "");
    let vaults = fabric(dir.path(), &["vaults"], "").await;
    let vaults = String::from_utf8(vaults.stdout).unwrap();
    assert!(vaults.starts_with("egress forge sharing 1: 1 of 1 holders"), "{vaults}");

    let removed = fabric(dir.path(), &["egress", "remove", "forge"], "").await;
    assert!(removed.status.success(), "{removed:?}");
    assert_eq!(shown(dir.path(), "egress").await, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_egress_route_takes_the_credential_of_an_adopted_agent() {
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, host) = start(dir.path()).await;
    let put = [
        "egress", "put", "forge", "--server", "forge.example", "--vm", "builder", "--gateway", &host, "--agent",
        "work-git",
    ];
    let refused = fabric(dir.path(), &put, "").await;
    assert!(!refused.status.success(), "an agent that the host did not adopt");
    let relative = fabric(dir.path(), &["egress", "adopt-agent", "work-git", "agent.sock"], "").await;
    assert!(!relative.status.success(), "a path that depends on where the daemon runs");

    for args in [&["egress", "adopt-agent", "work-git", "/run/agent.sock"][..], &put] {
        let done = fabric(dir.path(), args, "").await;
        assert!(done.status.success(), "{done:?}");
    }
    assert_eq!(shown(dir.path(), "egress").await, "forge https://forge.example vms=builder agent=work-git");
    let forgotten = fabric(dir.path(), &["egress", "forget-agent", "work-git"], "").await;
    assert!(forgotten.status.success(), "{forgotten:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ingress_route_is_added_with_the_files_that_an_authority_gives() {
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, host) = start(dir.path()).await;
    let address = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let listen = format!("{host}={address}");
    let made = rcgen::generate_simple_self_signed(["web.example".to_owned()]).unwrap();
    let certificate = dir.path().join("chain.pem");
    std::fs::write(&certificate, made.cert.pem()).unwrap();
    let plain = ["ingress", "put", "web", "--listen", &listen, "--vm", "web", "--port", "80"];
    let tls = [
        "--certificate", certificate.to_str().unwrap(), "--server-name", "web.example", "--protocol", "h2",
        "--holder", &host, "--threshold", "1",
    ];
    let tls = [&plain[..], &tls].concat();

    let other = rcgen::generate_simple_self_signed(["web.example".to_owned()]).unwrap();
    let refused = fabric(dir.path(), &tls, other.signing_key.serialize_pem()).await;
    assert!(!refused.status.success(), "the key of another certificate");
    let added = fabric(dir.path(), &tls, made.signing_key.serialize_pem()).await;
    assert!(added.status.success(), "{added:?}");
    assert_eq!(shown(dir.path(), "ingress").await, format!("web {address} (web.example) to web:80"));
    std::net::TcpStream::connect(address).unwrap();

    let replaced = fabric(dir.path(), &plain, "").await;
    assert!(replaced.status.success(), "{replaced:?}");
    assert_eq!(shown(dir.path(), "ingress").await, format!("web {address} (without TLS) to web:80"));
    assert_eq!(shown(dir.path(), "egress").await, "");

    let removed = fabric(dir.path(), &["ingress", "remove", "web"], "").await;
    assert!(removed.status.success(), "{removed:?}");
    std::net::TcpStream::connect(address).unwrap_err();
}
