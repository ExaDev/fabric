//! `fabric drain --borrow` plans on the ledger of `fabricd`, reached through its control socket, and lends only where credit would be minted.
//!
//! Every plan request asks for the same units from the same joined peers, and the caps admit those units, so a refusal can only come from the owner rule: it is the one thing that changes between cases.
#![cfg(unix)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;

use fabric_node::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, send_daemon_request,
};
use fabric_schema::cose::{BorrowAllocation, BorrowDrainPlan};
use fabric_schema::identity::HostId;

const UNITS: i64 = 50;

/// A running daemon with the state directory and control socket it owns.
struct Node {
    daemon: FabricDaemon,
    state_dir: tempfile::TempDir,
}

impl Node {
    async fn start(name: &str) -> Self {
        let state_dir = tempfile::tempdir().unwrap();
        let daemon = FabricDaemon::start(DaemonConfig {
            state_dir: state_dir.path().to_path_buf(),
            node_name: name.into(),
            listen_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            socket_path: state_dir.path().join("fabricd.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();
        Self { daemon, state_dir }
    }

    fn host(&self) -> HostId {
        self.daemon.identity().host_id
    }

    fn socket(&self) -> PathBuf {
        self.state_dir.path().join("fabricd.sock")
    }

    /// Records `owner` as the owner of `host` in this daemon's own ledger, the only one it plans against.
    fn record_owner(&self, host: &Node, owner: &str) {
        self.daemon.ledger().set_owner_principal(host.host(), owner).unwrap();
    }
}

/// Joins `lenders` to `drainer`, so the drainer lists them as its peers.
async fn join_all(drainer: &Node, lenders: &[&Node]) {
    for lender in lenders {
        drainer.daemon.enroll_peer(lender.host()).await.unwrap();
        lender.daemon.enroll_peer(drainer.host()).await.unwrap();
        drainer.daemon.join_peer(&lender.daemon.listen_addr().to_string()).await.unwrap();
    }
    let status = match send_daemon_request(&drainer.socket(), &DaemonControlReq::Status).await.unwrap() {
        DaemonControlResp::Status(status) => status,
        other => panic!("unexpected status response: {other:?}"),
    };
    assert_eq!(status.peers.len(), lenders.len(), "every lender must be a joined peer");
}

enum Outcome {
    Planned(BorrowDrainPlan),
    Denied(String),
}

async fn plan(drainer: &Node) -> Outcome {
    match send_daemon_request(&drainer.socket(), &DaemonControlReq::PlanBorrowDrain { units: UNITS })
        .await
        .unwrap()
    {
        DaemonControlResp::BorrowDrainPlan(plan) => Outcome::Planned(plan),
        DaemonControlResp::Error { message } => Outcome::Denied(message),
        other => panic!("unexpected plan response: {other:?}"),
    }
}

fn expect_denied(outcome: Outcome, case: &str) {
    match outcome {
        Outcome::Denied(message) => {
            assert!(message.contains("drain --borrow denied"), "{case}: {message}");
        }
        Outcome::Planned(plan) => panic!("{case}: a plan was made: {plan:?}"),
    }
}

fn expect_plan(outcome: Outcome, drainer: &Node, lender: &Node, case: &str) {
    match outcome {
        Outcome::Planned(plan) => assert_eq!(
            plan,
            BorrowDrainPlan {
                draining_host: drainer.host(),
                total_borrowed: UNITS,
                allocations: vec![BorrowAllocation {
                    lender_host_id: lender.host(),
                    borrow_units: UNITS,
                }],
            },
            "{case}"
        ),
        Outcome::Denied(message) => panic!("{case}: refused: {message}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plan_lends_only_where_credit_would_be_minted() {
    let drainer = Node::start("drainer").await;
    let credited = Node::start("credited").await;
    let same_owner = Node::start("same-owner").await;
    join_all(&drainer, &[&credited, &same_owner]).await;

    expect_denied(plan(&drainer).await, "no owner is known");

    drainer.record_owner(&drainer, "alice");
    expect_denied(plan(&drainer).await, "the lenders' owners are unknown");

    drainer.record_owner(&credited, "bob");
    expect_plan(plan(&drainer).await, &drainer, &credited, "a lender of another owner, beside one of unknown owner");

    drainer.record_owner(&same_owner, "alice");
    expect_plan(plan(&drainer).await, &drainer, &credited, "a lender of the draining owner is skipped");

    drainer.record_owner(&credited, "alice");
    expect_denied(plan(&drainer).await, "every lender has the draining host's owner");

    drainer.record_owner(&credited, "bob");
    expect_plan(plan(&drainer).await, &drainer, &credited, "an owner recorded again takes effect");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_of_unknown_owner_borrows_from_no_one() {
    let drainer = Node::start("drainer").await;
    let lender = Node::start("lender").await;
    join_all(&drainer, &[&lender]).await;

    drainer.record_owner(&lender, "bob");
    expect_denied(plan(&drainer).await, "the draining host's owner is unknown");

    drainer.record_owner(&drainer, "alice");
    expect_plan(plan(&drainer).await, &drainer, &lender, "the same lender once the draining owner is known");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cli_prints_the_plan_of_the_daemon_and_reports_its_refusal() {
    let drainer = Node::start("drainer").await;
    let lender = Node::start("lender").await;
    join_all(&drainer, &[&lender]).await;
    let socket = drainer.socket();
    let state = drainer.state_dir.path().to_path_buf();

    let run = move |json: bool| {
        let socket = socket.clone();
        let state = state.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_fabric"));
                cmd.arg("--state-dir").arg(&state).arg("--socket").arg(&socket);
                if json {
                    cmd.arg("--json");
                }
                cmd.args(["drain", "--borrow", "--units", &UNITS.to_string()]).output().unwrap()
            })
            .await
            .unwrap()
        }
    };

    let refused = run(false).await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("drain --borrow denied"));

    drainer.record_owner(&drainer, "alice");
    drainer.record_owner(&lender, "bob");
    let text = run(false).await;
    assert!(text.status.success(), "{}", String::from_utf8_lossy(&text.stderr));
    let text = String::from_utf8_lossy(&text.stdout).into_owned();
    assert!(text.contains(&format!("total_borrowed={UNITS} peers=1")), "{text}");
    let lender_hex: String = lender.host().0.iter().map(|b| format!("{b:02x}")).collect();
    assert!(text.contains(&format!("lender={lender_hex} units={UNITS}")), "{text}");

    let json = run(true).await;
    assert!(json.status.success(), "{}", String::from_utf8_lossy(&json.stderr));
    let planned: BorrowDrainPlan = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(planned.total_borrowed, UNITS);
    assert_eq!(
        planned.allocations,
        vec![BorrowAllocation { lender_host_id: lender.host(), borrow_units: UNITS }]
    );
}
