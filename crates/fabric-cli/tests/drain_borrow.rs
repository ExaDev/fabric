//! `fabric drain --borrow` plans on the ledger of `fabricd`, reached through its control socket, and lends only where credit would be minted.
//!
//! Every plan request asks for the same units from the same joined peers, and the caps admit those units, so a refusal can only come from the owner rule: it is the one thing that changes between cases.
#![cfg(unix)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fabric_node::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, send_daemon_request,
};
use fabric_schema::cose::{BorrowAllocation, BorrowDrainPlan};
use fabric_schema::identity::{HostId, PoolPath};
use fabric_schema::ownership::{MachineBudget, MachinePools};

const UNITS: i64 = 50;

/// A running daemon with the state directory and control socket it owns.
struct Node {
    daemon: FabricDaemon,
    state_dir: tempfile::TempDir,
}

impl Node {
    async fn start(name: &str) -> Self {
        Self::start_in(tempfile::tempdir().unwrap(), name).await
    }

    /// Starts on what `state_dir` already holds.
    async fn start_in(state_dir: tempfile::TempDir, name: &str) -> Self {
        let daemon = FabricDaemon::start(config(state_dir.path(), name)).await.unwrap();
        Self { daemon, state_dir }
    }

    /// Stops the daemon and starts another on the same state directory.
    async fn restart(self, name: &str) -> Self {
        self.daemon.shutdown();
        Self::start_in(self.state_dir, name).await
    }

    /// Runs the `fabric` binary against this daemon's control socket.
    async fn fabric(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fabric"));
        cmd.arg("--state-dir").arg(self.state_dir.path()).arg("--socket").arg(self.socket()).args(args);
        tokio::task::spawn_blocking(move || cmd.output().unwrap()).await.unwrap()
    }

    /// What `fabric` prints with `args`, or its error.
    async fn printed(&self, args: &[&str]) -> Result<String, String> {
        let output = self.fabric(args).await;
        if output.status.success() {
            Ok(String::from_utf8(output.stdout).unwrap().trim().to_owned())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    }

    /// Enroll `host`, which may be this host itself, as the operators of both hosts and the owner do it with `fabric`.
    async fn enroll(&self, host: &Node, owner: Option<&str>) -> Result<(), String> {
        let host_id = hex(&host.host());
        let Some(owner) = owner else {
            return self.printed(&["enroll-peer", &host_id]).await.map(|_| ());
        };
        let key_file = self.state_dir.path().join(format!("{owner}.key"));
        let key_file = key_file.to_str().unwrap();
        if !Path::new(key_file).exists() {
            let key = self.printed(&["owner", "new-key", key_file]).await?;
            self.printed(&["owner", "register", owner, "--key", &key]).await?;
        }
        let challenge = self.printed(&["owner", "challenge", &host_id]).await?;
        let proof = host.printed(&["owner", "prove", "--owner", owner, "--challenge", &challenge]).await?;
        let certificate = self
            .printed(&["owner", "certify", &host_id, "--owner", owner, "--proof", &proof, "--key-file", key_file])
            .await?;
        let signed = ["enroll-peer", &host_id, "--owner", owner, "--proof", &proof, "--certificate", &certificate];
        self.printed(&signed).await.map(|_| ())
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

fn config(state_dir: &Path, name: &str) -> DaemonConfig {
    DaemonConfig {
        state_dir: state_dir.to_path_buf(),
        node_name: name.into(),
        listen_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        socket_path: state_dir.join("fabricd.sock"),
        bootstrap_peers: Vec::new(),
    }
}

fn hex(host: &HostId) -> String {
    host.0.iter().map(|b| format!("{b:02x}")).collect()
}

/// Makes `lender` a joined peer of `drainer`, which has enrolled it already.
async fn join_enrolled(drainer: &Node, lender: &Node) {
    lender.enroll(drainer, None).await.unwrap();
    drainer.daemon.join_peer(&lender.daemon.listen_addr().to_string()).await.unwrap();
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
    let units = UNITS.to_string();
    let borrow = ["drain", "--borrow", "--units", units.as_str()];
    let borrow_json = ["--json", "drain", "--borrow", "--units", units.as_str()];

    let refused = drainer.fabric(&borrow).await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("drain --borrow denied"));

    drainer.record_owner(&drainer, "alice");
    drainer.record_owner(&lender, "bob");
    let text = drainer.fabric(&borrow).await;
    assert!(text.status.success(), "{}", String::from_utf8_lossy(&text.stderr));
    let text = String::from_utf8_lossy(&text.stdout).into_owned();
    assert!(text.contains(&format!("total_borrowed={UNITS} peers=1")), "{text}");
    assert!(text.contains(&format!("lender={} units={UNITS}", hex(&lender.host()))), "{text}");

    let json = drainer.fabric(&borrow_json).await;
    assert!(json.status.success(), "{}", String::from_utf8_lossy(&json.stderr));
    let planned: BorrowDrainPlan = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(planned.total_borrowed, UNITS);
    assert_eq!(
        planned.allocations,
        vec![BorrowAllocation { lender_host_id: lender.host(), borrow_units: UNITS }]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owners_bound_at_enrolment_decide_who_lends() {
    let drainer = Node::start("drainer").await;
    let same_owner = Node::start("same-owner").await;
    let credited = Node::start("credited").await;
    drainer.enroll(&drainer, Some("alice")).await.unwrap();
    assert_eq!(drainer.printed(&["enrolled-peers"]).await.unwrap(), "", "a host is not its own peer");
    drainer.enroll(&same_owner, Some("alice")).await.unwrap();
    drainer.enroll(&credited, Some("bob")).await.unwrap();

    join_enrolled(&drainer, &same_owner).await;
    expect_denied(plan(&drainer).await, "the only peer has the draining host's owner");

    join_enrolled(&drainer, &credited).await;
    expect_plan(plan(&drainer).await, &drainer, &credited, "a peer of another owner joined");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_enrolled_without_an_owner_neither_borrows_nor_lends_until_one_is_enrolled() {
    let drainer = Node::start("drainer").await;
    let lender = Node::start("lender").await;
    drainer.enroll(&lender, Some("bob")).await.unwrap();
    join_enrolled(&drainer, &lender).await;
    expect_denied(plan(&drainer).await, "the draining host has no owner");
    drainer.enroll(&drainer, Some("alice")).await.unwrap();
    expect_plan(plan(&drainer).await, &drainer, &lender, "both hosts have an owner");

    let drainer = Node::start("drainer").await;
    drainer.enroll(&drainer, Some("alice")).await.unwrap();
    drainer.enroll(&lender, None).await.unwrap();
    join_enrolled(&drainer, &lender).await;
    expect_denied(plan(&drainer).await, "the lender has no owner");
    drainer.enroll(&lender, Some("bob")).await.unwrap();
    expect_plan(plan(&drainer).await, &drainer, &lender, "the enrolled lender was enrolled again with an owner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrolment_never_changes_a_recorded_owner() {
    let drainer = Node::start("drainer").await;
    let lender = Node::start("lender").await;
    drainer.enroll(&drainer, Some("alice")).await.unwrap();
    drainer.enroll(&lender, Some("bob")).await.unwrap();
    join_enrolled(&drainer, &lender).await;

    let expect_refused = |outcome: Result<(), String>, case: &str| {
        let message = outcome.expect_err(case);
        assert!(message.contains("already has a certificate"), "{case}: {message}");
    };
    expect_refused(drainer.enroll(&lender, Some("alice")).await, "the lender's owner");
    expect_refused(drainer.enroll(&drainer, Some("bob")).await, "the draining host's owner");
    expect_plan(plan(&drainer).await, &drainer, &lender, "after the refusals");

    drainer.enroll(&lender, None).await.unwrap();
    expect_plan(plan(&drainer).await, &drainer, &lender, "enrolled again as a peer only");

    assert!(drainer.fabric(&["revoke-peer", &hex(&lender.host())]).await.status.success());
    expect_refused(drainer.enroll(&lender, Some("alice")).await, "the owner of a revoked lender");
    assert!(!drainer.daemon.is_peer_enrolled(&lender.host()).await, "a refused enrolment admits no peer");

    let drainer = drainer.restart("drainer").await;
    expect_refused(drainer.enroll(&lender, Some("alice")).await, "the lender's owner after a restart");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owners_outlive_the_daemon_that_recorded_them() {
    let drainer = Node::start("drainer").await;
    let lender = Node::start("lender").await;
    drainer.enroll(&drainer, Some("alice")).await.unwrap();
    drainer.enroll(&lender, Some("bob")).await.unwrap();
    join_enrolled(&drainer, &lender).await;

    let drainer = drainer.restart("drainer").await;
    drainer.daemon.join_peer(&lender.daemon.listen_addr().to_string()).await.unwrap();
    expect_plan(plan(&drainer).await, &drainer, &lender, "after a restart, with no enrolment since");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_signs_only_for_the_machine_that_accepted_it() {
    let control = Node::start("control").await;
    let joining = Node::start("joining").await;
    let host_id = hex(&joining.host());
    let key_file = control.state_dir.path().join("alice.key");
    let key_file = key_file.to_str().unwrap();
    control.printed(&["owner", "new-key", key_file]).await.unwrap();
    let written = std::fs::read(key_file).unwrap();
    control.printed(&["owner", "new-key", key_file]).await.expect_err("the file holds a key already");
    assert_eq!(std::fs::read(key_file).unwrap(), written);
    let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(key_file).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);

    let challenge = control.printed(&["owner", "challenge", &host_id]).await.unwrap();
    let proof = joining.printed(&["owner", "prove", "--owner", "alice", "--challenge", &challenge]).await.unwrap();
    let certify = async |host: &str, owner: &str| {
        control
            .printed(&["owner", "certify", host, "--owner", owner, "--proof", &proof, "--key-file", key_file])
            .await
    };
    assert!(certify(&hex(&control.host()), "alice").await.unwrap_err().contains(&host_id));
    assert!(certify(&host_id, "bob").await.unwrap_err().contains("'alice'"));
    certify(&host_id, "alice").await.unwrap();

    control.printed(&["enroll-peer", &host_id, "--owner", "alice"]).await.expect_err("nobody signed");
    assert!(!control.daemon.is_peer_enrolled(&joining.host()).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_or_a_delegate_transfers_and_revokes_a_machine() {
    let control = Node::start("control").await;
    let machine = Node::start("machine").await;
    let host_id = hex(&machine.host());
    control.enroll(&machine, Some("alice")).await.unwrap();
    let key_of = |owner: &str| control.state_dir.path().join(format!("{owner}.key")).to_str().unwrap().to_owned();
    for owner in ["bob", "carol"] {
        let key = control.printed(&["owner", "new-key", &key_of(owner)]).await.unwrap();
        control.printed(&["owner", "register", owner, "--key", &key]).await.unwrap();
    }
    let run = async |action: &str, args: &[&str], key: Option<&str>| {
        let key_file = key.map(&key_of);
        let mut line = vec!["owner", action];
        line.extend(args);
        if let Some(file) = &key_file {
            line.extend(["--key-file", file]);
        }
        control.printed(&line).await
    };
    let certificate = async || run("certificate", &[&host_id], None).await.unwrap();

    let present = certificate().await;
    let args = [host_id.as_str(), "--to", "bob", "--certificate", &present];
    let forged = run("sign-transfer", &args, Some("bob")).await.unwrap();
    assert!(run("transfer", &[&forged], None).await.unwrap_err().contains("'alice' did not sign"));
    let to_bob = run("sign-transfer", &args, Some("alice")).await.unwrap();
    run("transfer", &[&to_bob], None).await.unwrap();
    assert_eq!(certificate().await, to_bob, "bob owns the machine");
    assert!(run("transfer", &[&to_bob], None).await.is_err(), "a transfer counts once");

    let another = hex(&control.host());
    let args = [another.as_str(), "--certificate", &to_bob];
    assert!(run("sign-revocation", &args, Some("bob")).await.unwrap_err().contains(&host_id));
    let revocation = run("sign-revocation", &[&host_id, "--certificate", &to_bob], Some("carol")).await.unwrap();
    assert!(run("revoke", &[&revocation], None).await.is_err(), "carol is neither the owner nor a delegate");
    let forever = u64::MAX.to_string();
    let args = [&host_id, "--to", "carol", "--expires-at-ms", &forever, "--certificate", &to_bob];
    let delegation = run("delegate", &args, Some("bob")).await.unwrap();
    assert!(control.daemon.is_peer_enrolled(&machine.host()).await);
    run("revoke", &[&revocation, "--delegation", &delegation], None).await.unwrap();
    assert!(!control.daemon.is_peer_enrolled(&machine.host()).await);
    let refused = control.printed(&["enroll-peer", &host_id]).await.unwrap_err();
    assert!(refused.contains("revoked"), "{refused}");
}

/// What `fabric owner` printed in hex.
fn read<T: for<'b> minicbor::Decode<'b, ()>>(printed: &str) -> T {
    let bytes: Vec<u8> = (0..printed.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&printed[at..at + 2], 16).unwrap())
        .collect();
    minicbor::decode(&bytes).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_sets_the_budget_and_the_groups_of_a_machine_one_revision_at_a_time() {
    let control = Node::start("control").await;
    let machine = Node::start("machine").await;
    let host_id = hex(&machine.host());
    control.enroll(&machine, Some("alice")).await.unwrap();
    let mallory = control.state_dir.path().join("mallory.key");
    control.printed(&["owner", "new-key", mallory.to_str().unwrap()]).await.unwrap();
    let certificate = control.printed(&["owner", "certificate", &host_id]).await.unwrap();
    let alice = control.state_dir.path().join("alice.key");
    let sign = async |action: &str, key_file: &Path, args: &[&str]| {
        let mut line = vec!["owner", action, &host_id, "--certificate", &certificate];
        line.extend(["--key-file", key_file.to_str().unwrap()]);
        line.extend(args);
        control.printed(&line).await
    };
    let run = async |args: &[&str]| control.printed(&[&["owner"][..], args].concat()).await;

    assert_eq!(run(&["budget", &host_id]).await.unwrap(), "", "it has no budget");
    let limits = ["--cpu-millis", "1500", "--memory-bytes", "4096"];
    let forged = sign("sign-budget", &mallory, &limits).await.unwrap();
    assert!(run(&["set-budget", &forged]).await.unwrap_err().contains("'alice' did not sign"));
    let first = sign("sign-budget", &alice, &limits).await.unwrap();
    run(&["set-budget", &first]).await.unwrap();
    assert_eq!(run(&["budget", &host_id]).await.unwrap(), first);
    let taken_back = sign("sign-budget", &alice, &["--take-back", "--after", &first]).await.unwrap();
    run(&["set-budget", &taken_back]).await.unwrap();
    assert!(run(&["set-budget", &first]).await.is_err(), "an earlier budget is not set again");
    let (budget, _) = MachineBudget::verify(&read(&run(&["budget", &host_id]).await.unwrap())).unwrap();
    assert_eq!((budget.cpu_millis, budget.mem_bytes, budget.owner_preempt), (None, None, true));

    assert_eq!(run(&["groups", &host_id]).await.unwrap(), "", "it is in no group");
    let groups = ["--group", "pool/lab/gpu", "--group", "pool/night"];
    let signed = sign("sign-groups", &alice, &groups).await.unwrap();
    run(&["set-groups", &signed]).await.unwrap();
    let none = sign("sign-groups", &alice, &["--after", &signed]).await.unwrap();
    let present = run(&["groups", &host_id]).await.unwrap();
    let (pools, _) = MachinePools::verify(&read(&present)).unwrap();
    assert_eq!(pools.pools, ["pool/lab/gpu", "pool/night"].map(|pool| PoolPath(pool.into())));
    run(&["set-groups", &none]).await.unwrap();
    let (pools, _) = MachinePools::verify(&read(&run(&["groups", &host_id]).await.unwrap())).unwrap();
    assert!(pools.pools.is_empty(), "{pools:?}");

    let control = control.restart("control").await;
    assert_eq!(control.printed(&["owner", "budget", &host_id]).await.unwrap(), taken_back);
    assert_eq!(control.printed(&["owner", "groups", &host_id]).await.unwrap(), none);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_present_keys_of_an_owner_replace_them_and_sign() {
    let control = Node::start("control").await;
    let machine = Node::start("machine").await;
    let host_id = hex(&machine.host());
    control.enroll(&machine, Some("alice")).await.unwrap();
    let file = |name: &str| control.state_dir.path().join(format!("{name}.key")).to_str().unwrap().to_owned();
    let run = async |args: &[&str]| control.printed(&[&["owner"][..], args].concat()).await;
    let new = run(&["new-key", &file("new")]).await.unwrap();
    let present = run(&["keys", "alice"]).await.unwrap();
    let old = present.strip_prefix("1\n").expect("the keys are of epoch 1").to_owned();
    assert!(run(&["keys", "bob"]).await.unwrap_err().contains("no registered keys"));

    let replace = async |key_file: &str, epoch: &str| {
        let signed = run(&["sign-keys", "alice", "--epoch", epoch, "--key", &new, "--key-file", key_file]).await?;
        run(&["replace-keys", &signed]).await
    };
    assert!(replace(&file("new"), "2").await.is_err(), "a key that is not one of the present ones");
    assert!(replace(&file("alice"), "3").await.is_err(), "an epoch that is not the next one");
    assert_eq!(run(&["keys", "alice"]).await.unwrap(), format!("1\n{old}"));
    replace(&file("alice"), "2").await.unwrap();
    assert_eq!(run(&["keys", "alice"]).await.unwrap(), format!("2\n{new}"));

    let certificate = run(&["certificate", &host_id]).await.unwrap();
    let set_budget = async |key: &str, epoch: &str| {
        let key_file = file(key);
        let args = ["sign-budget", &host_id, "--certificate", &certificate, "--key-file", &key_file, "--keyset-epoch", epoch];
        run(&["set-budget", &run(&args).await?]).await
    };
    assert!(set_budget("alice", "1").await.is_err(), "the old key signs nothing any more");
    assert!(set_budget("alice", "2").await.is_err(), "it is not one of the new keys");
    set_budget("new", "2").await.unwrap();
}

/// A daemon from before owners wrote only `authorized_peers`, one host key a line, and skipped what followed the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_enrolled_before_owners_were_recorded_stay_enrolled_and_have_none() {
    let lender = Node::start("lender").await;
    let state_dir = tempfile::tempdir().unwrap();
    let peers = format!("# lab\n{} bob\n", hex(&lender.host()));
    std::fs::write(state_dir.path().join("authorized_peers"), peers).unwrap();

    let drainer = Node::start_in(state_dir, "drainer").await;
    join_enrolled(&drainer, &lender).await;
    drainer.enroll(&drainer, Some("alice")).await.unwrap();
    expect_denied(plan(&drainer).await, "the text after a host key is a label, not an owner");

    drainer.enroll(&lender, Some("bob")).await.unwrap();
    expect_plan(plan(&drainer).await, &drainer, &lender, "the lender was enrolled again with an owner");
}

/// Starting without the owners would let an enrolment replace them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_does_not_start_on_owners_it_cannot_read() {
    let node = Node::start("node").await;
    node.enroll(&node, Some("alice")).await.unwrap();
    let node = node.restart("node").await;
    node.daemon.shutdown();

    let owners = node.state_dir.path().join("machine_owners.cbor");
    let written = std::fs::read(&owners).unwrap();
    std::fs::write(&owners, &written[..written.len() - 1]).unwrap();
    let started = FabricDaemon::start(config(node.state_dir.path(), "node")).await;
    assert!(matches!(&started, Err(e) if e.to_string().contains("machine owners")), "{started:?}");
}
