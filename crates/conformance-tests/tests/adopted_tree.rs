//! I4: a daemon tells of every change that the owner of a host makes in a directory that was adopted. The kernel tells of each, and a comparison of the files before and after only of what is still different.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use conformance_tests::step::{STEP_LIMIT, ends_within};
use fabric_adopt::{ADOPTION_GRANT_AAD, AdoptionGrant};
use fabric_node::daemon::{DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, send_daemon_request};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use tempfile::TempDir;

/// How long macOS can take to tell of a change is not said anywhere, so the test looks until it has.
const PAUSE: Duration = Duration::from_millis(50);

/// A daemon that has adopted a directory.
struct Adopted {
    daemon: FabricDaemon,
    state: TempDir,
    tree: TempDir,
}

impl Adopted {
    /// Adopt a directory with what `fill` puts there.
    async fn new(fill: impl FnOnce(&Path)) -> Self {
        let (state, tree) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fill(tree.path());
        let daemon = FabricDaemon::start(DaemonConfig {
            state_dir: state.path().to_path_buf(),
            node_name: "example-host".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: state.path().join("fabricd.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();
        let adopted = Self { daemon, state, tree };
        let now = BootTime::now();
        let grant = AdoptionGrant {
            path_or_socket: adopted.host_path(),
            allow_socket: false,
            issued_at_boot: now,
            expires_at_boot: now.saturating_add_ms(600_000),
        };
        let identity = adopted.daemon.identity();
        let payload = minicbor::to_vec(&grant).unwrap();
        let grant = CoseSign1Envelope::sign_ed25519(&identity.signing_key(), identity.host_id, None, payload, ADOPTION_GRANT_AAD).unwrap();
        let answer = adopted
            .ask(DaemonControlReq::AdoptPath { host_path: adopted.host_path(), grant_cbor: minicbor::to_vec(&grant).unwrap() })
            .await;
        assert!(matches!(answer, DaemonControlResp::Adopted { .. }), "{answer:?}");
        adopted
    }

    fn host_path(&self) -> String {
        self.tree.path().to_str().unwrap().to_owned()
    }

    async fn ask(&self, request: DaemonControlReq) -> DaemonControlResp {
        send_daemon_request(&self.state.path().join("fabricd.sock"), &request).await.unwrap()
    }

    /// Ask the daemon what changed until it has named all of `paths`.
    async fn tells_of(&self, paths: &[&str]) {
        let mut missing: BTreeSet<&str> = paths.iter().copied().collect();
        let named = async {
            while !missing.is_empty() {
                let answer = self.ask(DaemonControlReq::AdoptWatch { host_path: self.host_path() }).await;
                let DaemonControlResp::Mutations(changed) = answer else { panic!("{answer:?}") };
                missing.retain(|path| !changed.iter().any(|one| one == path));
                tokio::time::sleep(PAUSE).await;
            }
        };
        ends_within(STEP_LIMIT / 10, &paths, named).await;
    }
}

impl Drop for Adopted {
    fn drop(&mut self) {
        self.daemon.shutdown();
    }
}

#[tokio::test]
async fn a_change_that_was_undone_before_anybody_looked_is_told() {
    let adopted = Adopted::new(|tree| {
        fs::create_dir(tree.join("src")).unwrap();
        fs::write(tree.join("src/main.rs"), "first").unwrap();
    })
    .await;
    let tree = adopted.tree.path();

    fs::write(tree.join("src/main.rs"), "second").unwrap();
    fs::write(tree.join("src/main.rs"), "first").unwrap();
    fs::write(tree.join("lock"), "held").unwrap();
    fs::remove_file(tree.join("lock")).unwrap();
    adopted.tells_of(&["src/main.rs", "lock"]).await;

    // A directory that was made later is watched from the next look on.
    fs::create_dir(tree.join("new")).unwrap();
    adopted.tells_of(&["new"]).await;
    fs::write(tree.join("new/lock"), "held").unwrap();
    fs::remove_file(tree.join("new/lock")).unwrap();
    adopted.tells_of(&["new/lock"]).await;
}
