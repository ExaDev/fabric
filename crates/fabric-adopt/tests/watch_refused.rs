//! A directory that the kernel does not watch is not adopted, because nobody would be told of its changes.
#![cfg(target_os = "linux")]

use std::process::Command;

use ed25519_dalek::SigningKey;
use fabric_adopt::{ADOPTION_GRANT_AAD, AdoptionGrant, FabricAdoptBridge};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_traits::{AdoptionPosture, FabricError, HostAdoptionBridge};

/// Set in the process for which the kernel makes no watcher.
const INSIDE: &str = "FABRIC_TEST_NO_WATCHERS";

#[tokio::test]
async fn a_directory_that_cannot_be_watched_is_not_adopted() {
    if std::env::var_os(INSIDE).is_none() {
        // The limit is that of a user namespace, so it holds for no other process.
        let status = Command::new("unshare")
            .args(["--user", "--map-root-user", "sh", "-ec", "echo 0 > /proc/sys/user/max_inotify_instances; exec \"$0\" --nocapture"])
            .arg(std::env::current_exe().unwrap())
            .env(INSIDE, "1")
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let (key, now) = (SigningKey::from_bytes(&[3; 32]), BootTime::now());
    let grant = AdoptionGrant {
        path_or_socket: path.to_owned(),
        allow_socket: false,
        issued_at_boot: now,
        expires_at_boot: now.saturating_add_ms(600_000),
    };
    let signer = HostId(key.verifying_key().to_bytes());
    let signed = CoseSign1Envelope::sign_ed25519(&key, signer, None, minicbor::to_vec(&grant).unwrap(), ADOPTION_GRANT_AAD).unwrap();
    let bridge = FabricAdoptBridge::default();
    bridge.authorize_grant(&signed, &key.verifying_key(), now).unwrap();

    let adopted = bridge.adopt_path(path, AdoptionPosture::ReconcileEager).await;
    assert!(matches!(&adopted, Err(FabricError::Transport(why)) if why.contains("inotify")), "{adopted:?}");
    assert!(matches!(bridge.watch_external_mutations(path).await, Err(FabricError::NotFound(_))));
}
