//! What the warm microVM of a peer shows its commands of the root file system of the microVM that hands them over.

use std::fs;
use std::time::Duration;

use crate::support::{APP, Fleet, until};

/// How long the two commands of the last step take at most.
const ENDS_WITHIN: Duration = Duration::from_secs(180);

/// A file in the root file system of the microVM that hands the commands over, which is on its durable disk.
const SESSION: &str = "/session.txt";

/// Make `content` the content of [`SESSION`], as a new file in its place, and get it to the disk of the microVM.
async fn change(fleet: &Fleet, app: &str, content: &str) {
    fleet.app.sh(app, &format!("echo {content} > {SESSION}.new && mv {SESSION}.new {SESSION} && sync")).await;
}

/// The id of the warm microVM of the peer, which has to run.
async fn warm_vm(fleet: &Fleet) -> String {
    fleet.peer.vm_named(&format!("warm-exec-{APP}")).await.expect("the peer has no warm microVM")
}

/// The snapshots of the root file system that the microVM `warm` has mounted, as the names of their directories.
async fn snapshots(fleet: &Fleet, warm: &str) -> String {
    fleet.peer.sh(warm, "ls /run/fabric/rootfs | tr '\\n' ' '").await.trim_end().to_string()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn a_warm_microvm_shows_later_snapshots_of_the_root_file_system_without_a_restart() {
    let fleet = Fleet::start().await;
    let app = fleet.app_id().await;
    let show = format!("cat {SESSION}");

    // The first command boots the microVM on a disk of its own, which no mount serves.
    change(&fleet, &app, "one").await;
    let ran = fleet.offload(&app, None, None, &show).await;
    assert_eq!((ran.exit_code, ran.stdout.as_str()), (0, "one\n"), "{ran:?}");
    let warm = warm_vm(&fleet).await;
    assert_eq!(snapshots(&fleet, &warm).await, "");

    // The first later snapshot is a new mount.
    change(&fleet, &app, "two").await;
    let ran = fleet.offload(&app, None, None, &show).await;
    assert_eq!((ran.exit_code, ran.stdout.as_str()), (0, "two\n"), "{ran:?}");
    assert_eq!(warm_vm(&fleet).await, warm, "the microVM restarted");
    assert_eq!(snapshots(&fleet, &warm).await, "0");

    // The ones after it switch the mount that is there, which the kernel gets to forget what it has of the old one.
    change(&fleet, &app, "three").await;
    let ran = fleet.offload(&app, None, None, &show).await;
    assert_eq!((ran.exit_code, ran.stdout.as_str()), (0, "three\n"), "{ran:?}");
    assert_eq!(warm_vm(&fleet).await, warm, "the microVM restarted");
    assert_eq!(snapshots(&fleet, &warm).await, "0");

    // A command that runs keeps the snapshot that it started on, and the next one gets a mount of its own.
    let held = fleet.peer.warm_workspace(APP).join("held");
    let release = fleet.peer.warm_workspace(APP).join("release");
    let hold = format!("exec 3< {SESSION}; : > /workspace/held; while [ ! -e /workspace/release ]; do sleep 1; done; cat <&3");
    let meanwhile = async {
        until("the earlier command", || held.exists()).await;
        change(&fleet, &app, "four").await;
        let later = fleet.offload(&app, None, None, &show).await;
        let mounts = snapshots(&fleet, &warm).await;
        fs::write(&release, "").unwrap();
        (later, mounts)
    };
    let both = tokio::time::timeout(ENDS_WITHIN, async { tokio::join!(fleet.offload(&app, None, None, &hold), meanwhile) });
    let (earlier, (later, mounts)) = both.await.expect("the commands did not end");
    assert_eq!((later.exit_code, later.stdout.as_str()), (0, "four\n"), "{later:?}");
    assert_eq!((earlier.exit_code, earlier.stdout.as_str()), (0, "three\n"), "{earlier:?}");
    assert_eq!(warm_vm(&fleet).await, warm, "the microVM restarted");
    assert_eq!(mounts, "0 1");
}
