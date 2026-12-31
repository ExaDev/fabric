//! The benchmark of gate I6 for free-page hints: how much of the memory of a microVM a live migration sends when the guest has used most of it and let go of it again.
//!
//! It needs a host with ARM64 processors that runs `core.vmm`, and the paths of these in the environment: `FABRIC_TEST_FABRICD` with `fabric-vmm-worker` beside it, `FABRIC_TEST_KERNEL` with virtio-vsock, virtio-balloon and virtio-fs, `FABRIC_TEST_BUSYBOX`, and a static build of `fabric-guest-init` in `FABRIC_TEST_GUEST_INIT`. Two daemons on it stand for two hosts.
#![cfg(unix)]

mod core_vmm_guest;
mod core_vmm_pair;

use conformance_tests::held_files::{GO_ON, HOLD, WENT_ON};
use core_vmm_pair::start_pair;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};

const MIB: u64 = 1 << 20;
const MEMORY: u64 = 1024 * MIB;
/// How much of its memory the guest fills with random bytes, which nothing can compress or share, and lets go of. It is far more than the kernel and the agent use.
const FREED: u64 = 256 * MIB;
/// The size of the pages that a migration counts.
const PAGE: u64 = 4096;
/// Has a deleted file of the workspace open that is larger than what a move carries.
const HOLD_LARGE: &str = "(exec 3>/workspace/large; rm /workspace/large; head -c 4194304 /dev/zero >&3; touch /run/large; while :; do sleep 1; done) > /dev/null 2>&1 & \
    while [ ! -e /run/large ]; do sleep 0.1; done";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM of core.vmm: see the head of this file"]
async fn a_migration_does_not_send_what_the_guest_let_go_of() {
    let (source, target) = start_pair().await;

    let vm = source.boot("mover", MEMORY, None).await;
    let mount = format!("mkdir /tmp/work && mount -t tmpfs -o size={} tmpfs /tmp/work", 2 * FREED);
    source.sh(&vm, &mount).await;
    let random = |name: &str, bytes: u64| format!("head -c {bytes} /dev/urandom > /tmp/work/{name}");
    source.sh(&vm, &random("kept", 16 * MIB)).await;
    source.sh(&vm, &format!("{} && rm /tmp/work/freed", random("freed", FREED))).await;
    let sum = "/bin/busybox sha256sum /tmp/work/kept";
    let kept = source.sh(&vm, sum).await;
    source.sh(&vm, HOLD).await;

    let moved = source.ask(DaemonControlReq::VmMigrate { vm_id_hex: vm, target_peer: "target".into() }).await;
    let DaemonControlResp::VmMigrated { new_vm_id_hex, dirty_pages_transferred, free_page_bytes, .. } = moved else {
        panic!("{moved:?}")
    };
    let sent = dirty_pages_transferred.unwrap() * PAGE;
    let free = free_page_bytes.unwrap();
    println!("memory={MEMORY} freed={FREED} hinted={free} sent={sent}");
    assert!(sent < FREED, "{sent} bytes were sent, and what the guest let go of is {FREED}");
    assert!(free > FREED, "the guest named {free} bytes, and has more than {FREED} that it does not use");
    // What it still uses went along, and so did the files that it has open.
    assert_eq!(target.sh(&new_vm_id_hex, sum).await, kept);
    assert_eq!(target.sh(&new_vm_id_hex, GO_ON).await, WENT_ON);

    // A guest that cannot move runs on where it is.
    target.sh(&new_vm_id_hex, HOLD_LARGE).await;
    let back = DaemonControlReq::VmMigrate { vm_id_hex: new_vm_id_hex.clone(), target_peer: "source".into() };
    let refused = target.ask(back).await;
    let DaemonControlResp::Error { message } = &refused else { panic!("{refused:?}") };
    assert!(message.contains("deleted files open"), "{message}");
    assert_eq!(target.sh(&new_vm_id_hex, sum).await, kept);
}
