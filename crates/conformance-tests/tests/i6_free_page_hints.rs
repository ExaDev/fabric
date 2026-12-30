//! The benchmark of gate I6 for free-page hints: how much of the memory of a microVM a live migration sends when the guest has used most of it and let go of it again.
//!
//! It needs a host with ARM64 processors that runs `core.vmm`, and the paths of these in the environment: `FABRIC_TEST_FABRICD` with `fabric-vmm-worker` beside it, `FABRIC_TEST_KERNEL` with virtio-vsock, virtio-balloon and virtio-fs, `FABRIC_TEST_BUSYBOX`, and a static build of `fabric-guest-init` in `FABRIC_TEST_GUEST_INIT`. Two daemons on it stand for two hosts.
#![cfg(unix)]

mod core_vmm_guest;

use core_vmm_guest::Node;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, DaemonStatusReport};

const MIB: u64 = 1 << 20;
const MEMORY: u64 = 1024 * MIB;
/// How much of its memory the guest fills with random bytes, which nothing can compress or share, and lets go of. It is far more than the kernel and the agent use.
const FREED: u64 = 256 * MIB;
/// The size of the pages that a migration counts.
const PAGE: u64 = 4096;

async fn status(node: &Node) -> DaemonStatusReport {
    match node.ask(DaemonControlReq::Status).await {
        DaemonControlResp::Status(status) => status,
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM of core.vmm: see the head of this file"]
async fn a_migration_does_not_send_what_the_guest_let_go_of() {
    let (source, target) = (Node::start("source").await, Node::start("target").await);
    for (node, peer) in [(&source, &target), (&target, &source)] {
        let host_id_hex = status(peer).await.host_id_hex;
        let request = DaemonControlReq::EnrollPeer { host_id_hex, owner: None, signed: None, fabric: None };
        let answer = node.ask(request).await;
        assert!(matches!(answer, DaemonControlResp::EnrolledPeers(_)), "{answer:?}");
    }
    let joined = source.ask(DaemonControlReq::JoinPeer { addr: status(&target).await.listen_addr }).await;
    assert!(matches!(joined, DaemonControlResp::Joined(_)), "{joined:?}");

    let vm = source.boot("mover", MEMORY, None).await;
    let mount = format!("mkdir /tmp/work && mount -t tmpfs -o size={} tmpfs /tmp/work", 2 * FREED);
    source.sh(&vm, &mount).await;
    let random = |name: &str, bytes: u64| format!("head -c {bytes} /dev/urandom > /tmp/work/{name}");
    source.sh(&vm, &random("kept", 16 * MIB)).await;
    source.sh(&vm, &format!("{} && rm /tmp/work/freed", random("freed", FREED))).await;
    let sum = "/bin/busybox sha256sum /tmp/work/kept";
    let kept = source.sh(&vm, sum).await;

    let moved = source.ask(DaemonControlReq::VmMigrate { vm_id_hex: vm, target_peer: "target".into() }).await;
    let DaemonControlResp::VmMigrated { new_vm_id_hex, dirty_pages_transferred, free_page_bytes, .. } = moved else {
        panic!("{moved:?}")
    };
    let sent = dirty_pages_transferred.unwrap() * PAGE;
    let free = free_page_bytes.unwrap();
    println!("memory={MEMORY} freed={FREED} hinted={free} sent={sent}");
    assert!(sent < FREED, "{sent} bytes were sent, and what the guest let go of is {FREED}");
    assert!(free > FREED, "the guest named {free} bytes, and has more than {FREED} that it does not use");
    // What it still uses went along.
    assert_eq!(target.sh(&new_vm_id_hex, sum).await, kept);
}
