//! Clones of a warm microVM of `core.vmm`.
//!
//! It needs what `i6_free_page_hints` needs, a guest kernel with the driver for `vmgenid` and ext4 as well, and `mke2fs`.
#![cfg(unix)]

mod core_vmm_guest;

use std::collections::BTreeSet;
use std::fs;

use conformance_tests::guest_disk::make_root_file_system;
use core_vmm_guest::{Node, path_from};
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};
use fabric_schema::guest_rpc::TEMPLATE_READY_PATH;

const MEMORY: u64 = 512 << 20;
/// A file on the disk of a guest, one in its workspace and one in its memory.
const FILES: [&str; 3] = ["/root/note", "/workspace/note", "/run/note"];
/// Draws random numbers all the time.
const DRAWER: &str = "(while :; do head -c 16 /dev/urandom | md5sum >> /run/drawn; sleep 0.05; done) > /dev/null 2>&1 &";
/// Waits until it has drawn 40 more, and prints the last 20 of them.
const DRAWN: &str = "enough=$(($(wc -l < /run/drawn) + 40)); while [ $(wc -l < /run/drawn) -lt $enough ]; do sleep 0.1; done; tail -n 20 /run/drawn";
/// How often the kernel drew new random numbers because the VMM said that the guest is a copy.
const FORKS: &str = "dmesg | grep -c 'crng reseeded due to virtual machine fork' || true";

/// Write `text` to each of [`FILES`] in the microVM `vm`.
async fn note(node: &Node, vm: &str, text: &str) {
    node.sh(vm, &format!("for file in {}; do echo {text} > $file; done; sync", FILES.join(" "))).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs of core.vmm: see the head of this file"]
async fn clones_go_on_from_a_template_as_guests_of_their_own() {
    let assets = tempfile::tempdir().unwrap();
    let disk = make_root_file_system(assets.path(), &path_from("FABRIC_TEST_BUSYBOX"));
    let node = Node::start("example-host").await;
    let warm = node.boot("warm", MEMORY, Some(&disk)).await;
    let show = format!("cat {}", FILES.join(" "));
    node.sh(&warm, DRAWER).await;
    note(&node, &warm, "captured").await;

    let capture = async || node.ask(DaemonControlReq::VmCaptureTemplate { vm: "warm".into() }).await;
    let answer = capture().await;
    let DaemonControlResp::Error { message } = &answer else { panic!("{answer:?}") };
    assert!(message.contains(TEMPLATE_READY_PATH), "{message}");
    node.sh(&warm, &format!("touch {TEMPLATE_READY_PATH}")).await;
    let answer = capture().await;
    let DaemonControlResp::VmTemplate { template, .. } = answer else { panic!("{answer:?}") };
    let state = node.dir.path().join("state");
    assert!(!state.join("core-vmm").join(&warm).join("template").exists(), "the store has all of it");

    // The one that was captured goes on, and what it does then is not in the template.
    node.sh(&warm, DRAWN).await;
    note(&node, &warm, "later").await;

    let mut clones = Vec::new();
    for name in ["first", "second"] {
        let answer = node.ask(DaemonControlReq::VmScaleFrom { template: template.clone(), vm_name: name.into() }).await;
        let DaemonControlResp::VmInfo(info) = answer else { panic!("{answer:?}") };
        assert_eq!((info.vm_name.as_deref(), info.runtime_id.as_str()), (Some(name), "core.vmm"));
        // Before the next one starts, so that it would see what this one wrote if they shared anything.
        assert_eq!(node.sh(&info.vm_id_hex, &show).await, "captured\n".repeat(FILES.len()), "{name}");
        note(&node, &info.vm_id_hex, name).await;
        clones.push((name, info.vm_id_hex));
    }
    for (name, id) in &clones {
        assert_eq!(node.sh(id, &show).await, format!("{name}\n").repeat(FILES.len()));
        // Its network gives it an address again.
        node.sh(id, "ip -4 address show dev eth0 | grep 'inet '").await;
    }
    assert_eq!(node.sh(&warm, &show).await, "later\n".repeat(FILES.len()));

    // The workload goes on in each without a start, and each draws numbers of its own.
    let (mut drawn, mut machines) = (BTreeSet::new(), BTreeSet::new());
    for (_, id) in &clones {
        drawn.extend(node.sh(id, DRAWN).await.lines().map(str::to_owned));
        machines.insert(node.sh(id, "cat /etc/machine-id").await);
        assert_eq!(node.sh(id, FORKS).await, "1\n");
    }
    assert_eq!((drawn.len(), machines.len()), (40, 2), "{drawn:?} {machines:?}");
    assert_eq!(node.sh(&warm, FORKS).await, "0\n");

    // The disk of a clone goes with it.
    let disks = || fs::read_dir(state.join("disks")).unwrap().count();
    assert_eq!(disks(), clones.len());
    for (_, id) in clones {
        let stopped = node.ask(DaemonControlReq::VmStop { vm_id_hex: id }).await;
        assert_eq!(stopped, DaemonControlResp::Ack);
    }
    assert_eq!(disks(), 0);
}
