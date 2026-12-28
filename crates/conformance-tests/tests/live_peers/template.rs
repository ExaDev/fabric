//! Clones of a template have the disk and the workspace of it at the capture, each for itself.

use std::collections::BTreeSet;
use std::process::Command;

use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};
use fabric_node::net::{FABRIC_BRIDGE_ADDRESS, FABRIC_BRIDGE_DEFAULT};
use fabric_schema::guest_rpc::TEMPLATE_READY_PATH;

use crate::support::Fleet;

/// A file on the disk of a guest, and one in its workspace.
const FILES: [&str; 2] = ["/root/note", "/workspace/note"];

/// The bridge that microVMs are on when it is there. The daemons give them addresses on it.
struct Bridge;

impl Bridge {
    fn new() -> Self {
        let run = |argv: &[&str]| assert!(Command::new("ip").args(argv).status().unwrap().success(), "ip {argv:?}");
        run(&["link", "add", FABRIC_BRIDGE_DEFAULT, "type", "bridge"]);
        let bridge = Self;
        run(&["address", "add", &format!("{FABRIC_BRIDGE_ADDRESS}/24"), "dev", FABRIC_BRIDGE_DEFAULT]);
        run(&["link", "set", FABRIC_BRIDGE_DEFAULT, "up"]);
        bridge
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        drop(Command::new("ip").args(["link", "del", FABRIC_BRIDGE_DEFAULT]).status());
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of this file's crate"]
async fn a_clone_has_an_address_of_its_own_on_the_bridge_of_the_host() {
    let _bridge = Bridge::new();
    let fleet = Fleet::start().await;
    let node = &fleet.app;
    let app = fleet.app_id().await;
    node.sh(&app, &format!("touch {TEMPLATE_READY_PATH}")).await;
    let captured = node.ask(DaemonControlReq::VmCaptureTemplate { vm: app.clone() }).await;
    let DaemonControlResp::VmTemplate { template, .. } = captured else { panic!("{captured:?}") };

    let mut guests = vec![app];
    for name in ["first", "second"] {
        let answer = node.ask(DaemonControlReq::VmScaleFrom { template: template.clone(), vm_name: name.into() }).await;
        let DaemonControlResp::VmInfo(info) = answer else { panic!("{answer:?}") };
        guests.push(info.vm_id_hex);
    }
    let mut addresses = BTreeSet::new();
    for guest in &guests {
        let shown = node.sh(guest, "ip -4 -o address show dev eth0").await;
        let found: Vec<&str> = shown.split_whitespace().skip_while(|word| *word != "inet").skip(1).take(1).collect();
        assert_eq!((shown.lines().count(), found.len()), (1, 1), "not one address on the bridge: {shown}");
        addresses.insert(found[0].to_owned());
        node.sh(guest, &format!("ping -c 1 -W 5 {FABRIC_BRIDGE_ADDRESS}")).await;
    }
    assert_eq!(addresses.len(), guests.len(), "{addresses:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of this file's crate"]
async fn a_clone_has_a_disk_and_a_workspace_of_its_own() {
    let fleet = Fleet::start().await;
    let node = &fleet.app;
    let app = fleet.app_id().await;
    let write = async |vm: &str, text: &str| {
        for file in FILES {
            node.sh(vm, &format!("echo {text} > {file}")).await;
        }
    };
    let notes = async |vm: &str| node.sh(vm, &format!("cat {}", FILES.join(" "))).await;

    // It is not synced, so the capture has to do that.
    write(&app, "warm").await;
    node.sh(&app, &format!("touch {TEMPLATE_READY_PATH}")).await;
    let captured = node.ask(DaemonControlReq::VmCaptureTemplate { vm: app.clone() }).await;
    let DaemonControlResp::VmTemplate { template, .. } = captured else { panic!("{captured:?}") };
    write(&app, "later").await;

    let clone = async |name: &str| {
        let request = DaemonControlReq::VmScaleFrom { template: template.clone(), vm_name: name.into() };
        match node.ask(request).await {
            DaemonControlResp::VmInfo(info) => info.vm_id_hex,
            other => panic!("{other:?}"),
        }
    };
    let (first, second) = (clone("first").await, clone("second").await);
    assert_eq!(notes(&first).await, "warm\nwarm\n");
    write(&first, "first").await;
    // What the guest has in memory does not hide what its disk has.
    node.sh(&first, "sync; echo 3 > /proc/sys/vm/drop_caches").await;
    node.sh(&second, "sync; echo 3 > /proc/sys/vm/drop_caches").await;
    assert_eq!(notes(&first).await, "first\nfirst\n");
    assert_eq!(notes(&second).await, "warm\nwarm\n");
    assert_eq!(notes(&app).await, "later\nlater\n");

    // The disk of a clone goes with it, and nobody else loses anything.
    let disk = node.state().join("disks").join(format!("ephemeral-{first}.ext4"));
    assert!(disk.exists());
    node.ack(DaemonControlReq::VmStop { vm_id_hex: first.clone() }).await;
    assert!(!disk.exists());
    assert_eq!(notes(&second).await, "warm\nwarm\n");
    assert_eq!(notes(&app).await, "later\nlater\n");
}
