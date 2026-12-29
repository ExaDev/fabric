//! Clones of a template have the disk and the workspace of it at the capture, each for itself.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};
use fabric_node::net::{FABRIC_BRIDGE_ADDRESS, FABRIC_BRIDGE_DEFAULT};
use fabric_schema::guest_rpc::TEMPLATE_READY_PATH;
use tempfile::TempDir;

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

/// The `ip` of this host behind a script that notes each interface that joins or leaves a bridge, as `<interface> <master or nomaster> <carrier>`. An interface that is up has a carrier, which is 1, while a VMM has it open.
struct NotedIp(TempDir);

impl NotedIp {
    fn new() -> Self {
        let real = Command::new("sh").args(["-c", "command -v ip"]).output().unwrap();
        let real = String::from_utf8(real.stdout).unwrap();
        let own = Self(tempfile::tempdir().unwrap());
        let script = format!(
            r#"#!/bin/sh
case "$1 $2 $4" in "link set master" | "link set nomaster")
  carrier=$(cat "/sys/class/net/$3/carrier" 2>/dev/null) || carrier=down
  echo "$3 $4 $carrier" >> '{notes}'
  if [ -e '{refusing}' ] && [ "$4 $carrier" = "master 1" ]; then echo "refused by the test" >&2; exit 1; fi
esac
exec '{real}' "$@"
"#,
            notes = own.notes().display(),
            refusing = own.refusing().display(),
            real = real.trim(),
        );
        let ip = own.0.path().join("ip");
        fs::write(&ip, script).unwrap();
        fs::set_permissions(&ip, fs::Permissions::from_mode(0o755)).unwrap();
        own
    }

    fn notes(&self) -> PathBuf {
        self.0.path().join("notes")
    }

    /// While this file is there, no interface that a VMM has open joins a bridge.
    fn refusing(&self) -> PathBuf {
        self.0.path().join("refusing")
    }

    /// A `PATH` on which this comes first.
    fn path(&self) -> PathBuf {
        PathBuf::from(format!("{}:{}", self.0.path().display(), std::env::var("PATH").unwrap()))
    }

    /// What was noted since the last call. All of it is about one interface, whose name comes first.
    fn take(&self) -> (String, Vec<String>) {
        let notes = fs::read_to_string(self.notes()).unwrap();
        fs::remove_file(self.notes()).unwrap();
        let split = notes.lines().map(|line| line.split_once(' ').unwrap());
        let (names, changes): (BTreeSet<_>, Vec<_>) =
            split.map(|(name, change)| (name.to_owned(), change.to_owned())).unzip();
        assert_eq!(names.len(), 1, "{notes}");
        (names.into_iter().next().unwrap(), changes)
    }
}

/// The names of what is in `dir`.
fn listing(dir: &Path) -> BTreeSet<PathBuf> {
    fs::read_dir(dir).into_iter().flatten().map(|entry| entry.unwrap().path()).collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of this file's crate"]
async fn a_clone_runs_off_the_bridge_at_first_and_leaves_nothing_when_it_cannot_join() {
    let _bridge = Bridge::new();
    let ip = NotedIp::new();
    let fleet = Fleet::start_with(&[("PATH", &ip.path())]).await;
    let node = &fleet.app;
    let app = fleet.app_id().await;
    node.sh(&app, &format!("touch {TEMPLATE_READY_PATH}")).await;
    let captured = node.ask(DaemonControlReq::VmCaptureTemplate { vm: app }).await;
    let DaemonControlResp::VmTemplate { template, .. } = captured else { panic!("{captured:?}") };
    let clone = async || node.ask(DaemonControlReq::VmScaleFrom { template: template.clone(), vm_name: "clone".into() }).await;
    let kept = || ["disks", "workspaces"].map(|kind| listing(&node.state().join(kind)));
    let has = |interface: &str| Path::new("/sys/class/net").join(interface).exists();
    ip.take();

    let before = kept();
    fs::write(ip.refusing(), "").unwrap();
    let answer = clone().await;
    let DaemonControlResp::Error { message } = &answer else { panic!("{answer:?}") };
    assert!(message.contains("refused by the test"), "{message}");
    let (interface, changes) = ip.take();
    let joining = ["master down", "nomaster 0", "master 1"];
    assert_eq!(changes, joining);
    assert!(!has(&interface), "{interface} is left");
    assert_eq!(kept(), before);
    assert_eq!(node.vm_named("clone").await, None);

    // Its name is free, too.
    fs::remove_file(ip.refusing()).unwrap();
    let answer = clone().await;
    assert!(matches!(answer, DaemonControlResp::VmInfo(_)), "{answer:?}");
    let (interface, changes) = ip.take();
    assert_eq!(changes, joining);
    assert!(has(&interface));
    assert_ne!(kept(), before, "a clone has files of its own");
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
