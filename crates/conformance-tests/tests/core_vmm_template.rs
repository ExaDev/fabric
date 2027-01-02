//! Clones of a warm microVM of `core.vmm`.
//!
//! It needs what `i6_free_page_hints` needs, a guest kernel with the driver for `vmgenid` and ext4 as well, and `mke2fs`.
#![cfg(unix)]

mod core_vmm_guest;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Duration;

use conformance_tests::guest_disk::make_root_file_system;
use conformance_tests::held_files::{GO_ON, HOLD, WENT_ON};
use core_vmm_guest::{Node, path_from};
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};
use fabric_schema::guest_rpc::TEMPLATE_READY_PATH;
use fabric_vmm::core_vmm::requests::RAM_FILE;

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

/// For each process that has the memory file of a guest mapped, its number and how many bytes of the file it has changed and so has for itself.
fn own_bytes_of_mapped_memories() -> BTreeMap<u32, u64> {
    let mut own = BTreeMap::new();
    for process in fs::read_dir("/proc").unwrap() {
        let process = process.unwrap();
        let Ok(number) = process.file_name().to_string_lossy().parse() else { continue };
        // One that has ended meanwhile.
        let Ok(mappings) = fs::read_to_string(process.path().join("smaps")) else { continue };
        let of_memory: Vec<&str> = mappings.lines().skip_while(|line| !line.contains(RAM_FILE)).collect();
        // The lines on a mapping are between the one with its file and the one with the next, which has addresses.
        let is_header = |line: &str| line.split(' ').next().is_some_and(|word| word.contains('-'));
        let mut kib = 0;
        let mut counts = false;
        for line in &of_memory {
            if is_header(line) {
                counts = line.contains(RAM_FILE);
            } else if let Some(size) = line.strip_prefix("Anonymous:").filter(|_| counts) {
                kib += size.trim().trim_end_matches(" kB").parse::<u64>().unwrap();
            }
        }
        if !of_memory.is_empty() {
            own.insert(number, kib << 10);
        }
    }
    own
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
    node.sh(&warm, HOLD).await;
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
        assert_eq!(node.sh(&info.vm_id_hex, GO_ON).await, WENT_ON, "{name} has other files open than its template");
        clones.push((name, info.vm_id_hex));
    }
    for (name, id) in &clones {
        assert_eq!(node.sh(id, &show).await, format!("{name}\n").repeat(FILES.len()));
        // Its network gives it an address again.
        node.sh(id, "ip -4 address show dev eth0 | grep 'inet '").await;
    }
    assert_eq!(node.sh(&warm, &show).await, "later\n".repeat(FILES.len()));
    assert_eq!(node.sh(&warm, GO_ON).await, WENT_ON, "a clone changed the files of its template");

    // The workload goes on in each without a start, and each draws numbers of its own.
    let (mut drawn, mut machines) = (BTreeSet::new(), BTreeSet::new());
    for (_, id) in &clones {
        drawn.extend(node.sh(id, DRAWN).await.lines().map(str::to_owned));
        machines.insert(node.sh(id, "cat /etc/machine-id").await);
        assert_eq!(node.sh(id, FORKS).await, "1\n");
    }
    assert_eq!((drawn.len(), machines.len()), (40, 2), "{drawn:?} {machines:?}");
    assert_eq!(node.sh(&warm, FORKS).await, "0\n");

    // A clone has only what it wrote to as memory of its own.
    if cfg!(target_os = "linux") {
        let own = own_bytes_of_mapped_memories();
        assert_eq!(own.len(), clones.len(), "{own:?}");
        assert!(own.values().all(|&bytes| bytes > 0 && bytes < MEMORY / 2), "{own:?} of {MEMORY}");
        println!("memory={MEMORY} own={own:?}");
    }
    // They go on without the template, of which nothing stays on the host.
    let left = || ["templates", "checkpoints/snapshots/chunks"].map(|dir| fs::read_dir(state.join(dir)).unwrap().count());
    assert!(left().iter().all(|&files| files > 0), "{:?}", left());
    let retired = node.ask(DaemonControlReq::VmRetireTemplate { template }).await;
    assert_eq!(retired, DaemonControlResp::Ack);
    let removed = async {
        while left() != [0, 0] {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), removed).await.unwrap_or_else(|_| panic!("{:?} stay", left()));
    for (name, id) in &clones {
        assert_eq!(node.sh(id, &show).await, format!("{name}\n").repeat(FILES.len()));
    }

    // The disk of a clone goes with it.
    let disks = || fs::read_dir(state.join("disks")).unwrap().count();
    assert_eq!(disks(), clones.len());
    for (_, id) in clones {
        let stopped = node.ask(DaemonControlReq::VmStop { vm_id_hex: id }).await;
        assert_eq!(stopped, DaemonControlResp::Ack);
    }
    assert_eq!(disks(), 0);
}

/// The benchmark of gate I6 for the memory of a host: what twenty guests from one template take of it, beyond the one copy that they share.
#[tokio::test(flavor = "multi_thread")]
#[cfg(target_os = "linux")]
#[ignore = "boots microVMs of core.vmm: see the head of this file"]
async fn i6_twenty_clones_together_take_less_memory_than_their_template() {
    const CLONES: usize = 20;

    let assets = tempfile::tempdir().unwrap();
    let disk = make_root_file_system(assets.path(), &path_from("FABRIC_TEST_BUSYBOX"));
    let node = Node::start("example-host").await;
    let warm = node.boot("warm", MEMORY, Some(&disk)).await;
    // Something that every guest uses and none changes, as the files of a system are. Zeros would take no memory in any case.
    node.sh(&warm, &format!("head -c {} /dev/urandom > /run/library; sha256sum /run/library > /run/sum; touch {TEMPLATE_READY_PATH}", MEMORY / 8)).await;
    let answer = node.ask(DaemonControlReq::VmCaptureTemplate { vm: "warm".into() }).await;
    let DaemonControlResp::VmTemplate { template, .. } = answer else { panic!("{answer:?}") };
    let ended = node.ask(DaemonControlReq::VmStop { vm_id_hex: warm }).await;
    assert_eq!(ended, DaemonControlResp::Ack);

    let mut stopped = BTreeSet::new();
    for number in 0..CLONES {
        let request = DaemonControlReq::VmScaleFrom { template: template.clone(), vm_name: format!("clone-{number}") };
        let answer = node.ask(request).await;
        let DaemonControlResp::VmInfo(info) = answer else { panic!("clone {number}: {answer:?}") };
        node.sh(&info.vm_id_hex, "sha256sum -c /run/sum").await;
        // It keeps its memory without its processors, which the emulated host has too few of for all clones.
        let running: Vec<_> = own_bytes_of_mapped_memories().into_keys().filter(|process| !stopped.contains(process)).collect();
        let [process] = running[..] else { panic!("clone {number} is one of {running:?}") };
        let stop = std::process::Command::new("sh").args(["-c", "kill -STOP $0", &process.to_string()]).status().unwrap();
        assert!(stop.success(), "{stop}");
        stopped.insert(process);
    }

    let own = own_bytes_of_mapped_memories();
    assert_eq!(own.len(), CLONES, "{own:?}");
    let together: u64 = own.values().sum();
    println!("{CLONES} clones of {MEMORY} bytes have {together} bytes of their own");
    assert!(own.values().all(|&bytes| bytes > 0) && together < MEMORY, "{own:?} of {MEMORY}");
}
