//! What the memory of a guest of `core.vmm` goes through on a running hypervisor: it goes back to the host and is taken again, leaves and returns, is swapped, is read from an image of the host, and moves.
//!
//! It needs what `i6_free_page_hints` needs, a guest kernel with ext4, virtio-mem and virtio-pmem with DAX as well, and `mke2fs`. It runs on Linux and on macOS, where `fabricd` and `fabric-vmm-worker` need the entitlement `com.apple.security.hypervisor`.
#![cfg(unix)]

mod core_vmm_guest;
mod core_vmm_pair;

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use conformance_tests::guest_disk::make_root_file_system;
use conformance_tests::step::{STEP_LIMIT, ends_within};
use core_vmm_guest::{Node, path_from};
use core_vmm_pair::start_pair;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp};
use fabric_schema::arm64_state::CoreVmmSnapshot;
use fabric_vmm::core_vmm::driver::call_worker;
use fabric_vmm::core_vmm::requests::STATE_FILE;
use fabric_vmm::core_vmm::{CoreVmmBootSpec, CoreVmmDriver, CoreVmmWorkerReq, CoreVmmWorkerResp};
use fabric_vmm::initramfs::CpioBuilder;

const MIB: u64 = 1 << 20;
const MEMORY: u64 = 512 * MIB;
/// How much memory the tests move between the guest and the host. It is far more than the kernel and the agent use.
const BLOCK: u64 = 256 * MIB;
/// The size of the file that a guest keeps while its memory comes and goes.
const KEPT: u64 = 16 * MIB;
const PAUSE: Duration = Duration::from_millis(200);
/// Prints the digest of the file that follows it.
const SUM: &str = "/bin/busybox sha256sum <";

/// Wait until `look` returns something.
async fn eventually<T, F: Future<Output = Option<T>>>(what: &str, look: impl Fn() -> F) -> T {
    let found = async {
        loop {
            if let Some(found) = look().await {
                return found;
            }
            tokio::time::sleep(PAUSE).await;
        }
    };
    ends_within(STEP_LIMIT, &what, found).await
}

/// The socket on which the worker of the microVM `vm` takes requests. `fabricd` puts it in the directory of the microVM, or in `/tmp` where the path would be too long for a socket.
fn worker_socket(node: &Node, vm: &str) -> PathBuf {
    let own = node.dir.path().join("state/core-vmm").join(vm).join("api.sock");
    if own.exists() { own } else { PathBuf::from(format!("/tmp/fcv-{}-api.sock", &vm[..12])) }
}

fn tell(socket: &Path, request: &CoreVmmWorkerReq) {
    let answer = call_worker(socket, request).unwrap();
    assert!(matches!(answer, CoreVmmWorkerResp::Ack), "{request:?}: {answer:?}");
}

/// The bytes that the balloon holds, and those that are plugged in.
fn memory_status(socket: &Path) -> (u64, u64) {
    match call_worker(socket, &CoreVmmWorkerReq::MemoryStatus).unwrap() {
        CoreVmmWorkerResp::MemoryStatus { plugged_bytes, balloon_bytes, .. } => (balloon_bytes, plugged_bytes),
        other => panic!("{other:?}"),
    }
}

/// How much memory of this host the only worker of `node` has.
#[cfg(target_os = "linux")]
fn host_memory(node: &Node) -> u64 {
    let parent = format!("PPid:\t{}", node.fabricd.id());
    let children = fs::read_dir("/proc").unwrap().filter_map(|process| {
        let process = process.unwrap().path();
        // One that has ended meanwhile, or is none.
        let status = fs::read_to_string(process.join("status")).ok()?;
        let is_worker = status.lines().any(|line| line == parent) && status.starts_with("Name:\tfabric-vmm");
        is_worker.then_some(process)
    });
    let [worker] = &children.collect::<Vec<_>>()[..] else { panic!("the node does not have one worker") };
    let memory = fs::read_to_string(worker.join("smaps_rollup")).unwrap();
    let resident = memory.lines().find_map(|line| line.strip_prefix("Rss:")).unwrap();
    resident.trim().trim_end_matches(" kB").parse::<u64>().unwrap() << 10
}

/// How much memory of this host the only worker of `node` has. The resident size would still count what the worker has told the system that it may reuse.
#[cfg(target_os = "macos")]
fn host_memory(node: &Node) -> u64 {
    let children = Command::new("pgrep").args(["-P", &node.fabricd.id().to_string(), "fabric-vmm"]).output().unwrap();
    let children = String::from_utf8(children.stdout).unwrap();
    let [worker] = &children.lines().collect::<Vec<_>>()[..] else { panic!("the node does not have one worker") };
    let report = Command::new("footprint").args(["--format", "bytes", worker]).output().unwrap();
    let report = String::from_utf8(report.stdout).unwrap();
    let after = report.split("Footprint: ").nth(1).unwrap_or_else(|| panic!("{report}"));
    after.split(' ').next().unwrap().parse().unwrap()
}

/// Give the guest a file system in memory with a file that has to stay as it is, and return the digest of that.
async fn keep_a_file(node: &Node, vm: &str, bytes: u64) -> String {
    node.sh(vm, &format!("mkdir -p /tmp/work && mount -t tmpfs -o size={} tmpfs /tmp/work", 4 * BLOCK)).await;
    node.sh(vm, &format!("head -c {bytes} /dev/urandom > /tmp/work/kept && {SUM} /tmp/work/kept")).await
}

async fn kept(node: &Node, vm: &str) -> String {
    node.sh(vm, &format!("{SUM} /tmp/work/kept")).await
}

/// Let the guest fill `bytes` of its memory with copies of the file that it keeps, and see that it reads there what it wrote. It compares one MiB of each copy, a later one of the file each time, because an emulated processor takes minutes for all of them.
async fn use_memory(node: &Node, vm: &str, bytes: u64) {
    let copies = bytes / KEPT;
    let parts = KEPT / MIB;
    node.sh(vm, &format!("for copy in $(/bin/busybox seq {copies}); do cat /tmp/work/kept; done > /tmp/work/used")).await;
    let digest_of = async |file: &str, first: &str| {
        let part = format!("/bin/busybox dd if=/tmp/work/{file} bs={MIB} count=1 skip=$(({first} + copy % {parts})) 2> /dev/null");
        node.sh(vm, &format!("for copy in $(/bin/busybox seq 0 {}); do {part}; done | /bin/busybox md5sum", copies - 1)).await
    };
    let written = digest_of("kept", "0").await;
    assert_eq!(digest_of("used", &format!("copy * {parts}")).await, written);
}

async fn resize(node: &Node, name: &str, memory_bytes: u64) {
    let answer = node.ask(DaemonControlReq::VmResizeLive { vm_name: name.into(), vcpus: 1, memory_bytes }).await;
    assert!(!matches!(answer, DaemonControlResp::Error { .. }), "{answer:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM of core.vmm: see the head of this file"]
async fn memory_that_the_balloon_takes_goes_to_the_host_and_comes_back() {
    let node = Node::start("example-host").await;
    let vm = node.boot("giver", MEMORY, None).await;
    let socket = worker_socket(&node, &vm);
    let digest = keep_a_file(&node, &vm, KEPT).await;
    use_memory(&node, &vm, BLOCK).await;
    node.sh(&vm, "rm /tmp/work/used").await;
    // The host does not learn of this from the guest alone.
    let used = host_memory(&node);

    tell(&socket, &CoreVmmWorkerReq::SetBalloon { inflate_bytes: BLOCK });
    let given = eventually("the host to have the memory", || async {
        Some(host_memory(&node)).filter(|now| now + BLOCK / 2 < used)
    });
    let given = given.await;
    assert_eq!(kept(&node, &vm).await, digest);

    tell(&socket, &CoreVmmWorkerReq::SetBalloon { inflate_bytes: 0 });
    let available = "awk '/MemAvailable/ { print $2 * 1024 }' /proc/meminfo";
    eventually("the guest to have the memory", || async {
        node.sh(&vm, available).await.trim().parse::<u64>().ok().filter(|&bytes| bytes > BLOCK)
    })
    .await;
    use_memory(&node, &vm, BLOCK).await;
    println!("balloon: used={used} given={given} again={}", host_memory(&node));
    assert_eq!(kept(&node, &vm).await, digest);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM of core.vmm: see the head of this file"]
async fn memory_that_is_unplugged_goes_to_the_host_and_comes_back() {
    /// How much of what the guest uses cannot be in the memory that it always has.
    const BEYOND: u64 = 64 * MIB;
    let assets = tempfile::tempdir().unwrap();
    let disk = make_root_file_system(assets.path(), &path_from("FABRIC_TEST_BUSYBOX"));
    let node = Node::start("example-host").await;
    let vm = node.boot_with("giver", MEMORY, Some(&disk), 1, true).await;
    let socket = worker_socket(&node, &vm);
    let digest = keep_a_file(&node, &vm, KEPT).await;
    let resized = async |bytes: u64| {
        resize(&node, "giver", MEMORY + bytes).await;
        eventually("the memory to have its new size", || async { (memory_status(&socket).1 == bytes).then_some(()) }).await;
    };
    resized(BLOCK).await;
    use_memory(&node, &vm, MEMORY + BEYOND).await;
    node.sh(&vm, "rm /tmp/work/used").await;
    let used = host_memory(&node);

    resized(0).await;
    let given = host_memory(&node);
    assert!(given + BEYOND < used, "the host has {given} bytes in use after {used}");
    assert_eq!(kept(&node, &vm).await, digest);

    resized(BLOCK).await;
    use_memory(&node, &vm, MEMORY + BEYOND).await;
    println!("virtio-mem: used={used} given={given} again={}", host_memory(&node));
    assert_eq!(kept(&node, &vm).await, digest);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM of core.vmm: see the head of this file"]
async fn pages_of_a_guest_leave_and_return_while_it_uses_its_disk() {
    /// Spread over the memory, so that some are in use by the kernel, the disk and the agent.
    const PAGES: u64 = 64;
    /// Writes a file, reads it from the disk again and compares, all the time.
    const DISK_USER: &str = "(while :; do cat /tmp/work/kept > /root/copy; sync; echo 3 > /proc/sys/vm/drop_caches; if busybox cmp -s /tmp/work/kept /root/copy; then echo good; else echo bad; fi >> /run/copies; done) > /dev/null 2>&1 &";
    let assets = tempfile::tempdir().unwrap();
    let disk = make_root_file_system(assets.path(), &path_from("FABRIC_TEST_BUSYBOX"));
    let node = Node::start("example-host").await;
    let vm = node.boot("pager", MEMORY, Some(&disk)).await;
    let digest = keep_a_file(&node, &vm, 4 * MIB).await;
    node.sh(&vm, DISK_USER).await;
    let copies = async || {
        let copies = node.sh(&vm, "cat /run/copies 2>/dev/null || true").await;
        assert!(!copies.contains("bad"), "the disk or the memory lost something: {copies}");
        copies.lines().count()
    };

    let mut returned = 0;
    for page in 0..PAGES {
        let offset_bytes = page * (MEMORY / PAGES);
        match node.ask(DaemonControlReq::VmTestLevel0Paging { vm_id_hex: vm.clone(), offset_bytes }).await {
            DaemonControlResp::VmLevel0Paging { roundtrip_ok, detail, .. } => {
                assert!(roundtrip_ok, "the page at {offset_bytes} came back with something else: {detail}");
                returned += 1;
            }
            // A page that a device uses, or that the guest gave away, does not leave.
            DaemonControlResp::Error { message } => assert!(message.contains("refusing eviction"), "{message}"),
            other => panic!("{other:?}"),
        }
    }
    println!("paging: {returned} of {PAGES} pages left and returned");
    assert!(returned > PAGES / 2, "only {returned} of {PAGES} pages left");
    let before = copies().await;
    eventually("the guest to use its disk after that", || async { (copies().await > before + 1).then_some(()) }).await;
    assert_eq!(kept(&node, &vm).await, digest);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM of core.vmm: see the head of this file"]
async fn a_guest_swaps_across_a_pause_and_a_restore() {
    /// The memory of the guest, and the size of each of the parts of a file that does not fit in it.
    const SMALL: u64 = 256 * MIB;
    const PART: u64 = 64 * MIB;
    /// As much as the guest has memory, of which the kernel and the agent need some too.
    const PARTS: u64 = SMALL / PART;
    /// The least that is in swap then.
    const SWAPPED: u64 = PART / 2;
    let (source, target) = start_pair().await;
    let vm = source.boot("swapper", SMALL, None).await;
    eventually("the guest to have its swap", || async {
        source.sh(&vm, "cat /proc/swaps").await.lines().nth(1).map(|_| ())
    })
    .await;
    let swapped = async |node: &Node, vm: &str| {
        node.sh(vm, "awk 'NR == 2 { print $4 }' /proc/swaps").await.trim().parse::<u64>().unwrap() << 10
    };
    keep_a_file(&source, &vm, PART).await;
    for part in 2..=PARTS {
        source.sh(&vm, &format!("head -c {PART} /dev/urandom >> /tmp/work/kept")).await;
        println!("swap: {} bytes after part {part}", swapped(&source, &vm).await);
    }
    let digest = kept(&source, &vm).await;
    let before = swapped(&source, &vm).await;
    assert!(before > SWAPPED, "the guest has only {before} bytes in swap");

    // Reads through all of it, so that a pause finds requests on their way.
    let reader = format!("(while :; do {SUM} /tmp/work/kept >> /run/read; done) > /dev/null 2>&1 &");
    source.sh(&vm, &reader).await;
    let socket = worker_socket(&source, &vm);
    for _ in 0..5 {
        tell(&socket, &CoreVmmWorkerReq::Pause);
        tokio::time::sleep(PAUSE).await;
        tell(&socket, &CoreVmmWorkerReq::Resume);
        tokio::time::sleep(PAUSE).await;
    }
    assert_eq!(kept(&source, &vm).await, digest);

    // A move is a snapshot at the source and a restore at the target.
    let moved = source.ask(DaemonControlReq::VmMigrate { vm_id_hex: vm, target_peer: "target".into() }).await;
    let DaemonControlResp::VmMigrated { new_vm_id_hex: vm, .. } = moved else { panic!("{moved:?}") };
    let after = swapped(&target, &vm).await;
    println!("swap: before={before} after={after}");
    assert!(after > SWAPPED / 2, "the guest has only {after} bytes in swap at the target");
    assert_eq!(kept(&target, &vm).await, digest);
    let read = target.sh(&vm, "cat /run/read").await;
    assert!(read.lines().count() > 0 && read.lines().all(|line| line == digest.trim()), "{read}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM of core.vmm: see the head of this file"]
async fn a_guest_goes_there_and_back_with_its_processors_and_its_clock() {
    const VCPUS: usize = 2;
    let (source, target) = start_pair().await;
    let mut vm = source.boot_with("traveller", MEMORY, None, VCPUS as u32, false).await;
    // Each processor needs its timer interrupts for this, and writes the time that it sees, in hundredths of a second.
    for cpu in 0..VCPUS {
        source.sh(&vm, &format!("(busybox taskset -c {cpu} sh -c 'while :; do read up idle < /proc/uptime; echo ${{up%.*}}${{up#*.}} >> /run/clock-{cpu}; sleep 0.05; done') > /dev/null 2>&1 &")).await;
    }
    let clocks = async |node: &Node, vm: &str| {
        let mut clocks = Vec::new();
        for cpu in 0..VCPUS {
            // The last line may be half written.
            let lines = node.sh(vm, &format!("sed '$d' /run/clock-{cpu}")).await;
            clocks.push(lines.lines().map(|line| line.parse::<u64>().unwrap()).collect::<Vec<_>>());
        }
        clocks
    };
    let boot_id = source.sh(&vm, "cat /proc/sys/kernel/random/boot_id").await;

    for (from, to, name) in [(&source, &target, "target"), (&target, &source, "source")] {
        // It begins before the guest is first asked for its clocks and ends after it is last asked, because each answer can take seconds.
        let began = Instant::now();
        let before = clocks(from, &vm).await;
        let moved = from.ask(DaemonControlReq::VmMigrate { vm_id_hex: vm, target_peer: name.into() }).await;
        let DaemonControlResp::VmMigrated { new_vm_id_hex, pause_ms, restore_ms, live_precopy, .. } = moved else {
            panic!("{moved:?}")
        };
        vm = new_vm_id_hex;
        assert_eq!(live_precopy, Some(true));
        assert_eq!(to.sh(&vm, "cat /proc/sys/kernel/random/boot_id").await, boot_id);
        eventually("every processor to go on", || async {
            let now = clocks(to, &vm).await;
            now.iter().zip(&before).all(|(now, before)| now.len() > before.len() + 20).then_some(())
        })
        .await;
        let after = clocks(to, &vm).await;
        let whole = u64::try_from(began.elapsed().as_millis() / 10).unwrap();
        for (cpu, clock) in after.iter().enumerate() {
            assert!(clock.is_sorted(), "the clock of processor {cpu} went back");
            let of_this_move = &clock[before[cpu].len() - 1..];
            let gap = of_this_move.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap();
            println!("move to {name}: processor {cpu} saw a gap of {gap} hundredths, pause_ms={pause_ms:?} restore_ms={restore_ms:?}");
            let since = of_this_move[of_this_move.len() - 1] - of_this_move[0];
            assert!(since <= whole + 100, "the clock of processor {cpu} went on by {since} in {whole} hundredths of a second");
        }
    }
}

/// An ext4 image with blocks as large as the pages of the guest, which DAX needs, and the file `note` in it.
fn make_image(dir: &Path, content: &str) -> PathBuf {
    let tree = dir.join("image");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("note"), content).unwrap();
    let image = dir.join("image.ext4");
    let mut command = Command::new("mke2fs");
    command.args(["-q", "-t", "ext4", "-F", "-b", "4096", "-d"]).arg(&tree).arg(&image).arg("16M");
    assert!(command.status().unwrap().success());
    image
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM of core.vmm: see the head of this file"]
async fn a_guest_reads_an_image_of_the_host_and_goes_only_where_pages_have_its_size() {
    /// Reads the image again and again, from the host and not from a copy in the guest.
    const INIT: &str = "#!/bin/busybox sh
busybox mount -t proc proc /proc
busybox mount -t devtmpfs dev /dev
busybox mount -t ext4 -o ro,dax /dev/pmem0 /image || echo no image
busybox grep /image /proc/mounts
round=0
while :; do
  round=$((round + 1))
  echo \"round $round: $(busybox cat /image/note)\"
  busybox sleep 1
done
";
    const NOTE: &str = "from the host";
    // The path of a socket has to be short, which the default directory of macOS leaves no room for.
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let at = |name: &str| dir.path().join(name);
    let mut archive = CpioBuilder::new();
    for name in ["bin", "dev", "image", "proc"] {
        archive.add_dir(name, 0o755);
    }
    archive.add_file("bin/busybox", 0o755, fs::read(path_from("FABRIC_TEST_BUSYBOX")).unwrap());
    archive.add_file("init", 0o755, INIT.into());
    fs::write(at("initrd"), archive.finish().unwrap()).unwrap();
    let image = make_image(dir.path(), NOTE);
    let path = |path: &Path| path.display().to_string();
    let spec = |log: &str| CoreVmmBootSpec {
        kernel_path: path(&path_from("FABRIC_TEST_KERNEL")),
        initrd_path: Some(path(&at("initrd"))),
        cmdline: "console=ttyAMA0 panic=-1 rdinit=/init".into(),
        vcpus: 1,
        memory_bytes: MEMORY,
        disk_path: None,
        disk_readonly: false,
        workspace_dir: None,
        vsock_socket: None,
        net_socket: None,
        serial_log: Some(path(&at(log))),
        guest_cid: 3,
        enable_vsock: false,
        use_mmio_timer_24mhz: true,
        max_vcpus: None,
        max_memory_bytes: None,
        swap_bytes: None,
        dax_image_path: Some(path(&image)),
        dax_window_max: 64 * MIB,
        pool_limits: None,
        elasticity: None,
    };
    let rounds = |log: &str| {
        let log = fs::read_to_string(at(log)).unwrap_or_default();
        log.lines().filter(|line| line.contains("round ") && line.trim_end().ends_with(NOTE)).count()
    };
    let has_rounds = async |log: &str| {
        let waited = async {
            while rounds(log) <= 2 {
                tokio::time::sleep(PAUSE).await;
            }
        };
        if tokio::time::timeout(STEP_LIMIT, waited).await.is_err() {
            panic!("the guest does not read the image, {log}: {}", fs::read_to_string(at(log)).unwrap_or_default());
        }
    };

    let driver = CoreVmmDriver::new(path_from("FABRIC_TEST_FABRICD").with_file_name("fabric-vmm-worker"));
    driver.boot("reader", &at("reader.sock"), spec("reader.log")).await.unwrap();
    has_rounds("reader.log").await;
    let log = fs::read_to_string(at("reader.log")).unwrap();
    assert!(log.contains("dax=always"), "{log}");

    let saved = at("saved");
    let answer = call_worker(&at("reader.sock"), &CoreVmmWorkerReq::Snapshot { out_dir: path(&saved) }).unwrap();
    assert!(matches!(answer, CoreVmmWorkerResp::SnapshotDone { .. }), "{answer:?}");
    driver.stop("reader").await.unwrap();
    driver.restore("again", &at("again.sock"), &saved, spec("again.log"), (true, None)).await.unwrap();
    has_rounds("again.log").await;
    driver.stop("again").await.unwrap();

    // The snapshot of a host that differs from this one only in the size of its pages.
    let mut snapshot: CoreVmmSnapshot = minicbor::decode(&fs::read(saved.join(STATE_FILE)).unwrap()).unwrap();
    let source = &mut snapshot.source_profile;
    (source.os, source.host_page_size) =
        if source.host_page_size == 4096 { ("macos".into(), 16_384) } else { ("linux".into(), 4096) };
    fs::write(saved.join(STATE_FILE), minicbor::to_vec(&snapshot).unwrap()).unwrap();
    let refused = driver.restore("elsewhere", &at("elsewhere.sock"), &saved, spec("elsewhere.log"), (true, None)).await;
    let refused = refused.unwrap_err().to_string();
    assert!(refused.contains("requires host DAX off"), "{refused}");
    driver.stop("elsewhere").await.unwrap();
}
