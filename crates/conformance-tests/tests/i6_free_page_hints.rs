//! The benchmark of gate I6 for free-page hints: how much of the memory of a microVM a live migration sends when the guest has used most of it and let go of it again.
//!
//! It needs a host with ARM64 processors that runs `core.vmm`, and the paths of these in the environment: `FABRIC_TEST_FABRICD` with `fabric-vmm-worker` beside it, `FABRIC_TEST_KERNEL` with virtio-vsock, virtio-balloon and virtio-fs, `FABRIC_TEST_BUSYBOX`, and a static build of `fabric-guest-init` in `FABRIC_TEST_GUEST_INIT`. Two daemons on it stand for two hosts.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use conformance_tests::step::{EMULATED_GUEST_LIMIT, STEP_LIMIT, ends_within};
use fabric_node::bundle::build_guest_initrd_cpio_with_extras;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, DaemonStatusReport, send_daemon_request};
use fabric_schema::runtime::RuntimeId;
use tempfile::TempDir;

const MIB: u64 = 1 << 20;
const MEMORY: u64 = 1024 * MIB;
/// How much of its memory the guest fills with random bytes, which nothing can compress or share, and lets go of. It is far more than the kernel and the agent use.
const FREED: u64 = 256 * MIB;
/// The size of the pages that a migration counts.
const PAGE: u64 = 4096;
const TRIES: u32 = 150;
const PAUSE: Duration = Duration::from_millis(100);

fn path_from(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

/// A `fabricd` of its own, which ends with the test.
struct Node {
    dir: TempDir,
    fabricd: Child,
}

impl Drop for Node {
    fn drop(&mut self) {
        drop(self.fabricd.kill());
        drop(self.fabricd.wait());
    }
}

impl Node {
    async fn start(name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let fabricd = Command::new(path_from("FABRIC_TEST_FABRICD"))
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .arg("--socket")
            .arg(dir.path().join("fabricd.sock"))
            .args(["--listen", "127.0.0.1:0", "--node-name", name, "--ssh-proxy-listen", "off"])
            .args(["--guest-agent-limit", EMULATED_GUEST_LIMIT])
            .env("FABRIC_ID", conformance_tests::TEST_FABRIC)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let node = Self { dir, fabricd };
        for _ in 0..TRIES {
            if send_daemon_request(&node.socket(), &DaemonControlReq::Status).await.is_ok() {
                return node;
            }
            tokio::time::sleep(PAUSE).await;
        }
        panic!("fabricd {name} does not answer");
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("fabricd.sock")
    }

    async fn ask(&self, request: DaemonControlReq) -> DaemonControlResp {
        ends_within(STEP_LIMIT, &request, send_daemon_request(&self.socket(), &request)).await.unwrap()
    }

    async fn status(&self) -> DaemonStatusReport {
        match self.ask(DaemonControlReq::Status).await {
            DaemonControlResp::Status(status) => status,
            other => panic!("{other:?}"),
        }
    }

    async fn boot(&self, initrd: &Path) -> String {
        let request = DaemonControlReq::VmBootInteractive {
            kernel_path: path_from("FABRIC_TEST_KERNEL").display().to_string(),
            initrd_path: Some(initrd.display().to_string()),
            cmdline: "panic=-1".into(),
            vcpus: 1,
            memory_bytes: MEMORY,
            runtime_id: Some(RuntimeId::CORE_VMM.into()),
            workspace_dir: None,
            enable_rosetta: false,
            vm_name: Some("mover".into()),
            rootfs_image: None,
            persistent: None,
            unmodified: None,
            enable_gpu: None,
            network_namespace: None,
        };
        match self.ask(request).await {
            DaemonControlResp::VmInfo(info) => info.vm_id_hex,
            other => panic!("{other:?}"),
        }
    }

    /// What the shell script prints in the microVM `vm`. It has to succeed.
    async fn sh(&self, vm: &str, script: &str) -> String {
        let request = DaemonControlReq::VmExec {
            vm_id_hex: vm.into(),
            argv: ["/bin/sh", "-ec", script].map(Into::into).to_vec(),
            cwd: Some("/".into()),
            env: vec![("PATH".into(), "/usr/sbin:/usr/bin:/sbin:/bin".into())],
            stdin: Vec::new(),
            exec_id: None,
            process: None,
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        };
        match self.ask(request).await {
            DaemonControlResp::GuestExec { exit_code: 0, stdout, .. } => String::from_utf8(stdout).unwrap(),
            other => panic!("{script}: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM of core.vmm: see the head of this file"]
async fn a_migration_does_not_send_what_the_guest_let_go_of() {
    let (source, target) = (Node::start("source").await, Node::start("target").await);
    for (node, peer) in [(&source, &target), (&target, &source)] {
        let host_id_hex = peer.status().await.host_id_hex;
        let request = DaemonControlReq::EnrollPeer { host_id_hex, owner: None, signed: None, fabric: None };
        let answer = node.ask(request).await;
        assert!(matches!(answer, DaemonControlResp::EnrolledPeers(_)), "{answer:?}");
    }
    let joined = source.ask(DaemonControlReq::JoinPeer { addr: target.status().await.listen_addr }).await;
    assert!(matches!(joined, DaemonControlResp::Joined(_)), "{joined:?}");

    let archive = build_guest_initrd_cpio_with_extras(
        &path_from("FABRIC_TEST_GUEST_INIT"),
        &path_from("FABRIC_TEST_BUSYBOX"),
        None,
        &[],
    );
    let initrd = source.dir.path().join("initrd.cpio");
    fs::write(&initrd, archive.unwrap()).unwrap();
    let vm = source.boot(&initrd).await;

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
