//! A daemon that boots microVMs of `core.vmm` on this host.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use conformance_tests::process_tree::ProcessTree;
use conformance_tests::step::{EMULATED_GUEST_LIMIT, STEP_LIMIT, ends_within};
use fabric_node::bundle::build_guest_initrd_cpio_with_extras;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
use fabric_schema::runtime::RuntimeId;
use tempfile::TempDir;

const TRIES: u32 = 150;
const PAUSE: Duration = Duration::from_millis(100);

pub fn path_from(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

/// A `fabricd` of its own, which ends with the test, and its microVMs with it.
pub struct Node {
    // Before the directory, which the microVMs still use.
    /// The parent of the workers of its microVMs.
    pub fabricd: ProcessTree,
    /// Where the daemon keeps its state, in `state`.
    pub dir: TempDir,
}

impl Node {
    pub async fn start(name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut command = Command::new(path_from("FABRIC_TEST_FABRICD"));
        command
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .arg("--socket")
            .arg(dir.path().join("fabricd.sock"))
            .args(["--listen", "127.0.0.1:0", "--node-name", name, "--ssh-proxy-listen", "off"])
            .args(["--guest-agent-limit", EMULATED_GUEST_LIMIT])
            .env("FABRIC_ID", conformance_tests::TEST_FABRIC)
            .stdout(Stdio::null());
        let node = Self { fabricd: ProcessTree::spawn(&mut command), dir };
        for _ in 0..TRIES {
            if send_daemon_request(&node.socket(), &DaemonControlReq::Status).await.is_ok() {
                return node;
            }
            tokio::time::sleep(PAUSE).await;
        }
        panic!("fabricd {name}, process {}, does not answer", node.fabricd.id());
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("fabricd.sock")
    }

    pub async fn ask(&self, request: DaemonControlReq) -> DaemonControlResp {
        ends_within(STEP_LIMIT, &request, send_daemon_request(&self.socket(), &request)).await.unwrap()
    }

    /// Boot the microVM `name` with `core.vmm` and one vCPU, and return its id. It has `disk` as its root file system if it is given one.
    pub async fn boot(&self, name: &str, memory_bytes: u64, disk: Option<&Path>) -> String {
        self.boot_with(name, memory_bytes, disk, 1, false).await
    }

    /// Like [`Self::boot`], with `vcpus`. Only a persistent microVM can be given more memory later.
    pub async fn boot_with(&self, name: &str, memory_bytes: u64, disk: Option<&Path>, vcpus: u32, persistent: bool) -> String {
        let initrd = self.dir.path().join("initrd.cpio");
        let archive = build_guest_initrd_cpio_with_extras(
            &path_from("FABRIC_TEST_GUEST_INIT"),
            &path_from("FABRIC_TEST_BUSYBOX"),
            None,
            &[],
        );
        fs::write(&initrd, archive.unwrap()).unwrap();
        let request = DaemonControlReq::VmBootInteractive {
            kernel_path: path_from("FABRIC_TEST_KERNEL").display().to_string(),
            initrd_path: Some(initrd.display().to_string()),
            cmdline: "panic=-1".into(),
            vcpus,
            memory_bytes,
            runtime_id: Some(RuntimeId::CORE_VMM.into()),
            workspace_dir: None,
            enable_rosetta: false,
            vm_name: Some(name.into()),
            rootfs_image: disk.map(|disk| disk.display().to_string()),
            persistent: persistent.then_some(true),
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
    pub async fn sh(&self, vm: &str, script: &str) -> String {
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
