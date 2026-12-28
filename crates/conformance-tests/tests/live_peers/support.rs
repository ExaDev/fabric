//! Daemons that boot microVMs on this host.

use std::fs;
use std::future::Future;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use conformance_tests::process_tree::ProcessTree;
use fabric_node::bundle::build_guest_initrd_cpio_with_extras;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
use fabric_schema::exec::ProcessAttributes;
use fabric_schema::guest_rpc::GuestExecId;
use fabric_schema::runtime::RuntimeId;
use tempfile::TempDir;

const MEMORY: u64 = 512 << 20;
/// How often to look for what another process does in its own time, and how long to wait in between. A warm microVM that boots on a loaded runner is what takes the longest.
const TRIES: u32 = 600;
const PAUSE: Duration = Duration::from_millis(100);
/// The name of the microVM that runs commands, and of its durable disk.
pub const APP: &str = "app";

pub fn path_from(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

/// Wait until `ready` holds, which is the work of another process.
pub async fn until(what: &str, ready: impl FnMut() -> bool) {
    until_every(PAUSE, what, ready).await;
}

/// Wait until `ready` holds, and look for it every `pause`, for as long as [`until`] waits.
pub async fn until_every(pause: Duration, what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..(PAUSE * TRIES).as_millis() / pause.as_millis() {
        if ready() {
            return;
        }
        tokio::time::sleep(pause).await;
    }
    panic!("{what} did not happen");
}

/// Wait until `ready`, which asks a guest, says that it holds.
pub async fn eventually<F: Future<Output = bool>>(what: &str, mut ready: impl FnMut() -> F) {
    for _ in 0..TRIES {
        if ready().await {
            return;
        }
        tokio::time::sleep(PAUSE).await;
    }
    panic!("{what} did not happen");
}

/// What a command in a guest left.
#[derive(Debug)]
pub struct Output {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// A `fabricd` of its own, which ends with the test.
pub struct Node {
    // Before the directory, which the microVMs still use.
    fabricd: ProcessTree,
    dir: TempDir,
    pub name: String,
}

impl Drop for Node {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.print_consoles();
        }
    }
}

impl Node {
    /// Start `fabricd` as the node `name`, with `settings` in its environment.
    pub async fn start(name: &str, settings: &[(&str, &Path)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut command = Command::new(path_from("FABRIC_TEST_FABRICD"));
        command
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .arg("--socket")
            .arg(dir.path().join("fabricd.sock"))
            .args(["--listen", "127.0.0.1:0", "--node-name", name, "--ssh-proxy-listen", "off"])
            .stdout(Stdio::null());
        for (variable, value) in settings {
            command.env(variable, value);
        }
        let node = Self { fabricd: ProcessTree::spawn(&mut command), dir, name: name.into() };
        for _ in 0..TRIES {
            if send_daemon_request(&node.socket(), &DaemonControlReq::Status).await.is_ok() {
                return node;
            }
            tokio::time::sleep(PAUSE).await;
        }
        panic!("fabricd {name} does not answer");
    }

    /// End `fabricd` at once, as a host that goes down does. The microVMs that it started go on until the test ends.
    pub fn stop(&self) {
        self.signal("KILL");
    }

    /// Send `fabricd` the signal called `name`.
    pub fn signal(&self, name: &str) {
        let sent = Command::new("kill").args([&format!("-{name}"), &self.fabricd.id().to_string()]).status().unwrap();
        assert!(sent.success(), "{}: {name}: {sent}", self.name);
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.path().join("fabricd.sock")
    }

    pub fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    /// The directory of the warm microVM that takes the commands that name the microVM `vm_name` of another node as their root file system.
    pub fn warm_workspace(&self, vm_name: &str) -> PathBuf {
        self.state().join("workspaces").join(format!("warm-exec-{vm_name}"))
    }

    /// Print the end of the console of every microVM. The hypervisor makes these files for its own user only, which is the one of this test.
    fn print_consoles(&self) {
        let machines = fs::read_dir(self.state().join("ch-vms")).into_iter().flatten().flatten();
        for console in machines.map(|machine| machine.path().join("serial.log")) {
            match fs::read(&console) {
                Ok(text) => {
                    let end = &text[text.len().saturating_sub(8000)..];
                    eprintln!("== {} {}\n{}", self.name, console.display(), String::from_utf8_lossy(end));
                }
                Err(e) => eprintln!("== {} {}: {e}", self.name, console.display()),
            }
        }
    }

    pub async fn ask(&self, request: DaemonControlReq) -> DaemonControlResp {
        send_daemon_request(&self.socket(), &request).await.unwrap()
    }

    /// Ask something that has to be acknowledged.
    pub async fn ack(&self, request: DaemonControlReq) {
        let answer = self.ask(request).await;
        assert!(matches!(answer, DaemonControlResp::Ack), "{}: {answer:?}", self.name);
    }

    /// The host id of this node as 64 hexadecimal digits, and the address that its peers reach it at.
    pub async fn identity(&self) -> (String, String) {
        match self.ask(DaemonControlReq::Status).await {
            DaemonControlResp::Status(status) => (status.host_id_hex, status.listen_addr),
            other => panic!("{other:?}"),
        }
    }

    /// Have this node and `other` enrol each other, and connect them.
    pub async fn join(&self, other: &Self) {
        let ((own_id, _), (other_id, address)) = (self.identity().await, other.identity().await);
        for (node, host_id_hex) in [(self, other_id), (other, own_id)] {
            let request = DaemonControlReq::EnrollPeer { host_id_hex, owner: None, signed: None, fabric: None };
            let answer = node.ask(request).await;
            assert!(matches!(answer, DaemonControlResp::EnrolledPeers(_)), "{}: {answer:?}", node.name);
        }
        let joined = self.ask(DaemonControlReq::JoinPeer { addr: address }).await;
        assert!(matches!(joined, DaemonControlResp::Joined(_)), "{joined:?}");
    }

    /// Boot a microVM called `name`, with a disk of its own that the node keeps and its peers may open if `durable`, and `workspace` as its `/workspace`. Returns its id.
    pub async fn boot(&self, name: &str, workspace: &Path, durable: bool, initrd: &Path) -> String {
        let request = DaemonControlReq::VmBootInteractive {
            kernel_path: path_from("FABRIC_TEST_KERNEL").display().to_string(),
            initrd_path: Some(initrd.display().to_string()),
            cmdline: "panic=-1".into(),
            vcpus: 1,
            memory_bytes: MEMORY,
            runtime_id: Some(RuntimeId::CORE_KVM.into()),
            workspace_dir: Some(workspace.display().to_string()),
            enable_rosetta: false,
            vm_name: Some(name.into()),
            rootfs_image: None,
            persistent: Some(durable),
            unmodified: None,
            enable_gpu: None,
            network_namespace: None,
        };
        match self.ask(request).await {
            DaemonControlResp::VmInfo(info) => info.vm_id_hex,
            other => panic!("{}: {other:?}", self.name),
        }
    }

    /// The id of the microVM called `name` on this node, if it runs.
    pub async fn vm_named(&self, name: &str) -> Option<String> {
        match self.ask(DaemonControlReq::VmList).await {
            DaemonControlResp::VmList(list) => {
                list.into_iter().find(|vm| vm.vm_name.as_deref() == Some(name)).map(|vm| vm.vm_id_hex)
            }
            other => panic!("{}: {other:?}", self.name),
        }
    }

    /// Run `argv` in the microVM `vm` with its working directory at `cwd`, as `process` says if it does, and under `exec_id` if there is one.
    pub async fn exec(
        &self,
        vm: &str,
        cwd: &str,
        argv: &[&str],
        process: Option<ProcessAttributes>,
        exec_id: Option<GuestExecId>,
    ) -> Output {
        let request = DaemonControlReq::VmExec {
            vm_id_hex: vm.into(),
            argv: argv.iter().map(ToString::to_string).collect(),
            cwd: Some(cwd.into()),
            env: vec![("PATH".into(), "/run/fabric/bin:/usr/sbin:/usr/bin:/sbin:/bin".into())],
            stdin: Vec::new(),
            exec_id,
            process,
            root: None,
            pid_namespace: None,
            join_pid_namespace: None,
        };
        match self.ask(request).await {
            DaemonControlResp::GuestExec { exit_code, stdout, stderr } => Output {
                exit_code,
                stdout: String::from_utf8(stdout).unwrap(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
            },
            other => panic!("{}: {argv:?}: {other:?}", self.name),
        }
    }

    /// What the shell script prints in the microVM `vm`, as root. It has to succeed.
    pub async fn sh(&self, vm: &str, script: &str) -> String {
        let output = self.exec(vm, "/", &["/bin/sh", "-ec", script], None, None).await;
        assert_eq!(output.exit_code, 0, "{script}: {output:?}");
        output.stdout
    }
}

/// Two nodes of one fleet on this host, standing for two hosts: the first has the microVM [`APP`] with a durable disk, and the second runs the commands that the first hands over, in warm microVMs of its own.
pub struct Fleet {
    pub app: Node,
    pub peer: Node,
    /// The `/workspace` of the microVM [`APP`], on the first node.
    pub workspace: TempDir,
    initrd: PathBuf,
    /// Keeps the initrd and the root file system.
    _assets: TempDir,
}

/// Every applet that the busybox of this host has, as links to it in `root/bin`.
fn link_applets(busybox: &Path, root: &Path) {
    let listing = Command::new(busybox).arg("--list").output().unwrap();
    assert!(listing.status.success(), "{listing:?}");
    for applet in String::from_utf8(listing.stdout).unwrap().lines().filter(|applet| *applet != "busybox") {
        symlink("busybox", root.join("bin").join(applet)).unwrap();
    }
}

/// An ext4 image with busybox and its applets, where a microVM finds the programs of its commands.
fn make_root_file_system(dir: &Path) -> PathBuf {
    let tree = dir.join("tree");
    for sub in ["bin", "sbin", "usr/bin", "usr/sbin", "usr/local/bin", "etc", "proc", "sys", "dev", "run", "tmp", "root", "workspace"] {
        fs::create_dir_all(tree.join(sub)).unwrap();
    }
    let busybox = path_from("FABRIC_TEST_BUSYBOX");
    fs::copy(&busybox, tree.join("bin/busybox")).unwrap();
    fs::set_permissions(tree.join("bin/busybox"), fs::Permissions::from_mode(0o755)).unwrap();
    link_applets(&busybox, &tree);
    let image = dir.join("rootfs.ext4");
    let made = Command::new("mke2fs")
        .args(["-q", "-t", "ext4", "-F", "-E", "root_owner=0:0", "-d"])
        .arg(&tree)
        .arg(&image)
        .arg("64M")
        .status()
        .unwrap();
    assert!(made.success(), "mke2fs: {made}");
    image
}

impl Fleet {
    /// Start both nodes, which enrol each other, and the microVM [`APP`] on the first.
    pub async fn start() -> Self {
        let assets = tempfile::tempdir().unwrap();
        let initrd = assets.path().join("initrd.cpio");
        let archive = build_guest_initrd_cpio_with_extras(
            &path_from("FABRIC_TEST_GUEST_INIT"),
            &path_from("FABRIC_TEST_BUSYBOX"),
            None,
            &[],
        );
        fs::write(&initrd, archive.unwrap()).unwrap();
        let image = make_root_file_system(assets.path());
        let kernel = path_from("FABRIC_TEST_KERNEL");

        // The peer holds the same base image as its owner: a durable disk ships only the blocks that differ from it, and the peer seeds its copy of the disk from the image.
        let defaults = [
            ("FABRIC_DEFAULT_KERNEL", kernel.as_path()),
            ("FABRIC_DEFAULT_INITRD", initrd.as_path()),
            ("FABRIC_DEFAULT_ROOTFS", image.as_path()),
        ];
        let peer = Node::start("node-b", &defaults).await;
        let app = Node::start("node-a", &[("FABRIC_DEFAULT_ROOTFS", image.as_path())]).await;
        app.join(&peer).await;

        let workspace = tempfile::tempdir().unwrap();
        let fleet = Self { app, peer, workspace, initrd, _assets: assets };
        fleet.app.boot(APP, fleet.workspace.path(), true, &fleet.initrd).await;
        fleet
    }

    /// The id of the microVM [`APP`].
    pub async fn app_id(&self) -> String {
        self.app.vm_named(APP).await.unwrap()
    }

    /// Boot the microVM `name` on the first node, without a durable disk. Returns its id and its workspace, which has to last as long as the microVM.
    pub async fn session(&self, name: &str) -> (String, TempDir) {
        let workspace = tempfile::tempdir().unwrap();
        let id = self.app.boot(name, workspace.path(), false, &self.initrd).await;
        (id, workspace)
    }

    /// Run the shell script `script` on the peer, as the microVM `vm` of the first node asks it with `process` and `exec_id`, and with its workspace.
    pub async fn offload(&self, vm: &str, process: Option<ProcessAttributes>, exec_id: Option<GuestExecId>, script: &str) -> Output {
        let argv = ["/run/fabric/bin/fabric-offload", "exec", "--peer", &self.peer.name, "--sync", "--", "/bin/sh", "-c", script];
        self.app.exec(vm, "/workspace", &argv, process, exec_id).await
    }
}
