//! What `fabricd` gives a running microVM, seen from inside one that booted.
//!
//! It needs root on a Linux host with `/dev/kvm`, `cloud-hypervisor` and `virtiofsd` 1.14.0 or later, and the paths of these in the environment: `FABRIC_TEST_FABRICD`, `FABRIC_TEST_KERNEL` with virtio-vsock and virtio-fs, `FABRIC_TEST_BUSYBOX`, and static builds of `fabric-guest-init` in `FABRIC_TEST_GUEST_INIT` and of the example `guest_probe` of `fabric-otel` in `FABRIC_TEST_GUEST_PROBE`. The tests of the tunnel, of pods that CNI plugins made and of swap also need a kernel with IPv6 and network block devices in `FABRIC_TEST_KERNEL_IPV6`. The first need the compiled filter of `overwire` in `FABRIC_TEST_TUNNEL_FILTER`, and the second the `bridge` and `host-local` plugins in the directory `FABRIC_TEST_CNI_PLUGINS`.
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use conformance_tests::microvm_logs::microvm_logs;
use conformance_tests::process_tree::ProcessTree;
use conformance_tests::step::{STEP_LIMIT, ends_within};
use conformance_tests::workspace_mounts::{detach_workspaces, workspace_mounts};
use ed25519_dalek::SigningKey;
use fabric_node::bundle::build_guest_initrd_cpio_with_extras;
use fabric_node::daemon::{send_daemon_request, DaemonControlReq, DaemonControlResp, DaemonStatusReport};
use fabric_node::enrolment::SignedOwnership;
use fabric_node::records::RecordQuery;
use fabric_node::routes::{Route, RouteSecret, Secret};
use fabric_otel::OtelRingStore;
use fabric_proxy::egress::{EgressRoute, Injection};
use fabric_guest_init::agent::{read_frame, write_frame};
use fabric_schema::guest_rpc::{ACTIVE_VCPUS_FLAG, GuestAgentReq, GuestAgentResp, SecretFile, TEMPLATE_READY_PATH};
use fabric_schema::identity::{FabricId, HostId, MachineOwnership, PrincipalId};
use fabric_schema::ownership::{MachineEnrolmentProof, MachineOwnershipCertificate, PrincipalKeyset, statement_digest};
use fabric_schema::route::LoopbackScope;
use fabric_schema::runtime::RuntimeId;
use overwire::derive_vm_vip;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const MEMORY: u64 = 512 << 20;
/// How often to look for what another process does in its own time, and how long to wait in between.
const TRIES: u32 = 150;
const PAUSE: Duration = Duration::from_millis(100);
/// How many interfaces of WireGuard a tunnel has, each with a port of its own.
const UNDERLAYS: u16 = 3;

fn path_from(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

/// A `fabricd` of its own, which ends with the test.
struct Host {
    // Before the directory, which the microVMs still use.
    fabricd: ProcessTree,
    dir: TempDir,
    name: &'static str,
    /// Variable of the environment of `fabricd`.
    setting: Option<(&'static str, PathBuf)>,
}

/// A TCP port for a `fabricd` with the UDP ports that its tunnel takes from it on. They are free, and below those that the kernel hands out, one of which may be anybody's a moment later. No two calls return the same.
fn ports_for_a_tunnel() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    let is_free = |first: u16| {
        // Bound to all of IPv6, a socket has the port of IPv4 too, as those of WireGuard have.
        std::net::TcpListener::bind(("::", first)).is_ok() && (first..first + UNDERLAYS).all(|port| UdpSocket::bind(("::", port)).is_ok())
    };
    std::iter::repeat_with(|| NEXT.fetch_add(UNDERLAYS, Ordering::Relaxed)).find(|&first| is_free(first)).unwrap()
}

fn spawn_fabricd(dir: &Path, name: &str, setting: Option<&(&'static str, PathBuf)>) -> ProcessTree {
    let mut command = Command::new(path_from("FABRIC_TEST_FABRICD"));
    command
        .arg("--state-dir")
        .arg(dir.join("state"))
        .arg("--socket")
        .arg(dir.join("fabricd.sock"))
        .args(["--listen", &format!("127.0.0.1:{}", ports_for_a_tunnel()), "--node-name", name, "--ssh-proxy-listen", "off"])
        .envs(setting.map(|(name, value)| (name, value)))
        .stdout(Stdio::null());
    ProcessTree::spawn(&mut command)
}

/// What a command in a guest left.
#[derive(Debug)]
struct Output {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

impl Drop for Host {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("{}", microvm_logs(&self.state()));
            self.print_tunnel();
        }
        // The microVMs still run, and `fabricd` ends without a word to them after this.
        detach_workspaces(&self.state());
    }
}

impl Host {
    /// Start `fabricd`, which trusts only `authority` when that is given.
    async fn start(authority: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let settings = authority.map(|authority| {
            let path = dir.path().join("authority.pem");
            fs::write(&path, authority).unwrap();
            ("SSL_CERT_FILE", path)
        });
        Self::launch(dir, "example-host", settings).await
    }

    /// Start a `fabricd` called `name` that has a tunnel.
    async fn with_tunnel(name: &'static str) -> Self {
        let filter = ("FABRIC_TUNNEL_FILTER", path_from("FABRIC_TEST_TUNNEL_FILTER"));
        Self::launch(tempfile::tempdir().unwrap(), name, Some(filter)).await
    }

    async fn launch(dir: TempDir, name: &'static str, setting: Option<(&'static str, PathBuf)>) -> Self {
        let fabricd = spawn_fabricd(dir.path(), name, setting.as_ref());
        let host = Self { fabricd, dir, name, setting };
        host.is_ready().await;
        host
    }

    /// End `fabricd` as a crash would, and start it again.
    async fn restart(&mut self) {
        self.fabricd.crash();
        self.fabricd = spawn_fabricd(self.dir.path(), self.name, self.setting.as_ref());
        self.is_ready().await;
    }

    async fn is_ready(&self) {
        for _ in 0..TRIES {
            if send_daemon_request(&self.socket(), &DaemonControlReq::Status).await.is_ok() {
                return;
            }
            tokio::time::sleep(PAUSE).await;
        }
        panic!("fabricd does not answer");
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("fabricd.sock")
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    /// Print what the kernel knows in the network namespace of the tunnel, which one thread of `fabricd` is in.
    fn print_tunnel(&self) {
        let namespace = |thread: &Path| fs::read_link(thread.join("ns/net")).ok();
        let process = PathBuf::from(format!("/proc/{}", self.fabricd.id()));
        let host = namespace(&process);
        let threads = fs::read_dir(process.join("task")).into_iter().flatten().flatten();
        let Some(thread) = threads.map(|thread| thread.path()).find(|thread| namespace(thread) != host) else {
            return;
        };
        let net = format!("--net={}", thread.join("ns/net").display());
        for command in [
            "ip -s -d link",
            "ip -6 address",
            "ip -6 rule",
            "ip -6 route show table all",
            "ip -6 -s neigh",
            "nstat --zeros --ignore Ip6*",
        ] {
            let output = Command::new("nsenter").arg(&net).args(command.split(' ')).output();
            match output {
                Ok(output) => eprintln!(
                    "== {} {command}\n{}{}",
                    self.name,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                ),
                Err(e) => eprintln!("== {} {command}: {e}", self.name),
            }
        }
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

    async fn id(&self) -> HostId {
        fabric_node::daemon::parse_host_id_hex(&self.status().await.host_id_hex).unwrap()
    }

    /// Enrol `peer`, and join its fabric if `joins` says so.
    async fn enrol(&self, peer: &Host, joins: bool) {
        let DaemonStatusReport { host_id_hex, fabric_id_hex, .. } = peer.status().await;
        let fabric = joins.then(|| FabricId::from_hex(&fabric_id_hex).unwrap());
        let request = DaemonControlReq::EnrollPeer { host_id_hex, owner: None, signed: None, fabric };
        let answer = self.ask(request).await;
        assert!(matches!(answer, DaemonControlResp::EnrolledPeers(_)), "{answer:?}");
    }

    /// Enrol `host`, which may be this one, as a machine of `owner`, whose device is `device`. Each stays in its fabric.
    async fn enrol_owned(&self, host: &Host, owner: &str, device: &SigningKey) {
        let owner = PrincipalId(owner.into());
        let device_keys = vec![HostId(device.verifying_key().to_bytes())];
        let registered = self.ask(DaemonControlReq::RegisterPrincipal { principal: owner.clone(), device_keys }).await;
        assert!(matches!(registered, DaemonControlResp::Ack), "{registered:?}");
        let host_id = host.id().await;
        let issued = self.ask(DaemonControlReq::IssueEnrolmentChallenge { host_id }).await;
        let DaemonControlResp::EnrolmentChallenge { challenge, .. } = issued else { panic!("{issued:?}") };
        let proven = host.ask(DaemonControlReq::ProveEnrolment { owner: owner.clone(), challenge, fabric: None }).await;
        let DaemonControlResp::EnrolmentProof(proof) = proven else { panic!("{proven:?}") };
        let stated = MachineEnrolmentProof::verify(&proof).unwrap();
        let certificate = MachineOwnershipCertificate {
            host_id: stated.host_id,
            owner_principal: stated.owner_principal,
            ownership_epoch: MachineOwnership::DAY0_EPOCH,
            follows: statement_digest(&proof.payload),
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        };
        let signed = SignedOwnership { certificate: certificate.sign(&[device]).unwrap(), proof };
        let host_id_hex = host.status().await.host_id_hex;
        let request = DaemonControlReq::EnrollPeer { host_id_hex, owner: Some(owner), signed: Some(signed), fabric: None };
        let answer = self.ask(request).await;
        assert!(matches!(answer, DaemonControlResp::EnrolledPeers(_)), "{answer:?}");
    }

    /// Whether the ledger of this host has an entry between it and `other`.
    async fn has_receipt_with(&self, other: HostId) -> bool {
        let request = DaemonControlReq::ReadRecords { host: self.name.into(), chain: Vec::new(), query: RecordQuery::Audit };
        match self.ask(request).await {
            DaemonControlResp::Records(records) => {
                records.audit.iter().any(|entry| [entry.actor_a, entry.actor_b].contains(&other))
            }
            unexpected => panic!("{unexpected:?}"),
        }
    }

    /// Address in the fabric of the microVM called `name`.
    async fn vip(&self, name: &str) -> String {
        let fabric = FabricId::from_hex(&self.status().await.fabric_id_hex).unwrap();
        derive_vm_vip(fabric, name).0.to_string()
    }

    /// Boot a microVM called `name` and return its id.
    async fn boot(&self, name: &str) -> String {
        self.boot_in(name, None).await
    }

    /// Boot a microVM called `name`, which stands for the network namespace at `network_namespace` if there is one, and return its id.
    async fn boot_in(&self, name: &str, network_namespace: Option<String>) -> String {
        self.boot_on(name, network_namespace, "FABRIC_TEST_KERNEL").await
    }

    /// Like [`Self::boot_in`], with the kernel that the environment variable `kernel` names.
    async fn boot_on(&self, name: &str, network_namespace: Option<String>, kernel: &str) -> String {
        self.boot_with(name, network_namespace, kernel, 1, "").await
    }

    /// Like [`Self::boot_on`], with `vcpus` and with `words` on the command line of the kernel.
    async fn boot_with(&self, name: &str, network_namespace: Option<String>, kernel: &str, vcpus: u32, words: &str) -> String {
        let initrd = self.dir.path().join("initrd.cpio");
        let probe = path_from("FABRIC_TEST_GUEST_PROBE");
        let archive = build_guest_initrd_cpio_with_extras(
            &path_from("FABRIC_TEST_GUEST_INIT"),
            &path_from("FABRIC_TEST_BUSYBOX"),
            None,
            &[("bin/guest_probe", &probe, 0o755)],
        );
        fs::write(&initrd, archive.unwrap()).unwrap();
        let request = DaemonControlReq::VmBootInteractive {
            kernel_path: path_from(kernel).display().to_string(),
            initrd_path: Some(initrd.display().to_string()),
            cmdline: format!("panic=-1 {words}"),
            vcpus,
            memory_bytes: MEMORY,
            runtime_id: Some(RuntimeId::CORE_KVM.into()),
            workspace_dir: None,
            enable_rosetta: false,
            vm_name: Some(name.into()),
            rootfs_image: None,
            persistent: None,
            unmodified: None,
            enable_gpu: None,
            network_namespace,
        };
        match self.ask(request).await {
            DaemonControlResp::VmInfo(info) => info.vm_id_hex,
            other => panic!("{other:?}"),
        }
    }

    /// Run `argv` in the microVM `vm`, with `root` as its root directory.
    async fn run(&self, vm: &str, root: Option<&str>, argv: &[&str]) -> Output {
        let request = DaemonControlReq::VmExec {
            vm_id_hex: vm.into(),
            argv: argv.iter().map(ToString::to_string).collect(),
            cwd: Some("/".into()),
            env: vec![("PATH".into(), "/usr/sbin:/usr/bin:/sbin:/bin".into())],
            stdin: Vec::new(),
            exec_id: None,
            process: None,
            root: root.map(Into::into),
            pid_namespace: None,
            join_pid_namespace: None,
        };
        match self.ask(request).await {
            DaemonControlResp::GuestExec { exit_code, stdout, stderr } => Output {
                exit_code,
                stdout: String::from_utf8(stdout).unwrap(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
            },
            other => panic!("{argv:?}: {other:?}"),
        }
    }

    /// What `argv` prints in the microVM `vm`. It has to succeed.
    async fn output(&self, vm: &str, argv: &[&str]) -> String {
        let output = self.run(vm, None, argv).await;
        assert_eq!(output.exit_code, 0, "{argv:?}: {output:?}");
        output.stdout
    }

    async fn sh(&self, vm: &str, script: &str) -> String {
        self.output(vm, &["/bin/sh", "-ec", script]).await
    }

    async fn bind(&self, vm: &str, source: &Path, target: &str, read_only: bool, root: Option<&str>) {
        let request = DaemonControlReq::VmAttachBind {
            vm_id_hex: vm.into(),
            source: source.display().to_string(),
            target: target.into(),
            read_only,
            root: root.map(Into::into),
        };
        let answer = self.ask(request).await;
        assert!(matches!(answer, DaemonControlResp::Ack), "{answer:?}");
    }

    async fn unbind(&self, vm: &str, target: &str, root: Option<&str>) -> DaemonControlResp {
        self.ask(DaemonControlReq::VmDetachBind {
            vm_id_hex: vm.into(),
            target: target.into(),
            root: root.map(Into::into),
        })
        .await
    }

    /// A connection to the VMM of the microVM `vm`, for an agent. Neither end of it can keep the test waiting.
    fn connect_to_agent(&self, vm: &str) -> UnixStream {
        let mut stream = UnixStream::connect(self.state().join("ch-vms").join(vm).join("vmm.vsock")).unwrap();
        stream.set_read_timeout(Some(STEP_LIMIT)).unwrap();
        stream.set_write_timeout(Some(STEP_LIMIT)).unwrap();
        stream.write_all(b"CONNECT 5000\n").unwrap();
        stream
    }

    /// Ask the agent in the microVM `vm` itself, as `fabricd` does.
    fn ask_agent(&self, vm: &str, request: &GuestAgentReq) -> GuestAgentResp {
        self.begin_with_agent(vm, request).1
    }

    /// The answer to `request`, and the connection that it came on.
    fn begin_with_agent(&self, vm: &str, request: &GuestAgentReq) -> (UnixStream, GuestAgentResp) {
        let mut stream = self.connect_to_agent(vm);
        let mut byte = [0];
        while byte != *b"\n" {
            stream.read_exact(&mut byte).unwrap_or_else(|e| panic!("the VMM did not connect {request:?}: {e}"));
        }
        write_frame(&mut stream, request).unwrap();
        let answer = read_frame(&mut stream).unwrap_or_else(|e| panic!("the agent did not answer {request:?}: {e}"));
        (stream, answer)
    }

    async fn publish(&self, vm: &str, guest_port: u16, scope: LoopbackScope) -> u16 {
        let request = DaemonControlReq::VmPublishPort { vm_id_hex: vm.into(), host_port: 0, guest_port, scope };
        match self.ask(request).await {
            DaemonControlResp::VmPortPublished { host_port, .. } => host_port,
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn the_console_of_a_guest_says_why_a_connection_to_its_agent_failed() {
    let host = Host::start(None).await;
    let vm = host.boot("silent").await;
    let machine = host.state().join("ch-vms").join(&vm);
    let mut stream = host.connect_to_agent(&vm);
    let mut accepted = [0; 3];
    stream.read_exact(&mut accepted).unwrap();
    assert_eq!(&accepted, b"OK ");
    // It goes without a request.
    drop(stream);
    for _ in 0..TRIES {
        if String::from_utf8_lossy(&fs::read(machine.join("serial.log")).unwrap()).contains("failed: read the request: ") {
            return;
        }
        tokio::time::sleep(PAUSE).await;
    }
    panic!("the console does not say it");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn the_console_of_a_guest_says_why_its_agent_accepts_no_connection() {
    let host = Host::start(None).await;
    let vm = host.boot("full").await;
    let machine = host.state().join("ch-vms").join(&vm);
    // The agent answers this command first. Then it has no descriptor left for another connection.
    host.sh(&vm, "(sleep 1; /bin/guest_probe limit 1 3) >/dev/null 2>&1 &").await;
    let mut kept = Vec::new();
    for _ in 0..TRIES {
        kept.push(host.connect_to_agent(&vm));
        if String::from_utf8_lossy(&fs::read(machine.join("serial.log")).unwrap()).contains("accept a connection to the agent: ") {
            return;
        }
        tokio::time::sleep(PAUSE).await;
    }
    panic!("the console does not say it");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn a_program_exports_to_every_otlp_endpoint_of_its_guest() {
    let host = Host::start(None).await;
    let vm = host.boot("exporter").await;
    host.output(&vm, &["/bin/guest_probe", "export"]).await;

    let store = OtelRingStore::open(host.state(), OtelRingStore::DEFAULT_RING_CAPACITY).unwrap();
    let entries = store.decode_entries(Some(&vm)).await.unwrap();
    let from_guest: Vec<_> = entries.iter().map(|entry| entry.event.as_str()).filter(|name| name.starts_with("over-")).collect();
    assert_eq!(from_guest, ["over-grpc", "over-http", "over-unix"], "{entries:#?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn secrets_are_on_a_mount_that_is_never_swapped() {
    let host = Host::start(None).await;
    let vm = host.boot("keeper").await;
    let secrets = vec![SecretFile { name: "token".into(), value: b"made-up-token".to_vec() }];
    let answer = host.ask(DaemonControlReq::VmReplaceSecrets { vm_id_hex: vm.clone(), secrets }).await;
    assert!(matches!(answer, DaemonControlResp::Ack), "{answer:?}");

    assert_eq!(host.sh(&vm, "cat /run/fabric/secrets/token").await, "made-up-token");
    let mounts = host.sh(&vm, "cat /proc/mounts").await;
    let mount: Vec<&str> = mounts
        .lines()
        .map(|line| line.split(' ').collect::<Vec<_>>())
        .find(|fields| fields[1].starts_with("/run/fabric/secrets"))
        .unwrap_or_else(|| panic!("no mount for the secrets: {mounts}"));
    assert_eq!(mount[2], "tmpfs");
    let options: BTreeSet<&str> = mount[3].split(',').collect();
    for option in ["noswap", "nosuid", "nodev", "noexec"] {
        assert!(options.contains(option), "{option}: {options:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn files_and_directories_of_the_host_are_bound_to_a_running_guest() {
    let host = Host::start(None).await;
    let vm = host.boot("reader").await;
    let shared = tempfile::tempdir().unwrap();
    let (fixed, open, directory) =
        (shared.path().join("fixed"), shared.path().join("open"), shared.path().join("directory"));
    fs::write(&fixed, "from the host").unwrap();
    fs::write(&open, "from the host").unwrap();
    fs::write(shared.path().join("not-bound"), "").unwrap();
    fs::create_dir(&directory).unwrap();
    fs::write(directory.join("entry"), "of a directory").unwrap();

    host.bind(&vm, &fixed, "/etc/fixed", true, None).await;
    assert_eq!(host.sh(&vm, "cat /etc/fixed").await, "from the host");
    // Root in the guest can mount again, so the host is what keeps the file as it is.
    let forced = "umount /etc/fixed; for f in $(find /run/fabric/binds -name fixed); do mount -o remount,rw,bind $f; echo forged > $f; done";
    host.run(&vm, None, &["/bin/sh", "-c", forced]).await;
    assert_eq!(fs::read_to_string(&fixed).unwrap(), "from the host");

    host.bind(&vm, &open, "/etc/open", false, None).await;
    assert_eq!(host.sh(&vm, "cat /etc/open; echo from the guest > /etc/open").await, "from the host");
    assert_eq!(fs::read_to_string(&open).unwrap(), "from the guest\n");

    host.bind(&vm, &directory, "/srv/fixed", true, None).await;
    assert_eq!(host.sh(&vm, "cat /srv/fixed/entry").await, "of a directory");
    let written = host.run(&vm, None, &["/bin/sh", "-c", "echo forged > /srv/fixed/new"]).await;
    assert_ne!(written.exit_code, 0, "{written:?}");
    assert!(!directory.join("new").exists());

    // The link leads to the `/srv` of the container, not to that of the guest.
    host.sh(&vm, "mkdir -p /container/bin /container/srv; cp /bin/busybox /container/bin; ln -s /srv /container/link").await;
    host.bind(&vm, &open, "/link/open", false, Some("/container")).await;
    let seen = host.run(&vm, Some("/container"), &["/bin/busybox", "cat", "/srv/open"]).await;
    assert_eq!((seen.exit_code, seen.stdout.as_str()), (0, "from the guest\n"), "{seen:?}");
    assert_eq!(host.sh(&vm, "ls /srv").await, "fixed\n");

    let others = host.sh(&vm, "find / -xdev -name not-bound; find /run/fabric/binds -name not-bound").await;
    assert_eq!(others, "");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn a_bind_is_taken_away_from_a_running_guest() {
    const LEFT: &str = "find /run/fabric/binds /container/dev -name shared";
    let host = Host::start(None).await;
    let vm = host.boot("returner").await;
    let directory = tempfile::tempdir().unwrap();
    let shared = directory.path().join("shared");
    fs::write(&shared, "from the host").unwrap();
    host.sh(&vm, "mkdir -p /container/bin; cp /bin/busybox /container/bin").await;
    let in_container = async |argv: &[&str]| host.run(&vm, Some("/container"), argv).await;

    // Every command in a container has the devices of the guest, and what is bound among them.
    host.bind(&vm, &shared, "/dev/shared", false, Some("/container")).await;
    host.bind(&vm, &shared, "/srv/shared", true, None).await;
    let seen = in_container(&["/bin/busybox", "cat", "/dev/null", "/dev/shared"]).await;
    assert_eq!((seen.exit_code, seen.stdout.as_str()), (0, "from the host"), "{seen:?}");

    let answer = host.unbind(&vm, "/dev/shared", Some("/container")).await;
    assert!(matches!(answer, DaemonControlResp::Ack), "{answer:?}");
    // What it was mounted on is left, which is an empty file.
    let gone = in_container(&["/bin/busybox", "cat", "/dev/null", "/dev/shared"]).await;
    assert_eq!((gone.exit_code, gone.stdout.as_str()), (0, ""), "{gone:?}");
    // The other one stays, until it is taken away as well.
    assert_eq!(host.sh(&vm, "cat /srv/shared").await, "from the host");
    let answer = host.unbind(&vm, "/srv/shared", None).await;
    assert!(matches!(answer, DaemonControlResp::Ack), "{answer:?}");
    assert_eq!(host.sh(&vm, "cat /srv/shared").await, "");
    let left = host.run(&vm, None, &["/bin/sh", "-c", LEFT]).await;
    assert_eq!(left.stdout, "", "{left:?}");
    let answer = host.unbind(&vm, "/srv/shared", None).await;
    assert!(matches!(answer, DaemonControlResp::Error { .. }), "{answer:?}");

    host.bind(&vm, &shared, "/srv/shared", false, None).await;
    assert_eq!(host.sh(&vm, "cat /srv/shared").await, "from the host");
    assert_eq!(fs::read_to_string(&shared).unwrap(), "from the host");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn the_workspace_of_a_guest_is_mounted_as_long_as_its_microvm_and_its_daemon_run() {
    let mut host = Host::start(None).await;
    let points = |host: &Host| fs::read_dir(host.state().join("workspace-mounts")).unwrap().count();
    let vm = host.boot("worker").await;
    host.sh(&vm, "echo made by the guest > /workspace/file").await;
    let [mount] = workspace_mounts(&host.state()).try_into().unwrap();
    assert_eq!(fs::read_to_string(mount.join("file")).unwrap(), "made by the guest\n");
    let stopped = host.ask(DaemonControlReq::VmStop { vm_id_hex: vm }).await;
    assert!(matches!(stopped, DaemonControlResp::Ack), "{stopped:?}");
    assert_eq!((workspace_mounts(&host.state()).len(), points(&host)), (0, 0));

    // What a daemon leaves when it crashes is nobody's, and the next one takes it down.
    host.boot("left").await;
    host.fabricd.crash();
    assert_eq!(workspace_mounts(&host.state()).len(), 1);
    host.restart().await;
    assert_eq!((workspace_mounts(&host.state()).len(), points(&host)), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn a_guest_sees_what_the_owner_of_the_host_changes_in_its_workspace() {
    /// Has the content of a file in the memory of the guest and the file open, and reads it through that descriptor once it is told to.
    const HOLD: &str = "(exec 3</workspace/shared; touch /run/held; while [ ! -e /run/go ]; do sleep 0.05; done; cat <&3 > /run/read; touch /run/done) > /dev/null 2>&1 & \
        while [ ! -e /run/held ]; do sleep 0.05; done";
    let host = Host::start(None).await;
    let vm = host.boot("reader").await;
    let workspace = host.state().join("workspaces").join(&vm);
    assert_eq!(host.sh(&vm, "echo before > /workspace/shared; touch /workspace/gone; sync; cat /workspace/shared").await, "before\n");
    host.sh(&vm, HOLD).await;

    // As an editor does that keeps the file. Neither its size nor its node says that it is another content.
    fs::write(workspace.join("shared"), "edited\n").unwrap();
    fs::remove_file(workspace.join("gone")).unwrap();
    fs::create_dir(workspace.join("new")).unwrap();
    fs::write(workspace.join("new/file"), "made by the host\n").unwrap();
    host.sh(&vm, "while ! grep -qx edited /workspace/shared || [ -e /workspace/gone ] || [ ! -e /workspace/new/file ]; do sleep 0.05; done").await;
    assert_eq!(host.sh(&vm, "cat /workspace/new/file").await, "made by the host\n");
    let read = "touch /run/go; while [ ! -e /run/done ]; do sleep 0.05; done; cat /run/read";
    assert_eq!(host.sh(&vm, read).await, "edited\n", "a descriptor from before shows what was there then");
}

/// A TLS server on the loopback of this host that answers every request with `answer`, and the heads of the requests it got.
async fn tls_server(authority: &CertifiedIssuer<'static, KeyPair>, answer: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(["localhost".to_owned()]).unwrap().signed_by(&key, authority).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let tls = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let received = Arc::clone(&heads);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = tls.accept(stream).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            received.lock().unwrap().push(String::from_utf8(head).unwrap());
            let length = answer.len();
            let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{answer}");
            stream.write_all(answer.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    (port, heads)
}

/// Which of `texts` the memory of the microVM `vm` has.
fn found_in_memory(vm: &str, texts: &[&str]) -> Vec<bool> {
    /// Below this size a mapping of the hypervisor is not the memory of the guest but its own.
    const SMALLEST: u64 = 64 << 20;
    const STEP: u64 = 4 << 20;
    let process = fs::read_dir("/proc")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            fs::read(path.join("cmdline")).is_ok_and(|line| {
                let line = String::from_utf8_lossy(&line);
                line.split('\0').next().is_some_and(|program| program.ends_with("cloud-hypervisor")) && line.contains(vm)
            })
        })
        .unwrap_or_else(|| panic!("no hypervisor runs {vm}"));
    let memory = File::open(process.join("mem")).unwrap();
    let mut found = vec![false; texts.len()];
    let mut size = 0;
    for mapping in fs::read_to_string(process.join("maps")).unwrap().lines() {
        let mut fields = mapping.split_whitespace();
        let (range, access) = (fields.next().unwrap(), fields.next().unwrap());
        let (start, end) = range.split_once('-').unwrap();
        let (start, end) = (u64::from_str_radix(start, 16).unwrap(), u64::from_str_radix(end, 16).unwrap());
        if end - start < SMALLEST || !access.starts_with("rw") {
            continue;
        }
        size += end - start;
        let overlap = texts.iter().map(|text| text.len()).max().unwrap() as u64;
        for from in (start..end).step_by(STEP as usize) {
            let mut bytes = vec![0; (STEP + overlap).min(end - from) as usize];
            memory.read_exact_at(&mut bytes, from).unwrap();
            for (found, text) in found.iter_mut().zip(texts) {
                *found |= memchr::memmem::find(&bytes, text.as_bytes()).is_some();
            }
        }
    }
    assert!(size >= MEMORY, "only {size} bytes of memory were found");
    found
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn a_guest_uses_a_credential_that_it_never_has() {
    const CREDENTIAL: &str = "made-up-credential-of-the-route";
    const ANSWER: &str = "made-up-answer-of-the-server";
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let authority = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let (port, heads) = tls_server(&authority, ANSWER).await;

    let host = Host::start(Some(&authority.pem())).await;
    let vm = host.boot("client").await;
    let this = BTreeSet::from([host.id().await]);
    let route = Route::Egress(EgressRoute {
        name: "example".into(),
        server: format!("localhost:{port}"),
        base_path: "/base".into(),
        injection: Injection::Bearer,
        vms: ["client".into()].into(),
        gateways: this.clone(),
        agent: None,
    });
    let secret = RouteSecret { value: Secret(CREDENTIAL.into()), threshold: 1, holders: this };
    let answer = host.ask(DaemonControlReq::ProxyRoutePut { route, secret: Some(secret) }).await;
    assert!(matches!(answer, DaemonControlResp::ProxyRouteChanged { .. }), "{answer:?}");

    let got = host.sh(&vm, "wget -q -O /tmp/answer http://127.0.0.1:4310/example/item; cat /tmp/answer").await;
    assert_eq!(got, ANSWER);
    let heads = heads.lock().unwrap().join("\n").to_lowercase();
    assert!(heads.starts_with("get /base/item "), "{heads}");
    assert!(heads.contains(&format!("authorization: bearer {CREDENTIAL}\r\n")), "{heads}");
    assert_eq!(found_in_memory(&vm, &[ANSWER, CREDENTIAL]), [true, false]);
}

/// What `port` of this host at `address` answers, once it does.
async fn answer_at(address: SocketAddr) -> String {
    for _ in 0..TRIES {
        let mut answer = String::new();
        if let Ok(mut client) = TcpStream::connect(address).await {
            // A connection that no program in the guest takes ends without a word.
            if ends_within(STEP_LIMIT, &address, client.read_to_string(&mut answer)).await.is_ok() && !answer.is_empty() {
                return answer;
            }
        }
        tokio::time::sleep(PAUSE).await;
    }
    panic!("nothing answers at {address}");
}

/// The address that this host reaches others from. Nothing is sent.
fn outer_address() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).unwrap();
    socket.local_addr().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots two microVMs: see the head of this file"]
async fn a_published_port_is_reached_from_as_far_as_its_scope() {
    let host = Host::start(None).await;
    let (server, client) = (host.boot("server").await, host.boot("client").await);
    let isolated = host.publish(&server, 7001, LoopbackScope::Isolated).await;
    let shared = host.publish(&server, 7002, LoopbackScope::MeshShared).await;

    for (port, address) in [(isolated, "127.0.0.1:7001"), (shared, "127.0.0.1:7002")] {
        let serve = ["/bin/guest_probe", "serve", address, "hello host"];
        let (_, answer) = tokio::join!(
            host.output(&server, &serve),
            answer_at((Ipv4Addr::LOCALHOST, port).into()),
        );
        assert_eq!(answer, "hello host");
        let outer = SocketAddr::new(outer_address().ip(), port);
        assert!(TcpStream::connect(outer).await.is_err(), "{outer} takes connections");
    }

    let from_client = async {
        let address = format!("127.0.0.1:{shared}");
        for _ in 0..TRIES {
            let asked = host.run(&client, None, &["/bin/guest_probe", "ask", &address]).await;
            if asked.exit_code == 0 && !asked.stdout.is_empty() {
                return asked.stdout;
            }
            tokio::time::sleep(PAUSE).await;
        }
        panic!("nothing answers the other guest");
    };
    let (_, answer) = tokio::join!(
        host.output(&server, &["/bin/guest_probe", "serve", "127.0.0.1:7002", "hello guest"]),
        from_client,
    );
    assert_eq!(answer, "hello guest");
    // The guest has the shared port by now, so it would have the isolated one too.
    let refused = host.run(&client, None, &["/bin/guest_probe", "ask", &format!("127.0.0.1:{isolated}")]).await;
    assert!(refused.exit_code != 0 && refused.stderr.contains("refused"), "{refused:?}");

    host.ask(DaemonControlReq::VmStop { vm_id_hex: server }).await;
    for port in [isolated, shared] {
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_err());
    }
}

/// Two network namespaces as a CNI plugin makes them, each with an `eth0` on a bridge between them. The bridge has a namespace of its own, so that no rule of the host's firewall decides over it.
struct Networks {
    bridge: String,
    pods: [String; 2],
}

fn on_host(script: &str) -> String {
    let output = Command::new("sh").args(["-ec", script]).output().unwrap();
    assert!(output.status.success(), "{script}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

impl Networks {
    fn new() -> Self {
        let bridge = format!("fabric-live-{}", std::process::id());
        let networks = Self { pods: [format!("{bridge}-a"), format!("{bridge}-b")], bridge };
        let bridge = &networks.bridge;
        on_host(&format!(
            "ip netns add {bridge}; ip -n {bridge} link add bridge type bridge; ip -n {bridge} link set bridge up
             ip -n {bridge} address add 192.0.2.1/24 dev bridge"
        ));
        for (pod, number) in networks.pods.iter().zip([2, 3]) {
            on_host(&format!(
                "ip netns add {pod}; ip -n {pod} link add eth0 mtu 1400 type veth peer name port{number} netns {bridge}
                 ip -n {bridge} link set port{number} master bridge up
                 ip -n {pod} address add 192.0.2.{number}/24 dev eth0
                 ip -n {pod} link set eth0 up
                 ip -n {pod} route add default via 192.0.2.1"
            ));
        }
        networks
    }

    /// The devices in the namespace of `pod`, and what passes their frames on.
    fn state(&self, pod: usize) -> String {
        let pod = &self.pods[pod];
        on_host(&format!("ip -n {pod} -o link show | cut -d' ' -f 2,4,5; ip netns exec {pod} tc qdisc show"))
    }
}

impl Drop for Networks {
    fn drop(&mut self) {
        for namespace in self.pods.iter().chain([&self.bridge]) {
            drop(Command::new("ip").args(["netns", "delete", namespace]).status());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots two microVMs: see the head of this file"]
async fn microvms_are_reached_on_the_addresses_of_the_namespaces_they_stand_for() {
    const ADDRESS: &str = "192.0.2.2:7001";
    // First, because the kernel module of the tunnel adds a device to every network namespace.
    let host = Host::with_tunnel("pods").await;
    let networks = Networks::new();
    let before = [networks.state(0), networks.state(1)];
    let path = |pod: usize| Some(format!("/run/netns/{}", networks.pods[pod]));
    let (server, client) = (host.boot_in("server", path(0)).await, host.boot_in("client", path(1)).await);

    let network = host.sh(&client, "ip address show dev eth0; ip route").await;
    for has in ["mtu 1400", "192.0.2.3/24", "default via 192.0.2.1 dev eth0"] {
        assert!(network.contains(has), "{has}: {network}");
    }
    // The tunnel of the host gives other microVMs an interface with such an address.
    let addresses = host.sh(&client, "cat /sys/class/net/*/address").await;
    assert!(!addresses.contains("02:fa:b1:"), "{addresses}");

    // A kernel answers a connection to a port that nothing listens on with a refusal, so this is no answer of the namespace.
    let asked_by_guest = async || {
        let asked = host.run(&client, None, &["/bin/guest_probe", "ask", ADDRESS]).await;
        (asked.exit_code == 0).then_some(asked.stdout)
    };
    let asked_by_bridge = async || {
        let probe = path_from("FABRIC_TEST_GUEST_PROBE");
        let asked = Command::new("ip").args(["netns", "exec", &networks.bridge]).arg(probe).args(["ask", ADDRESS]).output();
        let asked = asked.unwrap();
        asked.status.success().then(|| String::from_utf8(asked.stdout).unwrap())
    };
    for by_guest in [true, false] {
        let answered = async {
            for _ in 0..TRIES {
                let answer = if by_guest { asked_by_guest().await } else { asked_by_bridge().await };
                if let Some(answer) = answer {
                    return answer;
                }
                tokio::time::sleep(PAUSE).await;
            }
            panic!("nothing answers at {ADDRESS}");
        };
        let serve = ["/bin/guest_probe", "serve", ADDRESS, "hello"];
        let (_, answer) = tokio::join!(host.output(&server, &serve), answered);
        assert_eq!(answer, "hello", "by_guest: {by_guest}");
    }

    for vm in [server, client] {
        let answer = host.ask(DaemonControlReq::VmStop { vm_id_hex: vm }).await;
        assert!(!matches!(answer, DaemonControlResp::Error { .. }), "{answer:?}");
    }
    assert_eq!([networks.state(0), networks.state(1)], before);
}

/// Two pods that the CNI plugins `bridge` and `host-local` made, each with an `eth0` on a bridge, which has a namespace of its own like that of `Networks`. The plugins are run as a container runtime runs them.
struct Pods {
    plugins: PathBuf,
    bridge: String,
    pods: [String; 2],
    /// Where `host-local` keeps what it has handed out.
    leases: TempDir,
}

/// The name of the network of the plugins, which is also the name of the directory of its leases.
const NETWORK: &str = "fabric-live";

impl Pods {
    fn new() -> Self {
        let bridge = format!("fabric-cni-{}", std::process::id());
        let pods = Self {
            plugins: path_from("FABRIC_TEST_CNI_PLUGINS"),
            pods: [format!("{bridge}-a"), format!("{bridge}-b")],
            bridge,
            leases: tempfile::tempdir().unwrap(),
        };
        for namespace in pods.pods.iter().chain([&pods.bridge]) {
            on_host(&format!("ip netns add {namespace}"));
        }
        pods
    }

    /// What a runtime hands the plugin: the network, in which both families have a range and a default route.
    fn network(&self) -> String {
        serde_json::json!({
            "cniVersion": "1.0.0",
            "name": NETWORK,
            "type": "bridge",
            "bridge": "cni0",
            "isGateway": true,
            "mtu": 1400,
            "ipam": {
                "type": "host-local",
                "dataDir": self.leases.path(),
                "ranges": [[{"subnet": "10.79.0.0/24"}], [{"subnet": "fd00:79::/64"}]],
                "routes": [{"dst": "0.0.0.0/0"}, {"dst": "::/0"}],
            },
        })
        .to_string()
    }

    /// Run `bridge` for `command`, which is `ADD` or `DEL`, and the pod number `pod`, in the namespace of the bridge, and return what it prints.
    fn run_plugin(&self, command: &str, pod: usize) -> String {
        let namespace = &self.pods[pod];
        let mut plugin = Command::new("ip")
            .args(["netns", "exec", &self.bridge])
            .arg(self.plugins.join("bridge"))
            .env("CNI_COMMAND", command)
            .env("CNI_CONTAINERID", namespace)
            .env("CNI_NETNS", format!("/run/netns/{namespace}"))
            .env("CNI_IFNAME", "eth0")
            .env("CNI_PATH", &self.plugins)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut plugin.stdin.take().unwrap(), self.network().as_bytes()).unwrap();
        let output = plugin.wait_with_output().unwrap();
        assert!(output.status.success(), "{command} {namespace}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// The addresses of the pod number `pod`, of IPv4 and of IPv6, as the plugin handed them out.
    fn add(&self, pod: usize) -> (String, String) {
        let result: serde_json::Value = serde_json::from_str(&self.run_plugin("ADD", pod)).unwrap();
        let addresses: Vec<String> = result["ips"]
            .as_array()
            .unwrap()
            .iter()
            .map(|ip| ip["address"].as_str().unwrap().split_once('/').unwrap().0.to_string())
            .collect();
        let of_family = |is_v4: bool| addresses.iter().find(|address| address.contains('.') == is_v4).unwrap().clone();
        (of_family(true), of_family(false))
    }

    /// The devices in the namespace of `pod`, and what passes their frames on.
    fn links(&self, pod: usize) -> String {
        let pod = &self.pods[pod];
        on_host(&format!("ip -n {pod} -o link show | cut -d' ' -f 2; ip netns exec {pod} tc qdisc show"))
    }

    /// The ports of the bridge, and the leases that `host-local` still holds.
    fn left_by_delete(&self) -> (String, Vec<String>) {
        let bridge = &self.bridge;
        let ports = on_host(&format!("ip -n {bridge} -o link show master cni0 | cut -d' ' -f 2"));
        let leases = fs::read_dir(self.leases.path().join(NETWORK)).into_iter().flatten().flatten();
        // The file that `host-local` keeps of the last address and its lock are not leases.
        let leases = leases.map(|lease| lease.file_name().into_string().unwrap()).filter(|name| name.parse::<std::net::IpAddr>().is_ok());
        (ports, leases.collect())
    }
}

impl Drop for Pods {
    fn drop(&mut self) {
        for namespace in self.pods.iter().chain([&self.bridge]) {
            drop(Command::new("ip").args(["netns", "delete", namespace]).status());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots two microVMs: see the head of this file"]
async fn pods_that_cni_plugins_made_are_reached_over_both_ip_versions_and_left_clean_by_delete() {
    let pods = Pods::new();
    let bare = [pods.links(0), pods.links(1)];
    let addresses = [pods.add(0), pods.add(1)];
    let before = [pods.links(0), pods.links(1)];
    let host = Host::start(None).await;
    let path = |pod: usize| Some(format!("/run/netns/{}", pods.pods[pod]));
    // The kernel of the release of Cloud Hypervisor has no IPv6.
    let server = host.boot_on("server", path(0), "FABRIC_TEST_KERNEL_IPV6").await;
    let client = host.boot_on("client", path(1), "FABRIC_TEST_KERNEL_IPV6").await;

    let network = host.sh(&client, "ip -4 address show dev eth0; ip -4 route; ip -6 address show dev eth0; ip -6 route").await;
    let (v4, v6) = &addresses[1];
    for has in ["mtu 1400", &format!("{v4}/24"), &format!("{v6}/64"), "default via 10.79.0.1 dev eth0", "default via fd00:79::1 dev eth0"] {
        assert!(network.contains(has), "{has}: {network}");
    }

    // A kernel answers a connection to a port that nothing listens on with a refusal, so only a program of the server answers.
    let (v4, v6) = &addresses[0];
    for address in [format!("{v4}:7001"), format!("[{v6}]:7001")] {
        let answered = async {
            for _ in 0..TRIES {
                let asked = host.run(&client, None, &["/bin/guest_probe", "ask", address.as_str()]).await;
                if asked.exit_code == 0 {
                    return asked.stdout;
                }
                tokio::time::sleep(PAUSE).await;
            }
            panic!("nothing answers at {address}");
        };
        let serve = ["/bin/guest_probe", "serve", address.as_str(), "hello"];
        let (_, answer) = tokio::join!(host.output(&server, &serve), answered);
        assert_eq!(answer, "hello", "{address}");
    }

    for vm in [server, client] {
        let answer = host.ask(DaemonControlReq::VmStop { vm_id_hex: vm }).await;
        assert!(!matches!(answer, DaemonControlResp::Error { .. }), "{answer:?}");
    }
    // `fabricd` leaves each namespace as the plugin made it, and the plugin then leaves nothing of its own.
    assert_eq!([pods.links(0), pods.links(1)], before);
    for (pod, bare) in bare.iter().enumerate() {
        pods.run_plugin("DEL", pod);
        assert_eq!(&pods.links(pod), bare, "{pod}");
    }
    assert_eq!(pods.left_by_delete(), (String::new(), Vec::new()));
}

/// Wait until the microVM `vm` of `host` gets an answer from `address`.
async fn reaches(host: &Host, vm: &str, address: &str) {
    let mut last = None;
    for _ in 0..TRIES {
        let ping = host.run(vm, None, &["/bin/busybox", "ping", "-6", "-c", "1", "-W", "1", address]).await;
        if ping.exit_code == 0 {
            return;
        }
        last = Some(ping);
        tokio::time::sleep(PAUSE).await;
    }
    let network = host.run(vm, None, &["/bin/sh", "-c", "cat /proc/net/if_inet6 /proc/net/ipv6_route"]).await;
    panic!("nothing answers at {address}: {last:?}\n{}", network.stdout);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs on two hosts: see the head of this file"]
async fn microvms_reach_each_other_by_the_addresses_of_their_fabric() {
    let one = Host::with_tunnel("one").await;
    let mut other = Host::with_tunnel("other").await;
    one.enrol(&other, false).await;
    other.enrol(&one, true).await;
    other.restart().await;
    let joined = other.ask(DaemonControlReq::JoinPeer { addr: one.status().await.listen_addr }).await;
    assert!(!matches!(joined, DaemonControlResp::Error { .. }), "{joined:?}");

    // A guest has the address of its fabric over IPv6.
    let boot = async |host: &Host, name: &str| host.boot_on(name, None, "FABRIC_TEST_KERNEL_IPV6").await;
    let (web, mover, db) = (boot(&one, "web").await, boot(&one, "mover").await, boot(&other, "db").await);
    let [web_vip, mover_vip, db_vip] = [one.vip("web").await, one.vip("mover").await, one.vip("db").await];
    assert_eq!(other.vip("db").await, db_vip, "both hosts are of one fabric");
    reaches(&one, &web, &db_vip).await;
    reaches(&other, &db, &web_vip).await;
    reaches(&one, &web, &mover_vip).await;

    // Requests count at the receiver, since an answer would go to the owner of the address.
    let requests = async || {
        let counters = other.sh(&db, "cat /proc/net/snmp6").await;
        let line = counters.lines().find(|line| line.starts_with("Icmp6InEchos ")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse::<u32>().unwrap()
    };
    let nic = one.sh(&mover, "grep -l ^02:fa:b1: /sys/class/net/*/address | cut -d/ -f5").await;
    let foreign = async |change: &str| {
        one.sh(&mover, &format!("/bin/busybox ip -6 address {change} {web_vip}/128 dev {}", nic.trim())).await;
    };
    foreign("add").await;
    let before = requests().await;
    for (source, more) in [(&web_vip, 0), (&mover_vip, 1)] {
        let ping = ["/bin/busybox", "ping", "-6", "-c", "1", "-W", "2", "-I", source.as_str(), db_vip.as_str()];
        one.run(&mover, None, &ping).await;
        assert_eq!(requests().await, before + more, "a request from {source}");
    }
    // With it, the microVM would keep its answers to the other one for itself.
    foreign("delete").await;

    // The address goes along with the microVM, and the hosts then route to the other one.
    let moved = one.ask(DaemonControlReq::VmMigrate { vm_id_hex: mover, target_peer: "other".into() }).await;
    let DaemonControlResp::VmMigrated { new_vm_id_hex, .. } = moved else { panic!("{moved:?}") };
    reaches(&one, &web, &mover_vip).await;
    reaches(&other, &new_vm_id_hex, &web_vip).await;
    reaches(&other, &db, &mover_vip).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs on two hosts: see the head of this file"]
async fn microvms_of_two_fabrics_reach_each_other_under_accepted_peering_grants() {
    let one = Host::with_tunnel("one").await;
    let other = Host::with_tunnel("other").await;
    one.enrol(&other, false).await;
    other.enrol(&one, false).await;
    let joined = other.ask(DaemonControlReq::JoinPeer { addr: one.status().await.listen_addr }).await;
    assert!(!matches!(joined, DaemonControlResp::Error { .. }), "{joined:?}");
    assert_ne!(one.status().await.fabric_id_hex, other.status().await.fabric_id_hex);

    // A guest has the address of its fabric over IPv6.
    let boot = async |host: &Host, name: &str| host.boot_on(name, None, "FABRIC_TEST_KERNEL_IPV6").await;
    let (web, cache, db) = (boot(&one, "web").await, boot(&one, "cache").await, boot(&other, "db").await);
    let (web_vip, db_vip) = (one.vip("web").await, other.vip("db").await);
    let is_answered = async |vm: &str| {
        let ping = ["/bin/busybox", "ping", "-6", "-c", "1", "-W", "2", db_vip.as_str()];
        one.run(vm, None, &ping).await.exit_code == 0
    };
    reaches(&one, &cache, &web_vip).await;
    assert!(!is_answered(&web).await, "the fabrics agreed on nothing");

    // Each side offers the address of its own microVM, and the other side accepts it.
    for (from, to, vm_name) in [(&one, &other, "web"), (&other, &one, "db")] {
        let offer = DaemonControlReq::OfferPeering { peer: to.name.into(), vm_name: vm_name.into(), valid_ms: 3_600_000 };
        let offered = from.ask(offer).await;
        let DaemonControlResp::PeeringGrants(offered) = &offered else { panic!("{offered:?}") };
        assert!(!is_answered(&web).await, "the grant for {vm_name} is only an offer");
        let accepted = to.ask(DaemonControlReq::AcceptPeering { grant_id_hex: offered[0].grant_id_hex.clone() }).await;
        let DaemonControlResp::PeeringGrants(accepted) = &accepted else { panic!("{accepted:?}") };
        assert!(accepted[0].accepted, "{accepted:?}");
    }
    reaches(&one, &web, &db_vip).await;
    reaches(&other, &db, &web_vip).await;
    assert!(!is_answered(&cache).await, "no grant names this microVM");

    let host_id_hex = one.status().await.host_id_hex;
    let revoked = other.ask(DaemonControlReq::RevokePeer { host_id_hex }).await;
    assert!(matches!(revoked, DaemonControlResp::EnrolledPeers(_)), "{revoked:?}");
    // Its own guests are told too, and send what goes to that address elsewhere again.
    let route = format!("{:032x} 80 ", u128::from(web_vip.parse::<Ipv6Addr>().unwrap()));
    for _ in 0..TRIES {
        let routes = other.run(&db, None, &["/bin/busybox", "cat", "/proc/net/ipv6_route"]).await;
        assert_eq!(routes.exit_code, 0, "{routes:?}");
        if !is_answered(&web).await && !routes.stdout.contains(&route) {
            return;
        }
        tokio::time::sleep(PAUSE).await;
    }
    panic!("a microVM of a revoked peer is still answered, or still has the route");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs on two hosts: see the head of this file"]
async fn a_host_of_another_fabric_boots_a_microvm_here_only_under_a_grant_and_both_record_its_use() {
    let lender = Host::launch(tempfile::tempdir().unwrap(), "lender", None).await;
    let borrower = Host::launch(tempfile::tempdir().unwrap(), "borrower", None).await;
    let devices = [(&lender, "lending", SigningKey::from_bytes(&[1; 32])), (&borrower, "borrowing", SigningKey::from_bytes(&[2; 32]))];
    for daemon in [&lender, &borrower] {
        for (host, owner, device) in &devices {
            daemon.enrol_owned(host, owner, device).await;
        }
    }
    let joined = borrower.ask(DaemonControlReq::JoinPeer { addr: lender.status().await.listen_addr }).await;
    assert!(matches!(joined, DaemonControlResp::Joined(_)), "{joined:?}");
    assert_ne!(lender.status().await.fabric_id_hex, borrower.status().await.fabric_id_hex);

    // It writes the initrd that the borrowed one boots from as well, and is none of the other host.
    let own = lender.boot("own").await;
    let initrd = lender.dir.path().join("initrd.cpio").display().to_string();
    let borrow = || DaemonControlReq::VmBootFleet {
        target_peer: Some("lender".into()),
        required_arch: None,
        required_gpu: false,
        kernel_path: Some(path_from("FABRIC_TEST_KERNEL").display().to_string()),
        initrd_path: Some(initrd.clone()),
        cmdline: "panic=-1".into(),
        vcpus: 1,
        memory_bytes: MEMORY,
        workspace_dir: None,
        workspace_id: None,
        enable_rosetta: false,
        vm_name: Some("lent".into()),
        rootfs_image: None,
        persistent: None,
        unmodified: None,
        enable_gpu: None,
        runtime_id: Some(RuntimeId::CORE_KVM.into()),
    };
    let refused = borrower.ask(borrow()).await;
    assert!(matches!(&refused, DaemonControlResp::Error { message } if message.contains("no peering grant is in force")), "{refused:?}");

    let offer = DaemonControlReq::OfferPeering { peer: "borrower".into(), vm_name: "own".into(), valid_ms: 3_600_000 };
    let offered = lender.ask(offer).await;
    let DaemonControlResp::PeeringGrants(offered) = &offered else { panic!("{offered:?}") };
    let accepted = borrower.ask(DaemonControlReq::AcceptPeering { grant_id_hex: offered[0].grant_id_hex.clone() }).await;
    assert!(matches!(&accepted, DaemonControlResp::PeeringGrants(grants) if grants[0].accepted), "{accepted:?}");

    let booted = borrower.ask(borrow()).await;
    let DaemonControlResp::VmInfo(lent) = booted else { panic!("{booted:?}") };
    assert_eq!(lent.owner_node.as_deref(), Some("lender"));
    assert_eq!(borrower.sh(&lent.vm_id_hex, "echo lent").await, "lent\n");
    for request in [DaemonControlReq::VmPing { vm_id_hex: own.clone() }, DaemonControlReq::VmStop { vm_id_hex: own.clone() }] {
        let answer = borrower.ask(request).await;
        assert!(matches!(answer, DaemonControlResp::Error { .. }), "{answer:?}");
    }
    assert_eq!(lender.sh(&own, "echo runs").await, "runs\n");

    // The last window ends with the microVM.
    let stopped = borrower.ask(DaemonControlReq::VmStop { vm_id_hex: lent.vm_id_hex }).await;
    assert!(matches!(stopped, DaemonControlResp::Ack), "{stopped:?}");
    let ids = (lender.id().await, borrower.id().await);
    for _ in 0..TRIES {
        if lender.has_receipt_with(ids.1).await && borrower.has_receipt_with(ids.0).await {
            return;
        }
        tokio::time::sleep(PAUSE).await;
    }
    panic!("the use of the microVM is not in both ledgers");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn the_workloads_of_a_guest_stop_until_its_clock_and_caches_are_right() {
    /// Seconds since the Unix epoch, long after any run of this test.
    const LATER: u64 = 4_000_000_000;
    const DROPS: &str = "sed -n 's/^drop_[a-z]* //p' /proc/vmstat";

    let host = Host::start(None).await;
    let vm = host.boot("sleeper").await;
    host.sh(&vm, "(while :; do echo >> /tmp/ticks; sleep 0.02; done) >/dev/null 2>&1 &").await;
    assert_eq!(host.sh(&vm, DROPS).await, "0\n0\n");

    assert_eq!(host.ask_agent(&vm, &GuestAgentReq::FreezeWorkloads), GuestAgentResp::Ack);
    // The agent goes on, and what it starts stops as well.
    let held = tokio::time::timeout(Duration::from_secs(3), host.sh(&vm, "sleep 0.5; echo ran")).await;
    assert!(held.is_err(), "a workload runs: {held:?}");

    assert_eq!(host.ask_agent(&vm, &GuestAgentReq::ThawWorkloads { unix_ms: LATER * 1_000 }), GuestAgentResp::Ack);
    let drops = tokio::time::timeout(Duration::from_secs(60), host.sh(&vm, DROPS)).await.expect("workloads run again");
    assert_eq!(drops, "1\n1\n", "the page cache, and the entries and inodes");
    let clock: u64 = host.sh(&vm, "date +%s").await.trim().parse().unwrap();
    assert!((LATER..LATER + 600).contains(&clock), "{clock}");
    host.sh(&vm, "before=$(wc -l < /tmp/ticks); while [ $(wc -l < /tmp/ticks) = $before ]; do sleep 0.05; done").await;
}

/// A script that starts `guest_probe` with `arguments` and leaves its process id in `/tmp/<name>`.
fn started(name: &str, arguments: &str) -> String {
    format!("/bin/guest_probe {arguments} >/dev/null 2>&1 & echo $! > /tmp/{name}")
}

/// A script that waits until a program at `port` of the guest has a connection.
fn established(port: u16) -> String {
    format!("while ! grep -q ':{port:04X} [0-9A-F:]* 01 ' /proc/net/tcp; do sleep 0.05; done")
}

/// What the agent answers to `PrepareTemplate` when it refuses.
fn refused(host: &Host, vm: &str) -> String {
    match host.ask_agent(vm, &GuestAgentReq::PrepareTemplate) {
        GuestAgentResp::Error { message } => message,
        other => panic!("{other:?}"),
    }
}

/// Ends once the workload that writes to `/tmp/ticks` has written again.
const TICKS: &str = "before=$(wc -l < /tmp/ticks); while [ $(wc -l < /tmp/ticks) = $before ]; do sleep 0.05; done";
const TICKER: &str = "(while :; do echo >> /tmp/ticks; sleep 0.02; done) >/dev/null 2>&1 &";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn a_warm_guest_is_captured_as_a_template_and_goes_on() {
    let host = Host::start(None).await;
    let vm = host.boot("warm").await;
    host.sh(&vm, TICKER).await;
    let capture = async || host.ask(DaemonControlReq::VmCaptureTemplate { vm: "warm".into() }).await;
    let retire = async |template: &str| host.ask(DaemonControlReq::VmRetireTemplate { template: template.into() }).await;

    let answer = capture().await;
    let DaemonControlResp::Error { message } = &answer else { panic!("{answer:?}") };
    assert!(message.contains(TEMPLATE_READY_PATH), "{message}");
    host.sh(&vm, TICKS).await;

    host.sh(&vm, &format!("touch {TEMPLATE_READY_PATH}")).await;
    let mut templates = Vec::new();
    for _ in 0..2 {
        let answer = capture().await;
        let DaemonControlResp::VmTemplate { template, .. } = answer else { panic!("{answer:?}") };
        host.sh(&vm, TICKS).await;
        templates.push(template);
    }
    let snapshots = host.state().join("ch-vms").join(&vm).join("snapshots");
    assert_eq!(fs::read_dir(snapshots).unwrap().count(), 0, "the store has all of it");

    // The second took the place of the first.
    let answer = retire(&templates[0]).await;
    assert!(matches!(answer, DaemonControlResp::Error { .. }), "{answer:?}");
    let chunks = || fs::read_dir(host.state().join("checkpoints/snapshots/chunks")).unwrap().count();
    assert!(chunks() > 0);
    assert_eq!(retire(&templates[1]).await, DaemonControlResp::Ack);
    assert!(matches!(retire(&templates[1]).await, DaemonControlResp::Error { .. }));
    // Nothing else has pinned any of it.
    for _ in 0..TRIES {
        if chunks() == 0 {
            return;
        }
        tokio::time::sleep(PAUSE).await;
    }
    panic!("{} chunks of retired templates stay", chunks());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of this file"]
async fn clones_of_a_template_run_beside_it_as_guests_of_their_own() {
    let host = Host::with_tunnel("example-host").await;
    // A kernel with this driver reseeds its generator when the VMM says that the guest is a copy. A guest may have a kernel without it.
    let without_driver = "initcall_blacklist=vmgenid_plaform_driver_init";
    let warm = host.boot_with("warm", None, "FABRIC_TEST_KERNEL_IPV6", 1, without_driver).await;
    host.sh(&warm, "test -d /sys/bus/platform/drivers && test ! -e /sys/bus/platform/drivers/vmgenid").await;
    host.sh(&warm, TICKER).await;
    // It draws random numbers all the time, and writes each behind the hardware address that the guest has then.
    let nic = host.sh(&warm, "grep -l ^02:fa:b1: /sys/class/net/*/address").await;
    let own = host.sh(&warm, &format!("cat {nic}")).await;
    host.sh(&warm, &format!("/bin/guest_probe draw {} > /tmp/drawn 2>/dev/null & echo $! > /tmp/drawer", nic.trim())).await;
    // The kernel also reseeds on its own, each time after half the uptime in whole seconds and at least one second. From any start in the first two seconds, that is before 44 seconds and not again before 63. In between, only what a clone is given can make it draw other numbers. The clock of a clone also counts the time since the capture.
    host.sh(&warm, "while [ $(cut -d. -f1 /proc/uptime) -lt 44 ]; do sleep 1; done").await;
    host.sh(&warm, &format!("touch {TEMPLATE_READY_PATH}")).await;
    let captured = host.ask(DaemonControlReq::VmCaptureTemplate { vm: "warm".into() }).await;
    let DaemonControlResp::VmTemplate { template, .. } = captured else { panic!("{captured:?}") };

    let scale = async |template: &str, name: &str| {
        host.ask(DaemonControlReq::VmScaleFrom { template: template.into(), vm_name: name.into() }).await
    };
    let mut guests = vec![("warm", warm)];
    for name in ["first", "second"] {
        let answer = scale(&template, name).await;
        let DaemonControlResp::VmInfo(info) = answer else { panic!("{answer:?}") };
        assert_eq!(info.vm_name.as_deref(), Some(name));
        guests.push((name, info.vm_id_hex));
    }

    let mut machines = BTreeSet::new();
    for (_, id) in &guests[1..] {
        machines.insert(host.sh(id, "cat /etc/machine-id").await);
    }
    assert_eq!(machines.len(), 2, "{machines:?}");

    // The workload goes on in each, without a start.
    let mut nics = BTreeSet::new();
    for (_, id) in &guests {
        host.sh(id, TICKS).await;
        nics.insert(host.sh(id, "grep -h ^02:fa:b1: /sys/class/net/*/address").await);
    }
    assert_eq!(nics.len(), guests.len(), "{nics:?}");

    // What each clone drew once it was a guest of its own.
    let mut drawn = Vec::new();
    for (_, id) in &guests[1..] {
        let enough = format!("while [ $(grep -vc '^{}' /tmp/drawn) -lt 500 ]; do sleep 0.05; done", own.trim());
        host.sh(id, &format!("{enough}; kill $(cat /tmp/drawer)")).await;
        let lines = host.sh(id, &format!("grep -v '^{}' /tmp/drawn | head -n 500", own.trim())).await;
        drawn.push(lines.lines().map(|line| line.split(' ').nth(1).unwrap().to_owned()).collect::<BTreeSet<_>>());
    }
    let shared: Vec<_> = drawn[0].intersection(&drawn[1]).collect();
    assert!(shared.is_empty(), "two clones draw the same random numbers: {shared:?}");

    for (from, to) in [(0, 1), (1, 2), (2, 0)] {
        reaches(&host, &guests[from].1, &host.vip(guests[to].0).await).await;
    }

    // Two of one name cannot be told apart, and only a template that was not retired starts clones.
    let refusal = async |template: &str, name: &str| match scale(template, name).await {
        DaemonControlResp::Error { message } => message,
        other => panic!("{other:?}"),
    };
    assert!(refusal(&template, "first").await.contains("already running"));
    let retired = host.ask(DaemonControlReq::VmRetireTemplate { template: template.clone() }).await;
    assert_eq!(retired, DaemonControlResp::Ack);
    refusal(&template, "third").await;
    let DaemonControlResp::VmList(running) = host.ask(DaemonControlReq::VmList).await else { panic!("no list") };
    assert_eq!(running.len(), guests.len(), "{running:?}");
    host.sh(&guests[1].1, TICKS).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of this file"]
async fn what_a_guest_has_swapped_to_its_host_is_in_its_template() {
    /// Prints 64 MiB of text.
    const TEXT: &str = "yes swapped | head -c 67108864";
    const SWAPS: &str = "while ! grep -q ^/dev/nbd0 /proc/swaps; do sleep 0.1; done";
    /// Has the kernel swap until at least half of the file is on the host. The fourth column has KiB.
    const SWAP_OUT: &str = "swapped() { set -- $(grep ^/dev/nbd0 /proc/swaps); echo $4; }
        while [ $(swapped) -lt 32768 ]; do echo '16M swappiness=200' > /sys/fs/cgroup/memory.reclaim || :; done";

    let host = Host::start(None).await;
    let warm = host.boot_on("warm", None, "FABRIC_TEST_KERNEL_IPV6").await;
    let sh = async |vm: &str, script: &str| {
        let done = tokio::time::timeout(Duration::from_secs(120), host.sh(vm, script)).await;
        done.unwrap_or_else(|_| panic!("it does not end: {script}"));
    };
    sh(&warm, SWAPS).await;
    sh(&warm, &format!("mkdir /tmp/held; mount -t tmpfs tmpfs /tmp/held; {TEXT} > /tmp/held/text")).await;
    sh(&warm, SWAP_OUT).await;
    sh(&warm, &format!("touch {TEMPLATE_READY_PATH}")).await;

    // The stream to the swap on the host is a connection, so the guest is only captured without it.
    let captured = host.ask(DaemonControlReq::VmCaptureTemplate { vm: "warm".into() }).await;
    let DaemonControlResp::VmTemplate { template, .. } = captured else { panic!("{captured:?}") };
    let answer = host.ask(DaemonControlReq::VmScaleFrom { template, vm_name: "clone".into() }).await;
    let DaemonControlResp::VmInfo(clone) = answer else { panic!("{answer:?}") };
    for vm in [&warm, &clone.vm_id_hex] {
        sh(vm, &format!("{TEXT} | cmp - /tmp/held/text")).await;
        // Each swaps to a place of its own again.
        sh(vm, SWAPS).await;
        sh(vm, SWAP_OUT).await;
    }
    for vm in [&warm, &clone.vm_id_hex] {
        sh(vm, &format!("{TEXT} | cmp - /tmp/held/text")).await;
    }
}

/// The benchmark of gate I6 for clones of a template. It prints how long they take, which depends on the machine, and holds them to the work that makes them fast: none boots a kernel or starts its workload.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn i6_a_clone_of_a_ready_template_goes_on_without_a_boot() {
    const CLONES: usize = 20;
    /// What a kernel prints first.
    const BOOTED: &str = "Linux version ";

    let host = Host::start(None).await;
    let vm = host.boot("warm").await;
    let console = |id: &str| {
        let text = fs::read(host.state().join("ch-vms").join(id).join("serial.log")).unwrap();
        String::from_utf8_lossy(&text).into_owned()
    };
    assert!(console(&vm).contains(BOOTED), "the console does not show a boot");
    host.sh(&vm, &format!("{TICKER} echo $! > /tmp/ticker; touch {TEMPLATE_READY_PATH}")).await;
    let captured = host.ask(DaemonControlReq::VmCaptureTemplate { vm }).await;
    let DaemonControlResp::VmTemplate { template, .. } = captured else { panic!("{captured:?}") };

    let (mut waits, mut memories) = (Vec::new(), None);
    for number in 0..CLONES {
        let asked = std::time::Instant::now();
        let request = DaemonControlReq::VmScaleFrom { template: template.clone(), vm_name: format!("clone-{number}") };
        let answer = host.ask(request).await;
        waits.push(asked.elapsed());
        let DaemonControlResp::VmInfo(info) = answer else { panic!("{answer:?}") };
        // The process that was warm at the capture is the one that runs.
        host.sh(&info.vm_id_hex, &format!("kill -0 $(cat /tmp/ticker); {TICKS}")).await;
        let shown = console(&info.vm_id_hex);
        assert!(!shown.contains(BOOTED), "{shown}");
        let stopped = host.ask(DaemonControlReq::VmStop { vm_id_hex: info.vm_id_hex }).await;
        assert_eq!(stopped, DaemonControlResp::Ack);
        // All of them start from one file, which none may change.
        let [template] = fs::read_dir(host.state().join("templates")).unwrap().map(|entry| entry.unwrap().path()).collect::<Vec<_>>().try_into().unwrap();
        let memory = blake3::hash(&fs::read(template.join("memory-ranges")).unwrap());
        assert_eq!(*memories.get_or_insert(memory), memory);
    }
    waits.sort();
    let at = |percent: usize| waits[(CLONES * percent).div_ceil(100) - 1];
    println!("scale_from of a ready template, {CLONES} clones: p50 {:?}, p99 {:?}", at(50), at(99));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn a_guest_is_a_template_once_it_is_warm_and_connected_to_nothing() {
    let host = Host::start(None).await;
    let vm = host.boot("template").await;
    host.sh(&vm, TICKER).await;

    // Only the workload can tell that it is warm.
    assert!(refused(&host, &vm).contains(TEMPLATE_READY_PATH));
    host.sh(&vm, &format!("mkdir {TEMPLATE_READY_PATH}")).await;
    assert!(refused(&host, &vm).contains("is not a file"));
    host.sh(&vm, &format!("rmdir {TEMPLATE_READY_PATH}; touch {TEMPLATE_READY_PATH}")).await;

    // Something outside has a connection to a program of the guest.
    host.sh(&vm, &started("server", "keep 127.0.0.1:8080")).await;
    let port = host.publish(&vm, 8080, LoopbackScope::Isolated).await;
    let client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    host.sh(&vm, &established(8080)).await;
    let listed = refused(&host, &vm);
    assert!(listed.contains("from outside to") && listed.contains(":8080"), "{listed}");
    host.sh(&vm, TICKS).await;
    drop(client);
    host.sh(&vm, "kill $(cat /tmp/server)").await;

    // Somebody outside uses a program of the guest.
    let cat = GuestAgentReq::ShellStart { argv: vec!["cat".into()], cwd: None, tty: Some(false), rows: None, cols: None };
    let (session, answer) = host.begin_with_agent(&vm, &cat);
    assert_eq!(answer, GuestAgentResp::StreamReady);
    let listed = refused(&host, &vm);
    assert!(listed.contains("a session that runs cat"), "{listed}");
    drop(session);

    // A program of the guest is about to reach something outside, which never answers.
    host.sh(&vm, "route add -net 192.0.2.0 netmask 255.255.255.0 dev lo").await;
    host.sh(&vm, &started("client", "hold 192.0.2.1:80")).await;
    host.sh(&vm, "while ! grep -q ' 010200C0:0050 02 ' /proc/net/tcp; do sleep 0.05; done").await;
    let listed = refused(&host, &vm);
    assert!(listed.contains("tcp") && listed.contains("192.0.2.1:80"), "{listed}");
    host.sh(&vm, "kill $(cat /tmp/client)").await;

    // One that listens is no connection, and neither is one within the guest. What the agent has open for telemetry it closes.
    host.sh(&vm, &started("server", "keep 127.0.0.1:8081")).await;
    host.sh(&vm, &started("client", "hold 127.0.0.1:8081")).await;
    host.sh(&vm, &started("exporter", "hold 127.0.0.1:4317")).await;
    host.sh(&vm, &format!("{}; {}", established(8081), established(4317))).await;
    assert_eq!(host.ask_agent(&vm, &GuestAgentReq::PrepareTemplate), GuestAgentResp::Ack);
    let held = tokio::time::timeout(Duration::from_secs(3), host.sh(&vm, "sleep 0.5; echo ran")).await;
    assert!(held.is_err(), "a workload runs: {held:?}");

    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let thaw = GuestAgentReq::ThawWorkloads { unix_ms: u64::try_from(now.as_millis()).unwrap() };
    assert_eq!(host.ask_agent(&vm, &thaw), GuestAgentResp::Ack);
    host.sh(&vm, TICKS).await;
    // The agent reaches its host again.
    host.output(&vm, &["/bin/guest_probe", "export"]).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn a_guest_uses_some_of_its_vcpus_while_all_stay_online() {
    /// Prints which vCPUs each process of the guest may use that is no thread of the kernel, without repeats.
    const ALLOWED: &str = r#"for dir in /proc/[0-9]*; do
        if tr -d '\0' < $dir/cmdline 2>/dev/null | grep -q .; then sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' $dir/task/*/status; fi
    done | sort -u"#;

    let host = Host::start(None).await;
    let vm = host.boot_with("elastic", None, "FABRIC_TEST_KERNEL", 4, &format!("{ACTIVE_VCPUS_FLAG}2")).await;
    let online = "cat /sys/devices/system/cpu/online";
    assert_eq!(host.sh(&vm, ALLOWED).await, "0-1\n");
    assert_eq!(host.sh(&vm, online).await, "0-3\n");
    // One that goes on over the changes, and one that chose a vCPU for itself.
    host.sh(&vm, "sleep 1000 >/dev/null 2>&1 & echo $! > /tmp/before; taskset 1 sleep 1000 >/dev/null 2>&1 & echo $! > /tmp/chosen").await;

    let use_vcpus = |count| host.ask_agent(&vm, &GuestAgentReq::SetActiveVcpus { count });
    assert_eq!(use_vcpus(3), GuestAgentResp::Ack);
    assert_eq!(host.sh(&vm, "sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' /proc/$(cat /tmp/before)/status /proc/$(cat /tmp/chosen)/status /proc/1/status").await, "0-2\n0\n0-2\n");
    assert_eq!(host.sh(&vm, "cat /sys/fs/cgroup/fabric-workloads/cpuset.cpus.effective").await, "0-2\n");

    assert_eq!(use_vcpus(1), GuestAgentResp::Ack);
    assert_eq!(host.sh(&vm, ALLOWED).await, "0\n");
    assert_eq!(host.sh(&vm, online).await, "0-3\n");
    for refused in [GuestAgentReq::SetActiveVcpus { count: 5 }, GuestAgentReq::SetActiveVcpus { count: 0 }, GuestAgentReq::SetOnlineVcpus { count: 5 }] {
        let answer = host.ask_agent(&vm, &refused);
        assert!(matches!(answer, GuestAgentResp::Error { .. }), "{refused:?}: {answer:?}");
    }
    assert_eq!(host.ask_agent(&vm, &GuestAgentReq::SetOnlineVcpus { count: 3 }), GuestAgentResp::Ack);
    assert_eq!(host.sh(&vm, online).await, "0-2\n");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots a microVM: see the head of this file"]
async fn the_agent_of_a_guest_counts_the_record_locks_that_its_programs_hold() {
    let host = Host::start(None).await;
    let vm = host.boot("locker").await;
    let locks = || match host.ask_agent(&vm, &GuestAgentReq::Telemetry) {
        GuestAgentResp::Telemetry { posix_locks, .. } => posix_locks,
        other => panic!("{other:?}"),
    };
    let become_held = async |expected| {
        let limit = Duration::from_secs(60);
        let counted = tokio::time::timeout(limit, async {
            while locks() != Some(expected) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        assert!(counted.await.is_ok(), "{:?} instead of {expected}", locks());
    };

    assert_eq!(locks(), Some(0));
    host.sh(&vm, "for name in one two; do /bin/guest_probe lock /tmp/$name >/dev/null 2>&1 & done").await;
    become_held(2).await;
    host.sh(&vm, "rm /tmp/one").await;
    become_held(1).await;
    host.sh(&vm, "rm /tmp/two").await;
    become_held(0).await;
}
