//! `ocishim` has its own copy of the control protocol of `fabricd`, and of the bundles that hold a stack release. Here the daemon and the control plane read what it sends.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fabric_control::ControlQuorum;
use fabric_node::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, DaemonVmInfo, FabricDaemon, read_cbor_frame,
    send_daemon_request, write_cbor_frame,
};
use fabric_schema::exec::StdioMode;
use fabric_schema::guest_rpc::{GuestExecId, SecretFile, ShellFrame};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::ArtifactRoot;
use fabric_traits::{ContainerRuntime, ExecSpec, LoopbackScope, QuorumStore};
use ocishim::{
    ExecEvent, ExecOutput, ExecProcess, FabricDaemonConfig, FabricDaemonRuntime, HostBind, MockOciRegistryServer,
    PublishedPort, captured_process_state,
};
use tempfile::TempDir;
use tokio::net::{UnixListener, UnixStream};

const VM: &str = "0a0b0c0d0e0f00010203040506070809";
const SNAPSHOT: Digest32 = Digest32([0x5a; 32]);
const FREE_PORT: u16 = 49_152;

/// A `fabricd` without a virtual machine monitor: it answers for the one microVM itself, and leaves every other request to the daemon behind it.
struct Host {
    dir: TempDir,
    daemon: FabricDaemon,
    registry: MockOciRegistryServer,
    requests: Arc<Mutex<Vec<DaemonControlReq>>>,
}

impl Host {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for file in ["vmlinux", "init"] {
            std::fs::write(dir.path().join(file), file).unwrap();
        }
        let behind = dir.path().join("fabricd.sock");
        let daemon = FabricDaemon::start(DaemonConfig {
            state_dir: dir.path().join("state"),
            node_name: "node".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: behind.clone(),
            bootstrap_peers: Vec::new(),
        })
        .await
        .unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let listener = UnixListener::bind(dir.path().join("vm.sock")).unwrap();
        let seen = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(answer(stream, behind.clone(), Arc::clone(&seen)));
            }
        });
        let registry = MockOciRegistryServer::start().await.unwrap();
        // Two empty blocks end an archive, so this one has no files.
        let layer = ("application/vnd.oci.image.layer.v1.tar".into(), vec![0; 1024], false);
        registry.publish_image("library/app", "v1", vec![layer], None).unwrap();
        Self { dir, daemon, registry, requests }
    }

    /// A runtime that sends its requests to `socket`.
    fn runtime(&self, socket: &str) -> FabricDaemonRuntime {
        let path = |name: &str| self.dir.path().join(name);
        let mut config = FabricDaemonConfig::host_default(path(socket));
        config.kernel_path = Some(path("vmlinux"));
        config.guest_init_path = Some(path("init"));
        config.registry_endpoint = Some(self.registry.endpoint());
        config.work_dir = path("work");
        config.vcpus = 3;
        FabricDaemonRuntime::new(config)
    }

    /// The requests since the last call, without the questions what the daemon can do.
    fn requests(&self) -> Vec<DaemonControlReq> {
        let mut requests = std::mem::take(&mut *self.requests.lock().unwrap());
        requests.retain(|request| *request != DaemonControlReq::Status);
        requests
    }

    fn request(&self) -> DaemonControlReq {
        let mut requests = self.requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        requests.remove(0)
    }
}

async fn answer(mut stream: UnixStream, behind: PathBuf, seen: Arc<Mutex<Vec<DaemonControlReq>>>) {
    let request: DaemonControlReq = read_cbor_frame(&mut stream).await.expect("a request that the daemon can read");
    seen.lock().unwrap().push(request.clone());
    let reply = match &request {
        DaemonControlReq::VmBootInteractive { runtime_id, vcpus, memory_bytes, .. } => {
            DaemonControlResp::VmInfo(running(runtime_id.clone().unwrap(), *vcpus, *memory_bytes))
        }
        DaemonControlReq::VmExec { .. } => {
            DaemonControlResp::GuestExec { exit_code: 3, stdout: b"out".to_vec(), stderr: b"err".to_vec() }
        }
        DaemonControlReq::VmShell { .. } => DaemonControlResp::StreamReady,
        DaemonControlReq::VmPublishPort { .. } => {
            DaemonControlResp::VmPortPublished { host_port: FREE_PORT, unreached: vec!["peer".into()] }
        }
        DaemonControlReq::VmSnapshot { vm_id_hex, .. } => {
            DaemonControlResp::VmSnapshotted { vm_id_hex: vm_id_hex.clone(), snapshot_root: SNAPSHOT }
        }
        DaemonControlReq::VmReplaceSecrets { .. }
        | DaemonControlReq::VmAttachBind { .. }
        | DaemonControlReq::VmDetachBind { .. }
        | DaemonControlReq::VmSignal { .. }
        | DaemonControlReq::VmStop { .. } => DaemonControlResp::Ack,
        other => send_daemon_request(&behind, other).await.unwrap(),
    };
    write_cbor_frame(&mut stream, &reply).await.unwrap();
    if reply == DaemonControlResp::StreamReady {
        echo(stream).await;
    }
}

/// Send back what comes in until it ends, on standard output, and then the size of the terminal as an exit code.
async fn echo(mut stream: UnixStream) {
    let mut size = 0;
    loop {
        let reply = match read_cbor_frame(&mut stream).await.unwrap() {
            ShellFrame::Stdin(data) => ShellFrame::Stdout(data),
            ShellFrame::Resize { rows, cols } => {
                size = i32::from(rows) * i32::from(cols);
                continue;
            }
            ShellFrame::Eof => ShellFrame::Exit(size),
            other => panic!("a client sent {other:?}"),
        };
        let ends = matches!(reply, ShellFrame::Exit(_));
        write_cbor_frame(&mut stream, &reply).await.unwrap();
        if ends {
            return;
        }
    }
}

fn running(runtime_id: String, vcpus: u32, memory_bytes: u64) -> DaemonVmInfo {
    DaemonVmInfo {
        vm_id_hex: VM.into(),
        runtime_id,
        state: "Running".into(),
        vcpus,
        memory_bytes,
        started_at_boot_ms: 1,
        last_snapshot_root: None,
        owner_node: Some("node".into()),
        workspace_id: None,
        vm_name: None,
        rootfs_image: None,
        persistent: None,
        unmodified: None,
        enable_gpu: None,
        wg_vip: None,
        standby_shadow: None,
        durable_disk_root_hex: None,
        guest_ip: None,
    }
}

fn command(argv: &[&str], stdin: StdioMode) -> ExecSpec {
    ExecSpec {
        argv: argv.iter().map(ToString::to_string).collect(),
        env: vec![("LANG".into(), "C".into())],
        cwd: "/srv".into(),
        uid: 7,
        gid: 8,
        pty: matches!(stdin, StdioMode::Tty { .. }),
        memoize_hermetic: false,
        trace: None,
        state: fabric_schema::exec::SelfSyscallState { stdin, ..captured_process_state() },
    }
}

/// Pull the image and start the pod `pod` of it.
async fn start_pod(host: &Host) -> (FabricDaemonRuntime, ArtifactRoot) {
    let runtime = host.runtime("vm.sock");
    let image = runtime.resolve_oci("app:v1").await.unwrap();
    runtime.create_pod_microvm("pod", &image).await.unwrap();
    (runtime, image)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_daemon_reads_how_a_pod_boots_and_stops() {
    let host = Host::start().await;
    let (runtime, _) = start_pod(&host).await;
    let DaemonControlReq::VmBootInteractive {
        kernel_path,
        initrd_path: Some(initrd),
        vcpus: 3,
        runtime_id: Some(runtime_id),
        workspace_dir: None,
        enable_rosetta: false,
        vm_name: None,
        rootfs_image: None,
        persistent: None,
        unmodified: None,
        enable_gpu: None,
        network_namespace: None,
        ..
    } = host.request()
    else {
        panic!("another request than the boot of a pod");
    };
    assert_eq!(Path::new(&kernel_path), host.dir.path().join("vmlinux"));
    assert_eq!(runtime_id, runtime.config().runtime_id);
    assert!(Path::new(&initrd).exists());

    assert_eq!(runtime.commit_merkle("pod").await.unwrap(), SNAPSHOT);
    assert_eq!(host.request(), DaemonControlReq::VmSnapshot { vm_id_hex: VM.into(), snap_name: "commit-1".into() });

    runtime.stop_container_vm("pod").await.unwrap();
    assert_eq!(host.request(), DaemonControlReq::VmStop { vm_id_hex: VM.into() });
    assert!(!Path::new(&initrd).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_daemon_reads_the_commands_of_a_pod() {
    let host = Host::start().await;
    let (runtime, _) = start_pod(&host).await;
    host.requests();

    let spec = command(&["id", "-u"], StdioMode::DevNull);
    let exec = runtime.exec("pod", spec.clone()).await.unwrap();
    let expected = DaemonControlReq::VmExec {
        vm_id_hex: VM.into(),
        argv: spec.argv.clone(),
        cwd: Some(spec.cwd.clone()),
        env: spec.env.clone(),
        stdin: Vec::new(),
        exec_id: Some(GuestExecId(exec.exec_id)),
        process: Some(spec.process_attributes()),
        root: None,
        pid_namespace: None,
        join_pid_namespace: None,
    };
    assert_eq!(host.request(), expected);
    let Some(ExecProcess::Finished(output)) = runtime.take_exec(exec.exec_id).await else {
        panic!("the command did not end");
    };
    assert_eq!(output, ExecOutput { exit_code: 3, stdout: b"out".to_vec(), stderr: b"err".to_vec() });

    let spec = command(&["sh"], StdioMode::Tty { rows: 30, cols: 100 });
    let exec = runtime.exec("pod", spec.clone()).await.unwrap();
    let expected = DaemonControlReq::VmShell {
        vm_id_hex: VM.into(),
        argv: spec.argv.clone(),
        cwd: Some(spec.cwd.clone()),
        tty: Some(true),
        rows: Some(30),
        cols: Some(100),
        env: Some(spec.env.clone()),
        exec_id: Some(GuestExecId(exec.exec_id)),
        process: Some(spec.process_attributes()),
        root: None,
        pid_namespace: None,
        join_pid_namespace: None,
    };
    assert_eq!(host.request(), expected);
    let Some(ExecProcess::Running(session)) = runtime.take_exec(exec.exec_id).await else {
        panic!("the shell did not start");
    };
    let (mut input, mut events) = session.split();
    input.write(b"typed").await.unwrap();
    assert_eq!(events.next().await.unwrap(), ExecEvent::Stdout(b"typed".to_vec()));
    input.resize(5, 7).await.unwrap();
    input.close().await.unwrap();
    assert_eq!(events.next().await.unwrap(), ExecEvent::Exit(35));

    runtime.signal_exec("pod", exec.exec_id, 15, true).await.unwrap();
    let expected =
        DaemonControlReq::VmSignal { vm_id_hex: VM.into(), exec_id: GuestExecId(exec.exec_id), signal: 15, all: true };
    assert_eq!(host.request(), expected);
}

/// The runtime asks what the daemon can do before each of these, and gives up when a name is missing from the answer.
#[tokio::test(flavor = "multi_thread")]
async fn the_daemon_can_and_does_read_what_a_running_pod_is_given() {
    let host = Host::start().await;
    let (runtime, _) = start_pod(&host).await;
    host.requests();

    let secrets = BTreeMap::from([("key".to_string(), b"made-up".to_vec())]);
    runtime.update_pod_secrets("pod", secrets).await.unwrap();
    let secrets = vec![SecretFile { name: "key".into(), value: b"made-up".to_vec() }];
    assert_eq!(host.request(), DaemonControlReq::VmReplaceSecrets { vm_id_hex: VM.into(), secrets });

    let bind = HostBind { source: "/host/data".into(), target: "/data".into(), read_only: true };
    runtime.attach_bind("pod", &bind, Some("/run/app")).await.unwrap();
    let expected = DaemonControlReq::VmAttachBind {
        vm_id_hex: VM.into(),
        source: "/host/data".into(),
        target: "/data".into(),
        read_only: true,
        root: Some("/run/app".into()),
    };
    assert_eq!(host.request(), expected);
    runtime.detach_bind("pod", "/data", Some("/run/app")).await.unwrap();
    let expected =
        DaemonControlReq::VmDetachBind { vm_id_hex: VM.into(), target: "/data".into(), root: Some("/run/app".into()) };
    assert_eq!(host.request(), expected);

    for scope in [LoopbackScope::Isolated, LoopbackScope::MeshShared] {
        let port = PublishedPort { host_port: 0, guest_port: 80 };
        assert_eq!(runtime.publish("pod", port, scope).await.unwrap(), FREE_PORT);
        let expected = DaemonControlReq::VmPublishPort { vm_id_hex: VM.into(), host_port: 0, guest_port: 80, scope };
        assert_eq!(host.request(), expected);
    }
}

/// Nothing stands between the two here.
#[tokio::test(flavor = "multi_thread")]
async fn a_boot_that_the_daemon_refuses_leaves_nothing_behind() {
    let host = Host::start().await;
    std::fs::remove_file(host.dir.path().join("vmlinux")).unwrap();
    let runtime = host.runtime("fabricd.sock");
    assert_eq!(runtime.list_vms().await.unwrap(), []);
    let image = runtime.resolve_oci("app:v1").await.unwrap();
    let refused = runtime.create_pod_microvm("pod", &image).await.unwrap_err();
    assert!(refused.to_string().contains("fabricd VmBootInteractive: "), "{refused}");
    assert_eq!(runtime.list_vms().await.unwrap(), []);
    assert_eq!(std::fs::read_dir(host.dir.path().join("work")).unwrap().count(), 0);
    host.daemon.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_control_plane_admits_the_stack_in_a_bundle() {
    let host = Host::start().await;
    let digest = |byte: u8| serde_json::to_string(&[byte; 32]).unwrap();
    let bundle = format!(
        r#"{{"bundle_ref":"stacks/shop:v1","stack_id":"shop","release_epoch":7,"membership_epoch":3,"nodes":[
            {{"node_id":"web","runtime_id":"core.kvm","image_digest_hex":{},"replicas":2,
              "volume_rollback":"RollbackWithStack","secret_policy":"ForkStrip","vault_secret_ref":null}},
            {{"node_id":"db","runtime_id":"core.kvm","image_digest_hex":{},"replicas":1,
              "volume_rollback":"SnapshotBeforeCutover","secret_policy":"ForkStrip","vault_secret_ref":"kv/shop/db"}}],
          "edges":[["db","web","healthy"]]}}"#,
        digest(1),
        digest(2),
    );
    let layer = ("application/vnd.fabric.stack-release.bundle.v1+json".into(), bundle.into_bytes(), false);
    host.registry.publish_image("stacks/shop", "v1", vec![layer], None).unwrap();
    let release = host.runtime("vm.sock").import_oci_stack_bundle("stacks/shop:v1").await.unwrap();

    let here = HostId([1; 32]);
    let quorum = ControlQuorum::new(here, vec![here], BTreeMap::new());
    assert_eq!(quorum.admit_stack_release(&release).await.unwrap(), ["db", "web"]);

    // A fork gets no secret, so the control plane has to know the name that the bundle gives to the reference of one.
    let secret = |release: &fabric_schema::lease::StackReleaseSpec| {
        release.nodes.iter().flat_map(|node| node.extra.values()).any(|value| value == b"kv/shop/db")
    };
    assert!(secret(&release));
    let fork = ControlQuorum::fork_stack_release(&release, "shop-fork");
    assert_eq!(fork.nodes.len(), 2);
    assert!(!secret(&fork));
}
