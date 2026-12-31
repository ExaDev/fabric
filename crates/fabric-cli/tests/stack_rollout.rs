#![cfg(unix)]
//! `fabric stack` against members that run: what it asks of `fabricd`, in which order, and what it stores when that fails.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use fabric_control::stack_catalogue::StackRecord;
use fabric_node::daemon::{
    DaemonControlReq, DaemonControlResp, DaemonStatusReport, read_cbor_frame, write_cbor_frame,
};
use fabric_node::hw_identity::HardwareKeyBackend;
use fabric_node::stack_members::{StackMemberReq, StackMemberResp};
use fabric_schema::clock::ClockSourceKind;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{
    Digest32, RootRefRecord, SecretHandlingPolicy, StackNodeSpec, StackReleaseSpec,
    VolumeRollbackPolicy,
};
use fabric_schema::runtime::{ArtifactRoot, MediaType, RuntimeId};
use tempfile::TempDir;
use tokio::net::UnixListener;

const HOST: HostId = HostId([7; 32]);

#[derive(Default)]
struct Fleet {
    running: BTreeSet<String>,
    calls: Vec<String>,
    groups: BTreeMap<String, BTreeSet<String>>,
    /// The member that cannot flush.
    stuck: Option<&'static str>,
}

impl Fleet {
    fn answer(&mut self, req: StackMemberReq) -> DaemonControlResp {
        let mut note = |what: &str, about: &str| self.calls.push(format!("{what} {about}"));
        let answer = match req {
            StackMemberReq::IsRunning(member) => {
                StackMemberResp::Running(self.running.contains(&member))
            }
            StackMemberReq::DrainIngress(member) => {
                note("drain", &member);
                StackMemberResp::Drained(true)
            }
            StackMemberReq::OpenIngress(member) => {
                note("open", &member);
                StackMemberResp::Done
            }
            StackMemberReq::SnapshotVolumes(member) => {
                note("snapshot", &member);
                if self.stuck == Some(member.as_str()) {
                    return DaemonControlResp::Error { message: format!("{member} cannot flush") };
                }
                StackMemberResp::Snapshot { host: HOST, root: snapshot_root(&member) }
            }
            StackMemberReq::RestoreVolumes { root, .. } => {
                note("restore", &format!("{:02x}", root.0[0]));
                StackMemberResp::Done
            }
            StackMemberReq::ForgetSnapshot { root, .. } => {
                note("forget", &format!("{:02x}", root.0[0]));
                StackMemberResp::Done
            }
            StackMemberReq::Stop(member) => {
                note("stop", &member);
                self.running.remove(&member);
                StackMemberResp::Done
            }
        };
        DaemonControlResp::StackMember(answer)
    }
}

/// The root of the snapshot that [`Fleet`] takes of a member of the `shop` stack.
fn snapshot_root(member: &str) -> Digest32 {
    Digest32([if member == "shop-db-0" { 0xd0 } else { 0xee }; 32])
}

fn status() -> DaemonControlResp {
    DaemonControlResp::Status(DaemonStatusReport {
        node_name: "example-host".into(),
        host_id_hex: "07".repeat(32),
        fabric_id_hex: "00".repeat(5),
        os: "linux".into(),
        arch: "x86_64".into(),
        clock_source: ClockSourceKind::LinuxClockBoottime,
        boot_time_ms: 1,
        persisted_gen: 1,
        fsync_epoch: 1,
        hardware_backend: HardwareKeyBackend::SealedEd25519Keyfile,
        hardware_backed: false,
        listen_addr: "192.0.2.1:7000".into(),
        socket_path: "fabricd.sock".into(),
        peers: Vec::new(),
        active_underlays: None,
        ssh_proxy_addr: None,
        capabilities: Some(vec!["stack_member".into(), "workload_groups".into()]),
        next_fabric_id_hex: None,
    })
}

/// A state directory whose `fabricd` answers for a [`Fleet`].
struct Host {
    dir: TempDir,
    fleet: Arc<Mutex<Fleet>>,
    _runtime: tokio::runtime::Runtime,
}

impl Host {
    fn with_members(members: &[&str]) -> Self {
        let dir = TempDir::new().unwrap();
        let running = members.iter().map(|member| (*member).to_string()).collect();
        let fleet = Arc::new(Mutex::new(Fleet { running, ..Fleet::default() }));
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let listener = {
            let _entered = runtime.enter();
            UnixListener::bind(dir.path().join("fabricd.sock")).unwrap()
        };
        let served = Arc::clone(&fleet);
        runtime.spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let answer = match read_cbor_frame(&mut stream).await.unwrap() {
                    DaemonControlReq::Status => status(),
                    DaemonControlReq::StackMember(req) => served.lock().unwrap().answer(req),
                    DaemonControlReq::PutWorkloadGroups(groups) => {
                        let mut fleet = served.lock().unwrap();
                        fleet.groups.extend(groups);
                        fleet.groups.retain(|_, members| !members.is_empty());
                        DaemonControlResp::Ack
                    }
                    other => panic!("unexpected request {other:?}"),
                };
                write_cbor_frame(&mut stream, &answer).await.unwrap();
            }
        });
        Self { dir, fleet, _runtime: runtime }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn stack(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_fabric"))
            .arg("--state-dir")
            .arg(self.state())
            .arg("--socket")
            .arg(self.dir.path().join("fabricd.sock"))
            .args(["--json", "stack"])
            .args(args)
            .output()
            .unwrap()
    }

    fn run(&self, args: &[&str]) -> serde_json::Value {
        let output = self.stack(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn write(&self, spec: &StackReleaseSpec) -> String {
        let path = self.dir.path().join(format!("{}-{}.json", spec.stack_id, spec.release_epoch));
        std::fs::write(&path, serde_json::to_vec(spec).unwrap()).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.fleet.lock().unwrap().calls)
    }

    fn record(&self, stack_id: &str) -> StackRecord {
        read(&self.state().join("stacks").join(format!("{stack_id}.json")))
    }

    fn root_ref(&self) -> RootRefRecord {
        read(&self.state().join("stacks-root-ref.json"))
    }

    fn pinned(&self) -> Vec<Digest32> {
        self.root_ref().folded_roots
    }
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> T {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn node(id: &str, artifact: u8, volume_rollback: VolumeRollbackPolicy) -> StackNodeSpec {
    StackNodeSpec {
        node_id: id.into(),
        runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
        artifact_root: ArtifactRoot {
            root_hash: [artifact; 32],
            media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
            size_bytes: 1,
            manifest_cbor: vec![0xA0],
            boot_payload: None,
            extra: BTreeMap::new(),
        },
        replicas: 1,
        volume_rollback,
        secret_policy: SecretHandlingPolicy::ForkStrip,
        extra: BTreeMap::new(),
    }
}

/// `db`, whose volumes are snapshotted before cutover, and `web`. The artifact of `db` is the same in every release.
fn release(stack_id: &str, epoch: u64, web: u8) -> StackReleaseSpec {
    StackReleaseSpec {
        stack_id: stack_id.into(),
        release_epoch: epoch,
        membership_epoch: 1,
        nodes: vec![
            node("db", 0x11, VolumeRollbackPolicy::SnapshotBeforeCutover),
            node("web", web, VolumeRollbackPolicy::RetainAcrossRollout),
        ],
        edges: Vec::new(),
    }
}

#[test]
fn a_rollout_drains_every_member_before_it_snapshots_and_a_rollback_restores() {
    let host = Host::with_members(&["shop-db-0", "shop-web-0"]);
    host.run(&["up", "--file", &host.write(&release("shop", 1, 0x21))]);
    assert_eq!(host.calls(), Vec::<String>::new());
    let group = |node: &str| (format!("shop-{node}"), BTreeSet::from([format!("shop-{node}-0")]));
    assert_eq!(host.fleet.lock().unwrap().groups, BTreeMap::from(["db", "web"].map(group)));

    host.run(&["upgrade", "--file", &host.write(&release("shop", 2, 0x22))]);
    assert_eq!(
        host.calls(),
        ["drain shop-db-0", "drain shop-web-0", "snapshot shop-db-0", "open shop-db-0", "open shop-web-0"]
    );
    assert_eq!(host.record("shop").active_epoch, 2);
    assert!(host.pinned().contains(&snapshot_root("shop-db-0")));

    let done = host.run(&["rollback", "shop"]);
    assert_eq!(done["restored_members"], serde_json::json!(["shop-db-0"]));
    assert_eq!(
        host.calls(),
        ["drain shop-db-0", "drain shop-web-0", "stop shop-db-0", "stop shop-web-0", "restore d0"]
    );
    assert_eq!(host.record("shop").active_epoch, 1);
}

#[test]
fn a_rollout_whose_snapshot_fails_leaves_the_old_release() {
    let host = Host::with_members(&["shop-db-0", "shop-web-0"]);
    host.run(&["up", "--file", &host.write(&release("shop", 1, 0x21))]);
    let before = (host.record("shop"), host.pinned());

    host.fleet.lock().unwrap().stuck = Some("shop-db-0");
    let upgrade = host.write(&release("shop", 2, 0x22));
    let refused = host.stack(&["upgrade", "--file", &upgrade]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("shop-db-0 cannot flush"));
    assert_eq!((host.record("shop"), host.pinned()), before);
    assert_eq!(host.calls()[3..], ["open shop-db-0", "open shop-web-0"]);

    host.fleet.lock().unwrap().stuck = None;
    host.run(&["upgrade", "--file", &upgrade]);
    assert_eq!(host.record("shop").active_epoch, 2);
}

#[test]
fn a_deleted_stack_leaves_no_member_and_no_pin_of_its_own() {
    let host = Host::with_members(&["shop-db-0", "shop-web-0", "other-db-0"]);
    host.run(&["up", "--file", &host.write(&release("shop", 1, 0x21))]);
    host.run(&["upgrade", "--file", &host.write(&release("shop", 2, 0x22))]);
    host.run(&["up", "--file", &host.write(&release("other", 1, 0x31))]);
    host.calls();

    let done = host.run(&["delete", "shop"]);
    assert_eq!(done["stopped_members"], serde_json::json!(["shop-db-0", "shop-web-0"]));
    assert_eq!(
        done["unpinned_roots"],
        serde_json::json!(["21".repeat(32), "22".repeat(32), "d0".repeat(32)])
    );
    assert_eq!(
        host.calls(),
        ["drain shop-db-0", "drain shop-web-0", "stop shop-db-0", "stop shop-web-0", "forget d0"]
    );
    // `other` has the same `db` as `shop` had.
    assert_eq!(host.pinned(), [Digest32([0x11; 32]), Digest32([0x31; 32])]);
    // Each of the four commands changed the pins, and each is a process that goes on from the record of the last one.
    assert_eq!(host.root_ref().gc_epoch, 4);
    assert!(host.fleet.lock().unwrap().running.contains("other-db-0"));
    assert!(host.fleet.lock().unwrap().groups.keys().eq(["other-db", "other-web"]));

    let again = host.stack(&["delete", "shop"]);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("stack 'shop'"));
}

#[test]
fn a_stack_id_names_no_path() {
    let host = Host::with_members(&[]);
    let mut spec = release("shop", 1, 0x21);
    spec.stack_id = "../shop".into();
    let path = host.dir.path().join("spec.json");
    std::fs::write(&path, serde_json::to_vec(&spec).unwrap()).unwrap();
    assert!(!host.stack(&["up", "--file", path.to_str().unwrap()]).status.success());
    assert!(!host.state().join("shop.json").exists());
}
