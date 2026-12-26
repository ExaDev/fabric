#![cfg(unix)]
#![forbid(unsafe_code)]
//! `KvmNodeBoundHandler` against a VMM that answers the Cloud Hypervisor API as v55 does: a removed device stays until the guest lets go of it, and a migration only starts when it is asked for and reports its end as an event.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::identity::{EntityId, FabricId, HostId};
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, LivenessAndIdleSource, MediaType, RuntimeId, StatePresenterKind,
};
use fabric_traits::{
    ExecutionRuntime, FabricError, FabricResult, NodeBoundHandler,
    RuntimeClaimSpec, RuntimeHandle,
};
use fabric_vmm::cloud_hypervisor::CloudHypervisorDriver;
use fabric_vmm::node_bound::{
    KvmNodeBoundHandler, MigrationTarget, MigrationTargets, ResourceYield,
};
use fabric_vmm::{CoreKvmRuntime, KvmLevel};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc::{self, UnboundedReceiver};

const HERE: HostId = HostId([1; 32]);
const THERE: HostId = HostId([2; 32]);
const SESSION: [u8; 16] = [7; 16];
const GPU: &str = "0000:41:00.0";
const AUDIO: &str = "0000:41:00.1";
/// Long enough for a guest that lets go of its devices. No test waits for all of it.
const PATIENT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct VmmState {
    /// Devices in the configuration.
    configured: BTreeSet<String>,
    /// Devices that the guest still has.
    in_guest: BTreeSet<String>,
    /// The guest keeps every device that it is asked to let go of.
    guest_is_stuck: bool,
    /// Refuse to add a device.
    refuse_devices: bool,
    /// The event with which a migration ends. Without one, the VMM exits and says nothing.
    migration_ends_with: Option<&'static str>,
    /// Requests that change something, as `(endpoint, body)`.
    requests: Vec<(String, Value)>,
}

struct Vmm {
    state: Mutex<VmmState>,
    events: PathBuf,
}

impl Vmm {
    /// Serve the API in the slot directory of a VM.
    fn start(slot_dir: PathBuf) -> Arc<Self> {
        let listener = UnixListener::bind(slot_dir.join("ch-api.sock")).unwrap();
        let vmm = Arc::new(Self {
            state: Mutex::default(),
            events: slot_dir.join("vmm.events.json"),
        });
        // An event from before the migration, which must not count as its end.
        fs::write(&vmm.events, "").unwrap();
        vmm.emit("migration-failed");
        let served = Arc::clone(&vmm);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                if !served.answer(stream).await {
                    break;
                }
            }
        });
        vmm
    }

    fn emit(&self, event: &str) {
        let event = json!({ "source": "vm", "event": event, "properties": null });
        let mut log = OpenOptions::new().append(true).open(&self.events).unwrap();
        writeln!(log, "{event:#}\n").unwrap();
    }

    fn set(&self, change: impl FnOnce(&mut VmmState)) {
        change(&mut self.state.lock().unwrap());
    }

    fn requests(&self) -> Vec<(String, Value)> {
        self.state.lock().unwrap().requests.clone()
    }

    /// Answer one request, and return whether the VMM goes on running.
    async fn answer(&self, stream: UnixStream) -> bool {
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let endpoint = line.split_whitespace().nth(1).unwrap().trim_start_matches("/api/v1/").to_owned();
        let mut length = 0;
        loop {
            line.clear();
            stream.read_line(&mut line).await.unwrap();
            if line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap();
                }
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        let (status, reply, running) = self.handle(&endpoint, &body);
        let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
        stream.write_all((head + &reply).as_bytes()).await.unwrap();
        running
    }

    fn handle(&self, endpoint: &str, body: &[u8]) -> (&'static str, String, bool) {
        const DONE: &str = "204 No Content";
        let mut state = self.state.lock().unwrap();
        if endpoint == "vm.info" {
            let devices: Vec<Value> = state.configured.iter().map(|id| json!({ "id": id })).collect();
            let tree: BTreeMap<&String, Value> =
                state.in_guest.iter().map(|id| (id, json!({ "id": id }))).collect();
            let info = json!({ "state": "Running", "config": { "devices": devices }, "device_tree": tree });
            return ("200 OK", info.to_string(), true);
        }
        let body: Value = serde_json::from_slice(body).unwrap();
        let id = body["id"].as_str().unwrap_or_default().to_owned();
        state.requests.push((endpoint.to_owned(), body));
        match endpoint {
            "vm.add-device" if state.refuse_devices => ("400 Bad Request", String::new(), true),
            "vm.add-device" => {
                state.configured.insert(id.clone());
                state.in_guest.insert(id);
                ("200 OK", "{}".into(), true)
            }
            "vm.remove-device" => {
                state.configured.remove(&id);
                if !state.guest_is_stuck {
                    state.in_guest.remove(&id);
                }
                (DONE, String::new(), true)
            }
            "vm.send-migration" => {
                self.emit("migration-starting");
                if let Some(event) = state.migration_ends_with {
                    self.emit(event);
                }
                let stays = matches!(state.migration_ends_with, Some("migration-failed"));
                (DONE, String::new(), stays)
            }
            other => panic!("unexpected request {other}"),
        }
    }
}

/// Tells where each host would listen, and records who was asked.
#[derive(Default)]
struct Targets(Mutex<Vec<([u8; 16], HostId)>>);

#[async_trait]
impl MigrationTargets for Targets {
    async fn prepare(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<MigrationTarget> {
        self.0.lock().unwrap().push((session_id, target_host));
        Ok(MigrationTarget {
            destination_url: "tcp:192.0.2.7:4900".into(),
            tls_dir: Some("/etc/example/tls".into()),
        })
    }
}

struct Rig {
    handler: KvmNodeBoundHandler,
    runtime: Arc<CoreKvmRuntime<CloudHypervisorDriver>>,
    session: RuntimeHandle,
    vmm: Arc<Vmm>,
    targets: Arc<Targets>,
    yields: UnboundedReceiver<ResourceYield>,
    _state_dir: tempfile::TempDir,
}

async fn rig(unplug_timeout: Duration) -> Rig {
    // The path of the API socket has to fit in a socket address, which the default directory of macOS leaves no room for.
    let state_dir = tempfile::tempdir_in("/tmp").unwrap();
    let driver = CloudHypervisorDriver::open(state_dir.path(), "/nonexistent/cloud-hypervisor").unwrap();
    let runtime = Arc::new(CoreKvmRuntime::new(driver, HERE, FabricId([2; 5]), KvmLevel::Level2FullGuest));
    let session = runtime
        .claim(RuntimeClaimSpec {
            session_id: SESSION,
            entity_id: EntityId([3; 32]),
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: [4; 32],
                media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
                size_bytes: 1,
                manifest_cbor: vec![0xa0],
                boot_payload: None,
                extra: BTreeMap::new(),
            },
            presenter_kind: StatePresenterKind::VmAttach,
            liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            vcpus: 1,
            memory_bytes: 1,
            extra: BTreeMap::new(),
        })
        .await
        .unwrap();
    let slots: Vec<_> = fs::read_dir(state_dir.path().join("ch-vms")).unwrap().collect();
    let [slot] = &slots[..] else { panic!("one VM has one slot") };
    let vmm = Vmm::start(slot.as_ref().unwrap().path());
    let targets = Arc::new(Targets::default());
    let (sender, yields) = mpsc::unbounded_channel();
    let handler = KvmNodeBoundHandler::new(
        Arc::clone(&runtime),
        Arc::clone(&targets) as Arc<dyn MigrationTargets>,
        sender,
        unplug_timeout,
    );
    Rig { handler, runtime, session, vmm, targets, yields, _state_dir: state_dir }
}

#[tokio::test]
async fn a_session_holds_until_its_last_device_is_unplugged() {
    let Rig { handler, vmm, _state_dir, .. } = rig(PATIENT).await;
    assert!(!handler.block_dormant_if_held(SESSION).await.unwrap());
    // The function digit has no case, the bus digits do.
    handler.vfio_hotplug(SESSION, "0000:AF:00.0", true).await.unwrap();
    handler.vfio_hotplug(SESSION, AUDIO, true).await.unwrap();
    // The session has it already.
    handler.vfio_hotplug(SESSION, AUDIO, true).await.unwrap();

    handler.vfio_hotplug(SESSION, AUDIO, false).await.unwrap();
    assert!(handler.block_dormant_if_held(SESSION).await.unwrap());
    handler.vfio_hotplug(SESSION, "0000:af:00.0", false).await.unwrap();
    assert!(!handler.block_dormant_if_held(SESSION).await.unwrap());

    let add = |bdf: &str| {
        let path = format!("/sys/bus/pci/devices/{bdf}");
        ("vm.add-device".to_owned(), json!({ "path": path, "id": format!("vfio-{bdf}") }))
    };
    let remove = |bdf: &str| ("vm.remove-device".to_owned(), json!({ "id": format!("vfio-{bdf}") }));
    assert_eq!(
        vmm.requests(),
        [add("0000:af:00.0"), add(AUDIO), remove(AUDIO), remove("0000:af:00.0")]
    );
}

#[tokio::test]
async fn a_device_that_the_guest_keeps_stays_held() {
    let Rig { handler, vmm, _state_dir, .. } = rig(Duration::from_millis(50)).await;
    handler.vfio_hotplug(SESSION, GPU, true).await.unwrap();
    vmm.set(|state| state.guest_is_stuck = true);
    assert!(matches!(
        handler.vfio_hotplug(SESSION, GPU, false).await,
        Err(FabricError::HeldNodeBound(_))
    ));
    assert!(handler.block_dormant_if_held(SESSION).await.unwrap());

    // The guest lets go later, and the repeated call sees that.
    vmm.set(|state| state.in_guest.clear());
    handler.vfio_hotplug(SESSION, GPU, false).await.unwrap();
    assert!(!handler.block_dormant_if_held(SESSION).await.unwrap());
}

#[tokio::test]
async fn a_device_that_the_vmm_refuses_is_not_held() {
    let Rig { handler, vmm, _state_dir, .. } = rig(PATIENT).await;
    vmm.set(|state| state.refuse_devices = true);
    assert!(handler.vfio_hotplug(SESSION, GPU, true).await.is_err());
    assert!(!handler.block_dormant_if_held(SESSION).await.unwrap());
    assert!(matches!(
        handler.vfio_hotplug(SESSION, GPU, false).await,
        Err(FabricError::NotFound(_))
    ));
}

#[tokio::test]
async fn an_address_that_is_not_one_never_reaches_the_vmm() {
    let Rig { handler, vmm, _state_dir, .. } = rig(PATIENT).await;
    for bdf in ["", "41:00.0", "0000:41:00.8", "0000:41:00", "0000:4g:00.0", "0000:41:../../0", "0000:41:00.0/x"] {
        assert!(
            matches!(handler.vfio_hotplug(SESSION, bdf, true).await, Err(FabricError::InvalidState(_))),
            "{bdf}"
        );
    }
    assert_eq!(vmm.requests(), []);
}

#[tokio::test]
async fn a_vm_moves_once_it_holds_no_device() {
    let Rig { handler, runtime, session, vmm, targets, _state_dir, .. } = rig(PATIENT).await;
    vmm.set(|state| state.migration_ends_with = Some("migration-finished"));
    handler.vfio_hotplug(SESSION, GPU, true).await.unwrap();
    assert!(matches!(
        handler.evacuate_to_host(SESSION, THERE).await,
        Err(FabricError::HeldNodeBound(_))
    ));
    assert_eq!(*targets.0.lock().unwrap(), []);
    handler.vfio_hotplug(SESSION, GPU, false).await.unwrap();

    handler.evacuate_to_host(SESSION, THERE).await.unwrap();
    assert_eq!(*targets.0.lock().unwrap(), [(SESSION, THERE)]);
    let sent = json!({ "destination_url": "tcp:192.0.2.7:4900", "tls_dir": "/etc/example/tls" });
    assert_eq!(vmm.requests().last(), Some(&("vm.send-migration".to_owned(), sent)));
    // The session has ended on this host.
    for gone in [
        runtime.instance_status(&session).await.map(drop),
        handler.block_dormant_if_held(SESSION).await.map(drop),
    ] {
        assert!(matches!(gone, Err(FabricError::NotFound(_))));
    }
}

#[tokio::test]
async fn a_vm_whose_migration_did_not_finish_stays() {
    for end in [Some("migration-failed"), None] {
        let Rig { handler, runtime, session, vmm, _state_dir, .. } = rig(PATIENT).await;
        vmm.set(|state| state.migration_ends_with = end);
        assert!(
            matches!(handler.evacuate_to_host(SESSION, THERE).await, Err(FabricError::Transport(_))),
            "{end:?}"
        );
        runtime.instance_status(&session).await.unwrap();
    }
}

#[tokio::test]
async fn a_vm_that_is_at_its_target_does_not_move() {
    let Rig { handler, vmm, _state_dir, .. } = rig(PATIENT).await;
    handler.evacuate_to_host(SESSION, HERE).await.unwrap();
    assert_eq!(vmm.requests(), []);
}

#[tokio::test]
async fn a_yield_reaches_its_receiver_or_fails() {
    let Rig { handler, mut yields, _state_dir, .. } = rig(PATIENT).await;
    handler.emit_resource_yield("gpu-0", "detach_and_rebind").await.unwrap();
    let request = ResourceYield { device_id: "gpu-0".into(), target_state: "detach_and_rebind".into() };
    assert_eq!(yields.recv().await, Some(request));
    drop(yields);
    assert!(matches!(
        handler.emit_resource_yield("gpu-0", "detach_and_rebind").await,
        Err(FabricError::InvalidState(_))
    ));
}
