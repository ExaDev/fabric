#![cfg(unix)]
#![forbid(unsafe_code)]
//! `KvmNodeBoundHandler` against a VMM that answers the Cloud Hypervisor API as v55 does: a removed device stays until the guest lets go of it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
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
use fabric_vmm::node_bound::{KvmNodeBoundHandler, ResourceYield, SessionMover};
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

const INFO_REQUEST: &[u8] = b"GET /api/v1/vm.info HTTP/1.1\r\n\r\n";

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
    /// Requests that change something, as `(endpoint, body)`.
    requests: Vec<(String, Value)>,
}

struct Vmm {
    state: Mutex<VmmState>,
}

impl Vmm {
    /// Serve the API in the slot directory of a VM.
    fn start(slot_dir: PathBuf) -> Arc<Self> {
        let listener = UnixListener::bind(slot_dir.join("ch-api.sock")).unwrap();
        let vmm = Arc::new(Self { state: Mutex::default() });
        let served = Arc::clone(&vmm);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                // A client that has run out of time drops its connection. That ends the request, and the next one is still answered.
                let _ = served.answer(stream).await;
            }
        });
        vmm
    }

    fn set(&self, change: impl FnOnce(&mut VmmState)) {
        change(&mut self.state.lock().unwrap());
    }

    fn requests(&self) -> Vec<(String, Value)> {
        self.state.lock().unwrap().requests.clone()
    }

    /// Answer the one request of a connection. An error means that the client is gone.
    async fn answer(&self, stream: UnixStream) -> io::Result<()> {
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let endpoint = line.split_whitespace().nth(1).unwrap().trim_start_matches("/api/v1/").to_owned();
        let mut length = 0;
        loop {
            line.clear();
            stream.read_line(&mut line).await?;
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
        stream.read_exact(&mut body).await?;
        let (status, reply) = self.handle(&endpoint, &body);
        let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
        stream.write_all((head + &reply).as_bytes()).await
    }

    fn handle(&self, endpoint: &str, body: &[u8]) -> (&'static str, String) {
        const DONE: &str = "204 No Content";
        let mut state = self.state.lock().unwrap();
        if endpoint == "vm.info" {
            let devices: Vec<Value> = state.configured.iter().map(|id| json!({ "id": id })).collect();
            let tree: BTreeMap<&String, Value> =
                state.in_guest.iter().map(|id| (id, json!({ "id": id }))).collect();
            let info = json!({ "state": "Running", "config": { "devices": devices }, "device_tree": tree });
            return ("200 OK", info.to_string());
        }
        let body: Value = serde_json::from_slice(body).unwrap();
        let id = body["id"].as_str().unwrap_or_default().to_owned();
        state.requests.push((endpoint.to_owned(), body));
        match endpoint {
            "vm.add-device" if state.refuse_devices => ("400 Bad Request", String::new()),
            "vm.add-device" => {
                state.configured.insert(id.clone());
                state.in_guest.insert(id);
                ("200 OK", "{}".into())
            }
            "vm.remove-device" => {
                state.configured.remove(&id);
                if !state.guest_is_stuck {
                    state.in_guest.remove(&id);
                }
                (DONE, String::new())
            }
            other => panic!("unexpected request {other}"),
        }
    }
}

/// Ends sessions as a move does, or fails, and records who was asked.
struct Mover {
    runtime: Arc<CoreKvmRuntime<CloudHypervisorDriver>>,
    session: RuntimeHandle,
    fails: AtomicBool,
    asked: Mutex<Vec<([u8; 16], HostId)>>,
    standby: Mutex<Standby>,
}

/// The standby of the session, which every session starts with.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Standby {
    #[default]
    Copied,
    Suspended,
    /// Its voters do not let it go.
    Kept,
}

#[async_trait]
impl SessionMover for Mover {
    async fn move_session(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<()> {
        self.asked.lock().unwrap().push((session_id, target_host));
        if self.fails.load(Ordering::Relaxed) {
            return Err(FabricError::Transport("the workspace did not arrive".into()));
        }
        self.runtime.quiesce(&self.session).await
    }

    async fn suspend_standby(&self, _: [u8; 16]) -> FabricResult<()> {
        let mut standby = self.standby.lock().unwrap();
        if *standby == Standby::Kept {
            return Err(FabricError::Denied("no majority".into()));
        }
        *standby = Standby::Suspended;
        Ok(())
    }

    async fn resume_standby(&self, _: [u8; 16]) {
        *self.standby.lock().unwrap() = Standby::Copied;
    }
}

struct Rig {
    handler: KvmNodeBoundHandler,
    runtime: Arc<CoreKvmRuntime<CloudHypervisorDriver>>,
    session: RuntimeHandle,
    vmm: Arc<Vmm>,
    mover: Arc<Mover>,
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
    let mover = Arc::new(Mover {
        runtime: Arc::clone(&runtime),
        session: session.clone(),
        fails: AtomicBool::new(false),
        asked: Mutex::default(),
        standby: Mutex::default(),
    });
    let (sender, yields) = mpsc::unbounded_channel();
    let handler = KvmNodeBoundHandler::new(
        Arc::clone(&runtime),
        Arc::clone(&mover) as Arc<dyn SessionMover>,
        sender,
        unplug_timeout,
    );
    Rig { handler, runtime, session, vmm, mover, yields, _state_dir: state_dir }
}

/// A client sends `sent` and drops the connection without reading an answer. The next client still gets one.
async fn answers_after_a_client_that_left(sent: &[u8]) {
    let slot_dir = tempfile::tempdir_in("/tmp").unwrap();
    let _vmm = Vmm::start(slot_dir.path().to_owned());
    let connect = || UnixStream::connect(slot_dir.path().join("ch-api.sock"));

    let mut left = connect().await.unwrap();
    left.write_all(sent).await.unwrap();
    drop(left);

    let mut stays = connect().await.unwrap();
    stays.write_all(INFO_REQUEST).await.unwrap();
    let mut answer = String::new();
    stays.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer:?}");
}

#[tokio::test]
async fn the_vmm_outlives_a_client_that_leaves_before_its_request() {
    answers_after_a_client_that_left(b"").await;
}

#[tokio::test]
async fn the_vmm_outlives_a_client_that_leaves_before_the_answer() {
    answers_after_a_client_that_left(INFO_REQUEST).await;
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
async fn a_session_has_no_standby_while_it_holds_a_device() {
    let Rig { handler, vmm, mover, _state_dir, .. } = rig(PATIENT).await;
    let standby = || *mover.standby.lock().unwrap();
    handler.vfio_hotplug(SESSION, GPU, true).await.unwrap();
    assert_eq!(standby(), Standby::Suspended);
    handler.vfio_hotplug(SESSION, AUDIO, true).await.unwrap();
    handler.vfio_hotplug(SESSION, GPU, false).await.unwrap();
    assert_eq!(standby(), Standby::Suspended);
    handler.vfio_hotplug(SESSION, AUDIO, false).await.unwrap();
    assert_eq!(standby(), Standby::Copied);

    vmm.set(|state| state.refuse_devices = true);
    handler.vfio_hotplug(SESSION, GPU, true).await.unwrap_err();
    assert_eq!(standby(), Standby::Copied);
}

#[tokio::test]
async fn a_device_is_not_plugged_in_beside_a_standby_that_can_still_take_over() {
    let Rig { handler, vmm, mover, _state_dir, .. } = rig(PATIENT).await;
    *mover.standby.lock().unwrap() = Standby::Kept;
    let refused = handler.vfio_hotplug(SESSION, GPU, true).await;
    assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
    assert_eq!(vmm.requests(), []);
    assert!(!handler.block_dormant_if_held(SESSION).await.unwrap());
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
    let Rig { handler, runtime, session, mover, _state_dir, .. } = rig(PATIENT).await;
    handler.vfio_hotplug(SESSION, GPU, true).await.unwrap();
    assert!(matches!(
        handler.evacuate_to_host(SESSION, THERE).await,
        Err(FabricError::HeldNodeBound(_))
    ));
    assert_eq!(*mover.asked.lock().unwrap(), []);
    handler.vfio_hotplug(SESSION, GPU, false).await.unwrap();

    handler.evacuate_to_host(SESSION, THERE).await.unwrap();
    assert_eq!(*mover.asked.lock().unwrap(), [(SESSION, THERE)]);
    // The session has ended on this host.
    for gone in [
        runtime.instance_status(&session).await.map(drop),
        handler.block_dormant_if_held(SESSION).await.map(drop),
    ] {
        assert!(matches!(gone, Err(FabricError::NotFound(_))));
    }
}

#[tokio::test]
async fn a_vm_whose_move_did_not_finish_stays() {
    let Rig { handler, runtime, session, mover, _state_dir, .. } = rig(PATIENT).await;
    mover.fails.store(true, Ordering::Relaxed);
    assert!(matches!(handler.evacuate_to_host(SESSION, THERE).await, Err(FabricError::Transport(_))));
    runtime.instance_status(&session).await.unwrap();
    // It is no longer on its way, so it can get a device again.
    handler.vfio_hotplug(SESSION, GPU, true).await.unwrap();
}

#[tokio::test]
async fn a_vm_gets_no_device_while_it_moves() {
    let Rig { handler, runtime, vmm, _state_dir, .. } = rig(PATIENT).await;
    let hold = runtime.hold_for_move(SESSION).await.unwrap();
    assert!(handler.block_dormant_if_held(SESSION).await.unwrap());
    let plugged = handler.vfio_hotplug(SESSION, GPU, true);
    tokio::pin!(plugged);
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut plugged).await.is_err());
    assert_eq!(vmm.requests(), []);
    drop(hold);
    plugged.await.unwrap();
}

#[tokio::test]
async fn a_vm_that_is_at_its_target_does_not_move() {
    let Rig { handler, mover, _state_dir, .. } = rig(PATIENT).await;
    handler.evacuate_to_host(SESSION, HERE).await.unwrap();
    assert_eq!(*mover.asked.lock().unwrap(), []);
}

#[tokio::test]
async fn a_yield_reaches_its_receiver_or_fails() {
    let Rig { handler, mut yields, _state_dir, .. } = rig(PATIENT).await;
    handler.emit_resource_yield("gpu-0", "detach_and_rebind").await.unwrap();
    let request = ResourceYield { device_id: "gpu-0".into(), target_state: "detach_and_rebind".into() };
    assert_eq!(yields.try_recv(), Ok(request));
    drop(yields);
    assert!(matches!(
        handler.emit_resource_yield("gpu-0", "detach_and_rebind").await,
        Err(FabricError::InvalidState(_))
    ));
}
