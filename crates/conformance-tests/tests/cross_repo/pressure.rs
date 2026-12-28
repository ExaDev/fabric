//! `pressure.sock`: `devlease` asks for memory and devices, and the first process of a guest answers.

use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

use devlease::pressure::{
    ArbiterSigner, BarrierOutcome, PressureClient, PressureEvent, PressureHub, PressureMessage, RankId, read_message,
    write_message,
};
use devlease::sysfs_udev::DisplayMode;
use devlease::topology::DeviceDelta;
use devlease::{DevleaseEngine, LocalNodeBoundHandler, RegisteredDeviceSpec};
use ed25519_dalek::SigningKey;
use fabric_guest_init::PressureMessage as GuestMessage;
use fabric_guest_init::pid1::handle_pressure_stream;
use fabric_schema::identity::HostId;
use fabric_traits::{NodeBoundHandler, RemoteDeviceTransport};

const DEVICE: &str = "gpu-0";
const BDF: &str = "0000:01:00.0";
const RANKS: [RankId; 2] = [[0xa; 16], [0xb; 16]];
/// Every rank answers, so this only ends a test that hangs.
const GRACE_MS: u64 = 60_000;

/// The guest has its own type for the messages, so it does not have to hold the code of the host.
#[test]
fn the_guest_and_the_host_write_the_same_bytes() {
    for (guest, host) in [
        (
            GuestMessage::MemoryPressure { target_reclaim_bytes: 1 << 40, psi_some_avg10_millis: 7 },
            PressureMessage::MemoryPressure { target_reclaim_bytes: 1 << 40, psi_some_avg10_millis: 7 },
        ),
        (
            GuestMessage::ResourceYield { device_id: DEVICE.into(), target_state: "host-memory".into() },
            PressureMessage::ResourceYield { device_id: DEVICE.into(), target_state: "host-memory".into() },
        ),
        (
            GuestMessage::Ack { seq: 3, reclaimed_bytes: 1 << 33 },
            PressureMessage::Ack { seq: 3, reclaimed_bytes: 1 << 33 },
        ),
    ] {
        let bytes = minicbor::to_vec(&guest).unwrap();
        assert_eq!(bytes, minicbor::to_vec(&host).unwrap());
        assert_eq!(minicbor::decode::<PressureMessage>(&bytes).unwrap(), host);
        assert_eq!(minicbor::decode::<GuestMessage>(&bytes).unwrap(), guest);
    }
}

#[test]
fn a_guest_answers_each_request_of_the_host_in_order() {
    let (mut host, guest) = UnixStream::pair().unwrap();
    let guest = thread::spawn(move || handle_pressure_stream(guest));
    let requests = [
        (PressureMessage::MemoryPressure { target_reclaim_bytes: 4096, psi_some_avg10_millis: 7 }, 4096),
        (PressureMessage::ResourceYield { device_id: DEVICE.into(), target_state: "host-memory".into() }, 0),
        (PressureMessage::MemoryPressure { target_reclaim_bytes: 8192, psi_some_avg10_millis: 9 }, 8192),
    ];
    for (seq, (request, reclaimed_bytes)) in (1..).zip(&requests) {
        write_message(&mut host, request).unwrap();
        let answer = read_message(&mut host).unwrap().unwrap();
        assert_eq!(answer, PressureMessage::Ack { seq, reclaimed_bytes: *reclaimed_bytes });
    }
    drop(host);
    assert_eq!(guest.join().unwrap().unwrap(), requests.len());
}

/// The device is added for a group and taken away from it, and each time every rank has said that it knows first.
#[test]
fn a_device_comes_and_goes_with_the_consent_of_every_rank() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pressure.sock");
    let engine = Arc::new(DevleaseEngine::new(LocalNodeBoundHandler::default()));
    engine
        .register_device(RegisteredDeviceSpec {
            device_id: DEVICE.into(),
            pci_bdf: BDF.into(),
            driver: "nvidia".into(),
            display_mode: DisplayMode::VirtioGpu2dSw,
            vram_bytes: 1 << 30,
            sriov_slices: 0,
            hw_cc_gpu: false,
            checkpointable: true,
            node_bound: true,
            pointer_ioctls: BTreeSet::new(),
        })
        .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let has_it = |rank| engine.handler().vfio_state(rank, BDF).unwrap() == Some(true);
    let may_sleep = |rank| !runtime.block_on(engine.handler().block_dormant_if_held(rank)).unwrap();
    let key = SigningKey::from_bytes(&[1; 32]);
    let arbiter = key.verifying_key();
    let hub = PressureHub::bind(&path, Arc::clone(&engine), ArbiterSigner { host_id: HostId([1; 32]), key }).unwrap();

    let mut clients = RANKS.map(|rank| PressureClient::connect(&path, rank, arbiter, (0, 0)).unwrap());
    let acknowledged = |delta: DeviceDelta, client: &mut PressureClient| loop {
        match client.next_event().unwrap().unwrap() {
            PressureEvent::TopologyChanged(change) => {
                assert_eq!((change.delta, change.device_id.as_str()), (delta, DEVICE));
                client.acknowledge(&change).unwrap();
                return;
            }
            PressureEvent::DeviceAdded { .. } | PressureEvent::DeviceRemoved { .. } => {}
            other => panic!("{other:?}"),
        }
    };
    let everyone = BTreeSet::from(RANKS);
    let added = thread::scope(|scope| {
        for client in &mut clients {
            scope.spawn(move || acknowledged(DeviceDelta::Added, client));
        }
        hub.hot_add(everyone.clone(), DEVICE, GRACE_MS).unwrap()
    });
    assert_eq!(added, BarrierOutcome::Acknowledged);
    for rank in RANKS {
        runtime.block_on(async {
            let stub = engine.open_stub(DEVICE, 1).await.unwrap();
            engine.attach_remote(rank, &stub).await.unwrap();
        });
        assert!(has_it(rank) && !may_sleep(rank));
    }

    let [first, last] = &mut clients;
    let removed = thread::scope(|scope| {
        let draining = scope.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(hub.drain(everyone.clone(), DEVICE, GRACE_MS))
                .unwrap()
        });
        acknowledged(DeviceDelta::Removed, first);
        assert!(RANKS.into_iter().all(has_it), "one rank has not said that it is ready");
        acknowledged(DeviceDelta::Removed, last);
        draining.join().unwrap()
    });
    assert_eq!(removed, BarrierOutcome::Acknowledged);
    assert!(!RANKS.into_iter().any(has_it));
    assert!(RANKS.into_iter().all(may_sleep));
}
