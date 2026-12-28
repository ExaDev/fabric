#![cfg(unix)]
//! Conformance gate tests for Milestone M20 (`#66`-`#69`):
//! - Backward-compatible `RuntimeCapabilities` (`mobility_modes`, `checkpoint_abi`)
//! - `TcpDialResumable` + `StreamRelayFrame` + `compute_stream_resume_mac` disconnect/resume replay
//! - `ha_mode = shadow_live` admission safety matrix & epoch-ACK buffer / anti-unilateral degradation

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
use fabric_node::shadow_live::{
    BufferedIntent, DivergenceAction, FenceEvidence, ShadowEpochBuffer, ShadowLivePolicy, ShadowLiveStatus,
    evaluate_shadow_live_admission,
};
use fabric_schema::guest_rpc::{
    GuestAgentReq, GuestAgentResp, StreamRelayFrame, compute_stream_resume_mac,
};
use fabric_schema::identity::{FabricId, HostId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{
    AttestationProfile, CheckpointAbi, HaMode, LivenessAndIdleSource, MediaType, MobilityMode,
    RuntimeCapabilities, RuntimeId, StatePresenterKind,
};
use fabric_traits::ExecutionRuntime;
use fabric_vmm::macos_runtimes::{CoreHvfRuntime, CoreVzRuntime};
use fabric_vmm::{CoreKvmRuntime, KvmLevel, LocalSandboxVmmDriver};
use overwire::UnderlayTier;

#[test]
fn gate_m20_runtime_capabilities_extra_roundtrip_and_defaults() {
    let base = RuntimeCapabilities {
        runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
        supported_media_types: vec![MediaType(MediaType::RAW_CAS_DIR.into())],
        state_presenters: vec![StatePresenterKind::VmAttach],
        liveness_and_idle_source: LivenessAndIdleSource::GuestSocketEbpf,
        attestation_profile: AttestationProfile::SignedArtifactOnly,
        max_concurrent_claims: 16,
        extra: BTreeMap::new(),
    };
    // Legacy caps without extra keys remain backward-compatible.
    assert_eq!(base.mobility_modes(), vec![MobilityMode::ColdCheckpoint]);
    assert_eq!(base.checkpoint_abi(), CheckpointAbi::None);

    let enriched = base
        .with_mobility_modes(&[MobilityMode::ColdCheckpoint, MobilityMode::LivePreCopy])
        .with_checkpoint_abi(CheckpointAbi::KvmDirtyRam);
    let raw = minicbor::to_vec(&enriched).unwrap();
    let decoded: RuntimeCapabilities = minicbor::decode(&raw).unwrap();
    assert_eq!(
        decoded.mobility_modes(),
        vec![MobilityMode::ColdCheckpoint, MobilityMode::LivePreCopy]
    );
    assert_eq!(decoded.checkpoint_abi(), CheckpointAbi::KvmDirtyRam);

    let host = HostId([1u8; 32]);
    let fid = FabricId([2u8; 5]);
    let dir = tempfile::tempdir().unwrap();
    let drv = LocalSandboxVmmDriver::open(dir.path(), 0, 4096).unwrap();
    let kvm = CoreKvmRuntime::new(drv, host, fid, KvmLevel::Level2FullGuest);
    assert_eq!(kvm.capabilities().checkpoint_abi(), CheckpointAbi::KvmDirtyRam);
    assert!(
        kvm.capabilities()
            .mobility_modes()
            .contains(&MobilityMode::LivePreCopy)
    );
    assert!(
        kvm.capabilities()
            .mobility_modes()
            .contains(&MobilityMode::ShadowLiveRemus)
    );

    let vz = CoreVzRuntime::for_arch(host, fid, "aarch64");
    assert_eq!(vz.capabilities().checkpoint_abi(), CheckpointAbi::OpaqueCasDag);
    assert_eq!(vz.capabilities().mobility_modes(), vec![MobilityMode::ColdCheckpoint]);

    let hvf = CoreHvfRuntime::new(host, fid);
    assert_eq!(hvf.capabilities().checkpoint_abi(), CheckpointAbi::OpaqueCasDag);
}

#[cfg(unix)]
#[test]
fn gate_m20_guest_resumable_stream_survives_vsock_disconnect() {
    use std::os::unix::net::UnixStream;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut first = [0u8; 5];
        sock.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"HELLO");
        sock.write_all(b"WORLD1").unwrap();
        sock.flush().unwrap();
        // Wait briefly while host vsock disconnects and resumes, then emit WORLD2!
        std::thread::sleep(Duration::from_millis(120));
        sock.write_all(b"WORLD2").unwrap();
        sock.flush().unwrap();
        let mut second = [0u8; 4];
        sock.read_exact(&mut second).unwrap();
        assert_eq!(&second, b"PING");
        sock.write_all(b"PONG").unwrap();
        sock.flush().unwrap();
        assert_eq!(sock.read(&mut second).unwrap(), 0, "the host is done sending");
    });

    let stream_id = [0x42u8; 16];
    let key = [0x99u8; 32];

    // Connection 1: open TcpDialResumable, exchange HELLO/WORLD1, then abruptly drop vsock.
    let (mut host1, guest1) = UnixStream::pair().unwrap();
    let agent1 = std::thread::spawn(move || {
        let _ = serve_guest_agent_stream(guest1, true, "test", None);
    });
    write_frame(
        &mut host1,
        &GuestAgentReq::TcpDialResumable {
            addr: addr.to_string(),
            stream_id,
            resume_key: key,
            resume: false,
            ack_seq: 0,
            resume_mac: [0u8; 32],
        },
    )
    .unwrap();
    assert!(matches!(
        read_frame::<_, GuestAgentResp>(&mut host1).unwrap(),
        GuestAgentResp::StreamReady
    ));
    write_frame(
        &mut host1,
        &StreamRelayFrame::Data {
            seq: 1,
            ack_seq: 0,
            payload: b"HELLO".to_vec(),
        },
    )
    .unwrap();
    let mut got_w1 = false;
    let mut ack_seq = 0u64;
    for _ in 0..4 {
        match read_frame::<_, StreamRelayFrame>(&mut host1).unwrap() {
            StreamRelayFrame::Data { seq, payload, .. } => {
                assert_eq!(&payload, b"WORLD1");
                ack_seq = seq;
                got_w1 = true;
                break;
            }
            StreamRelayFrame::Ack { .. } => {}
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    assert!(got_w1);
    drop(host1);
    let _ = agent1.join();

    // Wait so WORLD2 is emitted while NO host vsock is attached (must stay buffered in guest RAM!).
    std::thread::sleep(Duration::from_millis(200));

    // Connection 2: resume with valid keyed MAC, assert WORLD2 is replayed without loss, send PING -> PONG.
    let (mut host2, guest2) = UnixStream::pair().unwrap();
    let agent2 = std::thread::spawn(move || {
        let _ = serve_guest_agent_stream(guest2, true, "test", None);
    });
    let mac = compute_stream_resume_mac(&key, &stream_id, ack_seq);
    write_frame(
        &mut host2,
        &GuestAgentReq::TcpDialResumable {
            addr: addr.to_string(),
            stream_id,
            resume_key: key,
            resume: true,
            ack_seq,
            resume_mac: mac,
        },
    )
    .unwrap();
    assert!(matches!(
        read_frame::<_, GuestAgentResp>(&mut host2).unwrap(),
        GuestAgentResp::StreamReady
    ));
    let mut got_w2 = false;
    for _ in 0..4 {
        match read_frame::<_, StreamRelayFrame>(&mut host2).unwrap() {
            StreamRelayFrame::Data { seq, payload, .. } => {
                assert_eq!(&payload, b"WORLD2");
                ack_seq = seq;
                got_w2 = true;
                break;
            }
            StreamRelayFrame::Ack { .. } => {}
            other => panic!("unexpected replay frame: {other:?}"),
        }
    }
    assert!(got_w2);

    write_frame(
        &mut host2,
        &StreamRelayFrame::Data {
            seq: 2,
            ack_seq,
            payload: b"PING".to_vec(),
        },
    )
    .unwrap();
    let mut got_pong = false;
    for _ in 0..4 {
        match read_frame::<_, StreamRelayFrame>(&mut host2).unwrap() {
            StreamRelayFrame::Data { payload, .. } => {
                assert_eq!(&payload, b"PONG");
                got_pong = true;
                break;
            }
            StreamRelayFrame::Ack { .. } => {}
            other => panic!("unexpected reply frame: {other:?}"),
        }
    }
    assert!(got_pong);
    write_frame(&mut host2, &StreamRelayFrame::Fin).unwrap();
    // The server closes only now, and the host drops its connection once both are done.
    while !matches!(read_frame::<_, StreamRelayFrame>(&mut host2).unwrap(), StreamRelayFrame::Fin) {}
    drop(host2);
    agent2.join().unwrap();
    srv.join().unwrap();
}

#[test]
fn gate_m20_shadow_live_policy_and_epoch_buffer_contract() {
    let base = ShadowLivePolicy {
        confidential: false,
        underlay_tier: UnderlayTier::DirectLan,
        rtt_us: 350,
        bmc_pdu_fence: false,
        lan_witness_domains: 3,
        max_witness_rtt_us: 500,
        t_max_shadow_ms: 800,
        lan_storage_domains: 3,
        writable_layer2: true,
        node_bound_lease: false,
    };
    let ok = evaluate_shadow_live_admission(&base);
    assert!(ok.admitted);
    assert_eq!(ok.effective_ha_mode, HaMode::ShadowLive);
    assert!(ok.local_exdev_scratch_disabled);

    let mut bad_writable_2_1 = base.clone();
    bad_writable_2_1.lan_storage_domains = 2;
    assert!(!evaluate_shadow_live_admission(&bad_writable_2_1).admitted);

    let mut ro_2_1 = bad_writable_2_1;
    ro_2_1.writable_layer2 = false;
    assert!(evaluate_shadow_live_admission(&ro_2_1).admitted);

    let mut buf = ShadowEpochBuffer::new(1);
    buf.push(2, BufferedIntent::CasPutRoot(Digest32([3; 32])));
    assert_eq!(buf.buffered_count(), 1);
    assert!(buf.commit_epoch_ack(1).is_empty());
    assert_eq!(buf.commit_epoch_ack(2).len(), 1);
    for _ in 0..3 {
        let _ = buf.record_epoch_transfer(50_000_000, std::time::Duration::from_millis(10), false);
    }
    assert_eq!(
        buf.record_epoch_transfer(50_000_000, std::time::Duration::from_millis(10), false),
        DivergenceAction::DegradePendingWitness
    );
    assert!(buf.try_degrade_to_default(None).is_err());
    assert!(buf.try_degrade_to_default(Some(FenceEvidence::WitnessMajority)).is_ok());

    let st = ShadowLiveStatus {
        vm_name: "demo".into(),
        ha_mode: HaMode::ShadowLive,
        role: "promoted".into(),
        shadow_peer: "peer-b".into(),
        committed_epoch: 5,
        last_ack_boot_ms: 1000,
        rtt_us: 300,
        t_max_shadow_ms: 800,
        witness_quorum_ok: true,
        lan_storage_domains: 3,
        local_exdev_scratch_disabled: true,
        buffered_outbound_count: 0,
        dirty_rate_bps: 0,
        degraded_reason: None,
        promoted: true,
        rto_ms: Some(420),
    };
    let enc = minicbor::to_vec(&st).unwrap();
    let dec: ShadowLiveStatus = minicbor::decode(&enc).unwrap();
    assert_eq!(dec, st);
}
