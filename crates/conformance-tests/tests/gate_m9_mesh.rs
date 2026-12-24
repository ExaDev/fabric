#![forbid(unsafe_code)]
//! Milestone M9 (B3) live `fabric-proxy` gate: `Dormant -> Active` wake forwarding bounded by its work (one backend connection carrying exactly the request),
//! 1-RTT `0x0A STREAM_RESUME`, `CoDel` AQM packet taps, and `session.attach` roles over real TCP.

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use fabric_proxy::live_server::{
    LiveSleepProxyServer, ProxyWireReq, ProxyWireResp, WireAttachMode, send_wire_request,
};
use fabric_proxy::session_attach::SessionAttachController;
use fabric_proxy::{ProxyLifecycleState, SessionProxyController};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, HostId};
use fabric_schema::runtime::LivenessAndIdleSource;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn gate_m9_live_sleep_proxy_stream_resume_codel_and_session_attach() {
    let h1 = HostId([0x11; 32]);
    let h2 = HostId([0x22; 32]);
    let ent = EntityId([0xaa; 32]);
    let vip: Ipv6Addr = "fd00:9::1".parse().unwrap();

    // Real TCP backend service echoing inbound bytes.
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_connections = Arc::new(AtomicUsize::new(0));
    let backend_bytes = Arc::new(AtomicUsize::new(0));
    let backend_task = tokio::spawn({
        let connections = Arc::clone(&backend_connections);
        let bytes = Arc::clone(&backend_bytes);
        async move {
            while let Ok((mut s, _)) = backend_listener.accept().await {
                connections.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf).await;
                bytes.fetch_add(buf.len(), Ordering::SeqCst);
                let mut out = b"backend-echo:".to_vec();
                out.extend_from_slice(&buf);
                let _ = s.write_all(&out).await;
                let _ = s.shutdown().await;
            }
        }
    });

    let proxy = Arc::new(SessionProxyController::new(h1));
    let attach = Arc::new(SessionAttachController::default());
    proxy.register_session(
        ent,
        vip,
        LivenessAndIdleSource::HostFlowAndProxy,
        vec![h1, h2],
        5_000,
        BootTime::from_millis(1_000),
    );
    proxy.tick_idle_dormant(ent, BootTime::from_millis(7_000));
    assert_eq!(proxy.state(ent), Some(ProxyLifecycleState::Dormant));

    let srv = LiveSleepProxyServer::start(
        Arc::clone(&proxy),
        Arc::clone(&attach),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    srv.register_backend(ent, backend_addr);

    // 1. Live TCP WakeAndForward (Dormant -> Active) + CoDel packet tap. The wake is bounded by its work, not by elapsed time: it dials the backend once and forwards exactly the request, so a retry or a repeated forward shows as a second connection or extra bytes. The margin is zero because both counts are deterministic.
    let wake_resp = send_wire_request(
        srv.local_addr(),
        &ProxyWireReq::WakeAndForward {
            entity_id: ent.0,
            payload: b"hello-fabric-m9".to_vec(),
        },
    )
    .await
    .unwrap();
    match wake_resp {
        ProxyWireResp::Forwarded {
            wake_host_id,
            wake_elapsed_ms,
            response,
        } => {
            assert!(wake_host_id == h1.0 || wake_host_id == h2.0);
            assert!(wake_elapsed_ms < 100, "wake took {wake_elapsed_ms}ms");
            assert_eq!(response, b"backend-echo:hello-fabric-m9");
        }
        other => panic!("unexpected wake response: {other:?}"),
    }
    assert_eq!(proxy.state(ent), Some(ProxyLifecycleState::ActiveBusy));
    assert_eq!(proxy.tap_samples().len(), 1);
    assert_eq!(backend_connections.load(Ordering::SeqCst), 1);
    assert_eq!(backend_bytes.load(Ordering::SeqCst), b"hello-fabric-m9".len());
    backend_task.abort();

    // 2. Live TCP 1-RTT STREAM_RESUME (valid MAC vs forged MAC).
    let stream_id = [0x55; 16];
    let skey = [0x77; 32];
    proxy.buffer_stream_frame(stream_id, skey, 1, b"seq-1-acked".to_vec());
    proxy.buffer_stream_frame(stream_id, skey, 2, b"seq-2-replayed".to_vec());
    proxy.buffer_stream_frame(stream_id, skey, 3, b"seq-3-replayed".to_vec());

    let bad_resp = send_wire_request(
        srv.local_addr(),
        &ProxyWireReq::StreamResume {
            stream_id,
            ack_seq: 1,
            resume_mac: [0x00; 32],
        },
    )
    .await
    .unwrap();
    assert!(matches!(bad_resp, ProxyWireResp::Error { .. }));

    let good_mac = SessionProxyController::compute_resume_mac(&skey, &stream_id, 1);
    let resume_resp = send_wire_request(
        srv.local_addr(),
        &ProxyWireReq::StreamResume {
            stream_id,
            ack_seq: 1,
            resume_mac: good_mac,
        },
    )
    .await
    .unwrap();
    match resume_resp {
        ProxyWireResp::Resumed { frames } => {
            assert_eq!(frames.len(), 2);
            assert_eq!(frames[0].seq, 2);
            assert_eq!(frames[0].payload, b"seq-2-replayed");
            assert_eq!(frames[1].seq, 3);
            assert_eq!(frames[1].payload, b"seq-3-replayed");
        }
        other => panic!("unexpected resume response: {other:?}"),
    }

    // 3. Live TCP session.attach role isolation (Observer denied vs CoDriver audited).
    let sess = [0x88; 16];
    let obs = HostId([0x31; 32]);
    let codrv = HostId([0x32; 32]);
    assert!(matches!(
        send_wire_request(
            srv.local_addr(),
            &ProxyWireReq::Attach {
                session_id: sess,
                actor: obs.0,
                mode: WireAttachMode::Observer,
            },
        )
        .await
        .unwrap(),
        ProxyWireResp::Ack
    ));
    assert!(matches!(
        send_wire_request(
            srv.local_addr(),
            &ProxyWireReq::SendInput {
                session_id: sess,
                actor: obs.0,
                input: b"should-deny".to_vec(),
            },
        )
        .await
        .unwrap(),
        ProxyWireResp::Error { .. }
    ));

    assert!(matches!(
        send_wire_request(
            srv.local_addr(),
            &ProxyWireReq::Attach {
                session_id: sess,
                actor: codrv.0,
                mode: WireAttachMode::CoDriver,
            },
        )
        .await
        .unwrap(),
        ProxyWireResp::Ack
    ));
    assert!(matches!(
        send_wire_request(
            srv.local_addr(),
            &ProxyWireReq::SendInput {
                session_id: sess,
                actor: codrv.0,
                input: b"co-driver-cmd\n".to_vec(),
            },
        )
        .await
        .unwrap(),
        ProxyWireResp::Ack
    ));
    let audits = attach.audit_entries().unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].actor, codrv);

    srv.shutdown();
}
