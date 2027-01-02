//! Many clients at once for a session that sleeps.

use std::collections::BTreeSet;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use fabric_proxy::SessionProxyController;
use fabric_proxy::live_server::{LiveSleepProxyServer, ProxyWireReq, ProxyWireResp, send_wire_request};
use fabric_proxy::session_attach::SessionAttachController;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, HostId};
use fabric_schema::runtime::LivenessAndIdleSource;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SESSION: EntityId = EntityId([7; 32]);
/// So many that two epochs of the wake seldom choose the same one.
const CANDIDATES: u8 = 64;
const CLIENTS: usize = 100;
const SLEEPS: usize = 8;

/// A proxy of a session that sleeps, whose use `source` tells of.
fn sleeping(source: LivenessAndIdleSource) -> SessionProxyController {
    let proxy = SessionProxyController::new(HostId([1; 32]));
    let candidates = (1..=CANDIDATES).map(|host| HostId([host; 32])).collect();
    let vip = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    proxy.register_session(SESSION, vip, source, candidates, 0, BootTime::from_millis(0));
    sleep(&proxy);
    proxy
}

fn sleep(proxy: &SessionProxyController) {
    proxy.tick_idle_dormant(SESSION, BootTime::now().saturating_add_ms(1));
}

#[test]
fn clients_that_come_at_once_wake_a_session_once() {
    for source in [LivenessAndIdleSource::GuestSocketEbpf, LivenessAndIdleSource::HostFlowAndProxy, LivenessAndIdleSource::RuntimeReported] {
        wakes_once(&sleeping(source));
    }
}

/// Have [`CLIENTS`] at once wake the session of `proxy`, again and again.
fn wakes_once(proxy: &SessionProxyController) {
    let mut hosts = BTreeSet::new();
    for _ in 0..SLEEPS {
        let start = Barrier::new(CLIENTS);
        let answers: Vec<_> = std::thread::scope(|scope| {
            let clients: Vec<_> = (0..CLIENTS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        proxy.wake_dormant_single_flight(SESSION, BootTime::now()).unwrap()
                    })
                })
                .collect();
            clients.into_iter().map(|client| client.join().unwrap()).collect()
        });
        let woke: Vec<_> = answers.iter().filter(|(_, awake_already)| !awake_already).collect();
        assert_eq!(woke.len(), 1);
        assert!(answers.iter().all(|(host, _)| *host == woke[0].0));
        hosts.insert(woke[0].0);
        sleep(proxy);
    }
    // Each wake is an epoch of its own, or the test could not tell one wake from many.
    assert!(hosts.len() > 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_client_of_a_sleeping_session_is_answered_by_the_host_that_woke() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&served);
    tokio::spawn(async move {
        loop {
            let (mut client, _) = backend.accept().await.unwrap();
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                let mut request = Vec::new();
                client.read_to_end(&mut request).await.unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                client.write_all(&request).await.unwrap();
            });
        }
    });

    let bind = SocketAddr::from(([127, 0, 0, 1], 0));
    let attach = Arc::new(SessionAttachController::default());
    let server = LiveSleepProxyServer::start(Arc::new(sleeping(LivenessAndIdleSource::HostFlowAndProxy)), attach, bind).await.unwrap();
    server.register_backend(SESSION, backend_addr);
    let proxy_addr = server.local_addr();
    let clients: Vec<_> = (0..CLIENTS)
        .map(|client| {
            tokio::spawn(async move {
                let payload = format!("request {client}").into_bytes();
                let request = ProxyWireReq::WakeAndForward { entity_id: SESSION.0, payload: payload.clone() };
                let answer = send_wire_request(proxy_addr, &request).await.unwrap();
                let ProxyWireResp::Forwarded { wake_host_id, response, .. } = answer else {
                    panic!("client {client}: {answer:?}");
                };
                assert_eq!(response, payload);
                wake_host_id
            })
        })
        .collect();
    let mut hosts = BTreeSet::new();
    for client in clients {
        hosts.insert(client.await.unwrap());
    }
    assert_eq!((hosts.len(), served.load(Ordering::Relaxed)), (1, CLIENTS));
}
