//! Many clients at once for a session that `fabricd` let go dormant, by every way in that a host has for them.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::time::{Duration, Instant};

use conformance_tests::step::{STEP_LIMIT, ends_within};
use fabric_guest_init::otlp::OTLP_PORTS;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, parse_host_id_hex};
use fabric_node::routes::Route;
use fabric_otel::OtelRingStore;
use fabric_proxy::ingress::IngressRoute;
use fabric_schema::route::LoopbackScope;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::support::{APP, Fleet, Node, eventually};

const CLIENTS_OF_EACH_ADDRESS: u64 = 16;
const SLEEPS: u64 = 2;
/// The port of OTLP/HTTP in the guest. The guest listens there from its boot on, and what a client sends is recorded under the microVM that it reached.
const PORT: u16 = OTLP_PORTS[1];

fn free_address() -> SocketAddr {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap()
}

/// Export a span called `client-<number>` to the guest behind `address`, and return what it answers.
async fn export(address: SocketAddr, number: u64) -> String {
    let body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"{number:016x}","name":"client-{number}"}}]}}]}}]}}"#
    );
    let head = format!(
        "POST /v1/traces HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all((head + &body).as_bytes()).await.unwrap();
    let mut answer = String::new();
    ends_within(STEP_LIMIT, &address, stream.read_to_string(&mut answer)).await.unwrap();
    answer
}

/// The microVMs that `nodes` ever started, each of which has a directory.
fn started(nodes: [&Node; 2]) -> BTreeSet<String> {
    let machines = nodes.into_iter().flat_map(|node| fs::read_dir(node.state().join("ch-vms")).into_iter().flatten());
    machines.map(|machine| machine.unwrap().file_name().into_string().unwrap()).collect()
}

async fn state(node: &Node) -> Option<String> {
    match node.ask(DaemonControlReq::VmList).await {
        DaemonControlResp::VmList(list) => {
            list.into_iter().find(|vm| vm.vm_name.as_deref() == Some(APP)).map(|vm| vm.state)
        }
        other => panic!("{other:?}"),
    }
}

/// The addresses at which clients outside of the fabric reach [`PORT`] of the session: a route on each node, and a published port of the first.
async fn addresses(fleet: &Fleet) -> [SocketAddr; 3] {
    let [on_app, on_peer] = [free_address(), free_address()];
    let mut listeners = Vec::new();
    for (node, address) in [(&fleet.app, on_app), (&fleet.peer, on_peer)] {
        listeners.push((parse_host_id_hex(&node.identity().await.0).unwrap(), address));
    }
    let route = Route::Ingress(IngressRoute {
        name: "wake".into(),
        listeners: listeners.into_iter().collect(),
        tls: None,
        vms: BTreeSet::from([APP.into()]),
        port: PORT,
        http: false,
    });
    let put = fleet.app.ask(DaemonControlReq::ProxyRoutePut { route, secret: None }).await;
    assert!(matches!(&put, DaemonControlResp::ProxyRouteChanged { unreached } if unreached.is_empty()), "{put:?}");

    let publish = DaemonControlReq::VmPublishPort {
        vm_id_hex: APP.into(),
        host_port: 0,
        guest_port: PORT,
        scope: LoopbackScope::Isolated,
    };
    let published = match fleet.app.ask(publish).await {
        DaemonControlResp::VmPortPublished { host_port, .. } => (Ipv4Addr::LOCALHOST, host_port).into(),
        other => panic!("{other:?}"),
    };
    [on_app, on_peer, published]
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "boots microVMs: see the head of main.rs"]
async fn clients_of_a_dormant_session_wake_it_once_by_whichever_way_they_come() {
    let fleet = Fleet::start().await;
    let nodes = [&fleet.app, &fleet.peer];
    let addresses = addresses(&fleet).await;
    let mut numbers = 1..;
    for address in addresses {
        let answer = export(address, numbers.next().unwrap()).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{address}: {answer}");
    }

    for _ in 0..SLEEPS {
        let before = started(nodes);
        eventually("the session goes dormant", || async {
            // The connections of the clients before can take a moment to end.
            let answer = fleet.app.ask(DaemonControlReq::VmDormant { vm_id_hex: APP.into() }).await;
            matches!(answer, DaemonControlResp::Ack)
        })
        .await;
        for node in nodes {
            eventually("the node knows that the session is dormant", || async {
                state(node).await.as_deref() == Some("Dormant")
            })
            .await;
        }
        assert_eq!(started(nodes).difference(&before).count(), 0, "something but a connection woke it");

        let mut clients = JoinSet::new();
        let mut sent = BTreeSet::new();
        let asked = Instant::now();
        for address in addresses {
            for number in numbers.by_ref().take(usize::try_from(CLIENTS_OF_EACH_ADDRESS).unwrap()) {
                sent.insert(format!("client-{number}"));
                clients.spawn(async move { (address, export(address, number).await, asked.elapsed()) });
            }
        }
        let mut first = Duration::MAX;
        while let Some(client) = clients.join_next().await {
            let (address, answer, took) = client.unwrap();
            assert!(answer.starts_with("HTTP/1.1 200"), "{address}: {answer:?}");
            first = first.min(took);
        }
        // Not through `eprintln`, whose output is lost when the test passes.
        let shown = format!("a client of the dormant session had the first answer after {first:?} on this host\n");
        std::io::stderr().write_all(shown.as_bytes()).unwrap();

        let after = started(nodes);
        let woken: Vec<_> = after.difference(&before).collect();
        assert_eq!(woken.len(), 1, "it started more than once, or not at all: {woken:?}");
        assert_eq!(fleet.app_id().await, *woken[0]);
        let store = OtelRingStore::open(fleet.app.state(), OtelRingStore::DEFAULT_RING_CAPACITY).unwrap();
        let entries = store.decode_entries(Some(woken[0])).await.unwrap();
        let received: BTreeSet<_> = entries.into_iter().map(|entry| entry.event).filter(|name| name.starts_with("client-")).collect();
        assert_eq!(received, sent);
    }
}
