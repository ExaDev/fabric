//! Clients from outside connect to the listeners of public ingress, and a stand-in for the fabric takes what they pass on.
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fabric_proxy::ingress::{IngressBackend, IngressListener, IngressRoute, IngressTls, NotOpened, Opening, Replica, ReplicaStream};
use fabric_schema::identity::{EndpointState, HostId};
use fabric_traits::{FabricError, FabricResult};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

mod support;
use support::Authority;

const CLIENT: &str = "192.0.2.9:4000";

/// Answers a client with the name of its route and what it sent, once it is done sending.
#[derive(Default)]
struct Fabric {
    /// The private keys by the name of their route.
    keys: Mutex<BTreeMap<String, Vec<u8>>>,
    opened: AtomicUsize,
    forwarded: AtomicUsize,
}

#[async_trait]
impl IngressBackend for Fabric {
    async fn private_key(&self, route: &IngressRoute) -> FabricResult<Zeroizing<Vec<u8>>> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        let key = self.keys.lock().unwrap().get(&route.name).cloned();
        key.map(Zeroizing::new).ok_or_else(|| FabricError::Denied("0 of 1 shares".into()))
    }

    async fn replicas(&self, group: &str) -> Vec<Replica> {
        vec![Replica { vm: group.into(), state: EndpointState::Active, weight: 1 }]
    }

    async fn enter<'a>(&'a self, route: &'a IngressRoute, _vm: &'a str) -> Result<Opening<'a>, NotOpened> {
        self.forwarded.fetch_add(1, Ordering::SeqCst);
        let (stream, mut program) = duplex(1024);
        let name = route.name.clone();
        tokio::spawn(async move {
            let mut sent = Vec::new();
            program.read_to_end(&mut sent).await.unwrap();
            program.write_all(format!("{name}:").as_bytes()).await.unwrap();
            program.write_all(&sent).await.unwrap();
        });
        let opened = ReplicaStream { stream: Box::new(stream), interrupted: watch::channel(false).1 };
        Ok(Box::pin(async { Ok(opened) }))
    }

    async fn await_respawn(&self, _vm: &str) -> bool {
        false
    }
}

fn plain(name: &str) -> IngressRoute {
    IngressRoute {
        name: name.into(),
        listeners: BTreeMap::from([(HostId([1; 32]), "192.0.2.1:443".parse().unwrap())]),
        tls: None,
        group: "web".into(),
        port: 80,
        http: false,
    }
}

/// A route for `server_name`, whose private key `fabric` gets.
fn with_tls(name: &str, server_name: &str, authority: &Authority, fabric: &Fabric) -> IngressRoute {
    let (certificate, key) = authority.issue(server_name);
    fabric.keys.lock().unwrap().insert(name.into(), key);
    let tls = IngressTls {
        server_names: BTreeSet::from([server_name.to_owned()]),
        certificates: vec![certificate.to_vec().into()],
        protocols: vec!["h2".into(), "http/1.1".into()],
    };
    IngressRoute { tls: Some(tls), ..plain(name) }
}

fn listen(routes: Vec<IngressRoute>, fabric: &Arc<Fabric>) -> Arc<IngressListener> {
    Arc::new(IngressListener::new(routes, Arc::clone(fabric) as Arc<dyn IngressBackend>, Arc::default()))
}

fn connect(listener: &Arc<IngressListener>) -> (DuplexStream, JoinHandle<FabricResult<()>>) {
    let (client, host) = duplex(64 * 1024);
    let listener = Arc::clone(listener);
    (client, tokio::spawn(async move { listener.serve_connection(host, CLIENT.parse().unwrap()).await }))
}

/// Ask for `server_name` over TLS, and return the protocol that was agreed on with the answer to `question`.
async fn ask(
    listener: &Arc<IngressListener>,
    authority: &Authority,
    server_name: &'static str,
    question: &str,
) -> std::io::Result<(Option<Vec<u8>>, String)> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(authority.roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let (stream, _serving) = connect(listener);
    let name = ServerName::try_from(server_name).unwrap();
    let mut client = TlsConnector::from(Arc::new(config)).connect(name, stream).await?;
    client.write_all(question.as_bytes()).await?;
    client.shutdown().await?;
    let mut answer = String::new();
    client.read_to_string(&mut answer).await?;
    let protocol = client.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    Ok((protocol, answer))
}

#[tokio::test]
async fn any_host_of_a_route_serves_it_without_the_others() {
    let authority = Authority::new();
    let fabric = Arc::new(Fabric::default());
    let route = with_tls("web", "web.example", &authority, &fabric);
    let host = || listen(vec![route.clone()], &fabric);
    let [first, second] = [host(), host()];
    for listener in [&first, &second, &first] {
        let (protocol, answer) = ask(listener, &authority, "web.example", "hello").await.unwrap();
        assert_eq!(answer, "web:hello");
        assert_eq!(protocol.as_deref(), Some(&b"http/1.1"[..]));
    }
    assert_eq!(fabric.opened.load(Ordering::SeqCst), 2, "each host opens the key once");
    drop(first);
    assert_eq!(ask(&second, &authority, "web.example", "again").await.unwrap().1, "web:again");
}

#[tokio::test]
async fn the_name_that_a_client_asks_for_picks_the_route() {
    let authority = Authority::new();
    let fabric = Arc::new(Fabric::default());
    let routes = vec![
        with_tls("a", "a.example", &authority, &fabric),
        with_tls("b", "b.example", &authority, &fabric),
    ];
    let listener = listen(routes, &fabric);
    assert_eq!(ask(&listener, &authority, "b.example", "").await.unwrap().1, "b:");
    assert_eq!(ask(&listener, &authority, "A.Example", "").await.unwrap().1, "a:");
    ask(&listener, &authority, "c.example", "").await.unwrap_err();
    assert_eq!(fabric.forwarded.load(Ordering::SeqCst), 2);

    // A key that could not be opened is tried again for the next client.
    let key = fabric.keys.lock().unwrap().remove("a").unwrap();
    let routes = listener.routes().cloned().collect();
    let restarted = listen(routes, &fabric);
    ask(&restarted, &authority, "a.example", "").await.unwrap_err();
    fabric.keys.lock().unwrap().insert("a".into(), key);
    assert_eq!(ask(&restarted, &authority, "a.example", "").await.unwrap().1, "a:");
}

#[tokio::test]
async fn the_bytes_of_a_route_without_tls_are_not_changed() {
    let fabric = Arc::new(Fabric::default());
    let listener = listen(vec![plain("ssh")], &fabric);
    let (mut client, serving) = connect(&listener);
    client.write_all(b"\x16\x03\x01 not a handshake").await.unwrap();
    client.shutdown().await.unwrap();
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.unwrap();
    assert_eq!(answer, b"ssh:\x16\x03\x01 not a handshake");
    serving.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_client_that_never_finishes_its_handshake_is_dropped() {
    let authority = Authority::new();
    let fabric = Arc::new(Fabric::default());
    let route = with_tls("web", "web.example", &authority, &fabric);
    let listener = listen(vec![route], &fabric);
    let (mut client, serving) = connect(&listener);
    client.write_all(b"\x16\x03\x01").await.unwrap();
    // The clock of this test is paused and only moves when nothing else is left to do, so this minute passes only if no timer of the listener ends the connection first.
    let ended = tokio::time::timeout(Duration::from_secs(60), serving).await.unwrap().unwrap().unwrap_err();
    assert!(ended.to_string().contains("too long"), "{ended}");
    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
}

#[test]
fn a_key_of_another_certificate_is_refused() {
    let authority = Authority::new();
    let fabric = Fabric::default();
    let tls = with_tls("web", "web.example", &authority, &fabric).tls.unwrap();
    let key = fabric.keys.lock().unwrap()["web"].clone();
    tls.server_config(&key).unwrap();
    let (_, other) = authority.issue("web.example");
    for refused in [&other[..], b"", b"not a key"] {
        assert!(tls.server_config(refused).is_err());
    }
}
