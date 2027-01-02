//! A client in a microVM, the egress gateway, and a real TLS server that records what it gets.

#[path = "support/server.rs"]
mod server;
mod support;

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fabric_proxy::egress::{EgressGateway, EgressRoute, EgressVault, Injection};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, QosClass};
use http::{HeaderMap, HeaderValue, Request, Response, Version};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::{RootCertStore, ServerConfig};
use support::Authority;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

const CREDENTIAL: &str = "made-up-credential";

/// What the server got: the request without its body, and the body.
type Received = (http::request::Parts, Bytes);

#[derive(Clone)]
struct Server {
    port: u16,
    connections: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<Received>>>,
}

impl Server {
    /// A server that speaks HTTP/2 and HTTP/1.1.
    async fn start(authority: &Authority) -> Self {
        Self::start_with(server::server_config(authority, "localhost")).await
    }

    async fn start_with(tls: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Self {
            port: listener.local_addr().unwrap().port(),
            connections: Arc::default(),
            received: Arc::default(),
        };
        let tls = TlsAcceptor::from(tls);
        let handle = server.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                handle.connections.fetch_add(1, Ordering::SeqCst);
                let (tls, received) = (tls.clone(), Arc::clone(&handle.received));
                tokio::spawn(async move {
                    // The client refuses the certificate in one of the tests.
                    let Ok(stream) = tls.accept(stream).await else { return };
                    let service = service_fn(move |request| answer(request, Arc::clone(&received)));
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        server
    }

    fn last(&self) -> Received {
        self.received.lock().unwrap().pop().expect("the server got no request")
    }
}

type Reply = StreamBody<futures_util::stream::Iter<std::array::IntoIter<Result<Frame<Bytes>, Infallible>, 2>>>;

async fn answer(
    request: Request<Incoming>,
    received: Arc<Mutex<Vec<Received>>>,
) -> Result<Response<Reply>, hyper::Error> {
    let (parts, body) = request.into_parts();
    let body = body.collect().await?.to_bytes();
    let mut response = Response::builder().header("set-cookie", "session=made-up");
    if parts.uri.path().ends_with("/moved") {
        response = response.status(302).header("location", "/team/here");
    }
    if parts.version == Version::HTTP_11 {
        response = response.header("connection", "x-server-hop").header("x-server-hop", "1");
    }
    received.lock().unwrap().push((parts, body));
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    let frames = [Ok(Frame::data(Bytes::from("answer"))), Ok(Frame::trailers(trailers))];
    Ok(response.body(StreamBody::new(futures_util::stream::iter(frames))).unwrap())
}

struct Vault {
    route: EgressRoute,
    opened: AtomicUsize,
    is_available: bool,
}

#[async_trait]
impl EgressVault for Vault {
    fn route(&self, name: &str) -> Option<EgressRoute> {
        (name == self.route.name).then(|| self.route.clone())
    }

    async fn credential(&self, _route: &EgressRoute) -> FabricResult<Zeroizing<Vec<u8>>> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        if self.is_available {
            Ok(Zeroizing::new(CREDENTIAL.into()))
        } else {
            Err(FabricError::Denied("1 of 2 shares".into()))
        }
    }
}

fn vault(server: &Server, injection: Injection) -> Vault {
    Vault {
        route: EgressRoute {
            name: "forge".into(),
            server: format!("localhost:{}", server.port),
            base_path: "/team".into(),
            injection,
            vms: BTreeSet::from(["builder".to_owned()]),
            gateways: BTreeSet::from([HostId([1; 32])]),
            agent: None,
        },
        opened: AtomicUsize::new(0),
        is_available: true,
    }
}

/// Send `request` as `vm` and return every byte that comes back.
async fn ask(vault: &Arc<Vault>, roots: RootCertStore, vm: &str, request: &str) -> String {
    let source: Arc<dyn EgressVault> = Arc::clone(vault) as _;
    let gateway = EgressGateway::new(source, roots, QosClass::P2ForegroundStream).unwrap();
    let (mut client, guest_side) = tokio::io::duplex(64 * 1024);
    let vm = vm.to_owned();
    let serving = tokio::spawn(async move { gateway.serve_connection(&vm, guest_side).await });
    client.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    serving.await.unwrap().unwrap();
    answer
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n")
}

#[tokio::test]
async fn the_server_gets_the_credential_and_the_microvm_does_not() {
    let authority = Authority::new();
    let server = Server::start(&authority).await;
    let vault = Arc::new(vault(&server, Injection::Bearer));
    let request = "POST /forge/repo/@a%2fb?x=1 HTTP/1.1\r\nhost: gateway\r\nauthorization: Basic mine\r\n\
         cookie: mine=1\r\nx-hop: 1\r\nconnection: close, x-hop\r\ncontent-length: 4\r\nx-kept: 1\r\n\r\nbody";
    let answer = ask(&vault, authority.roots(), "builder", request).await;

    let (sent, body) = server.last();
    assert_eq!(sent.uri.path_and_query().unwrap(), "/team/repo/@a%2fb?x=1");
    assert_eq!(sent.headers["authorization"], format!("Bearer {CREDENTIAL}"));
    assert_eq!(sent.headers.get_all("authorization").iter().count(), 1);
    for removed in ["cookie", "x-hop", "connection"] {
        assert!(!sent.headers.contains_key(removed), "{removed}");
    }
    assert_eq!(sent.headers["x-kept"], "1");
    assert_eq!(sent.version, Version::HTTP_2, "what TLS agreed on");
    assert_eq!(body, "body");

    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.contains("answer"));
    assert!(!answer.contains(CREDENTIAL));
    assert!(!answer.contains("session="), "a session cookie reached the microVM");
}

/// HTTP/2 has no such fields, so its client drops them by itself.
#[tokio::test]
async fn fields_for_one_connection_do_not_go_on_to_the_next() {
    let authority = Authority::new();
    let mut config = ServerConfig::clone(&server::server_config(&authority, "localhost"));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server = Server::start_with(Arc::new(config)).await;
    let vault = Arc::new(vault(&server, Injection::Bearer));
    let request = "GET /forge/a HTTP/1.1\r\nhost: gateway\r\nx-hop: 1\r\nkeep-alive: timeout=1\r\n\
         connection: close, x-hop\r\nx-kept: 1\r\n\r\n";
    let answer = ask(&vault, authority.roots(), "builder", request).await;
    let (sent, _) = server.last();
    assert_eq!(sent.version, Version::HTTP_11);
    for removed in ["x-hop", "keep-alive", "connection"] {
        assert!(!sent.headers.contains_key(removed), "{removed}");
    }
    assert_eq!(sent.headers["x-kept"], "1");
    assert!(answer.starts_with("HTTP/1.1 200") && !answer.contains("x-server-hop"), "{answer}");
}

#[tokio::test]
async fn a_credential_goes_where_its_route_says() {
    let authority = Authority::new();
    let server = Server::start(&authority).await;
    let basic = Arc::new(vault(&server, Injection::Basic { user: "git".into() }));
    ask(&basic, authority.roots(), "builder", &get("/forge/a")).await;
    // "git:made-up-credential"
    assert_eq!(server.last().0.headers["authorization"], "Basic Z2l0Om1hZGUtdXAtY3JlZGVudGlhbA==");

    let named = Arc::new(vault(&server, Injection::Header { name: "X-Api-Key".into() }));
    let request = get("/forge/a").replace("host:", "x-api-key: mine\r\nhost:");
    ask(&named, authority.roots(), "builder", &request).await;
    let (sent, _) = server.last();
    let keys: Vec<_> = sent.headers.get_all("x-api-key").iter().collect();
    assert_eq!(keys, [CREDENTIAL]);
}

#[tokio::test]
async fn a_request_that_is_not_allowed_opens_no_credential_and_no_connection() {
    let authority = Authority::new();
    let server = Server::start(&authority).await;
    let vault = Arc::new(vault(&server, Injection::Bearer));
    let trace = get("/forge/a").replace("GET", "TRACE");
    let cases = [
        ("builder-fork", get("/forge/a"), "403"),
        ("builder", get("/other/a"), "403"),
        ("builder", get("/"), "403"),
        ("builder", trace, "405"),
        ("builder", get("/forge/%2e%2e/other-team"), "400"),
    ];
    for (vm, request, code) in cases {
        let answer = ask(&vault, authority.roots(), vm, &request).await;
        assert!(answer.starts_with(&format!("HTTP/1.1 {code}")), "{vm} {request} {answer}");
    }
    assert_eq!(vault.opened.load(Ordering::SeqCst), 0);
    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_redirect_is_left_to_the_client_and_leads_back_through_the_gateway() {
    let authority = Authority::new();
    let server = Server::start(&authority).await;
    let vault = Arc::new(vault(&server, Injection::Bearer));
    let answer = ask(&vault, authority.roots(), "builder", &get("/forge/moved")).await;
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    assert!(answer.contains("location: /forge/here\r\n"), "{answer}");
    assert_eq!(server.received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_credential_that_cannot_be_opened_is_not_replaced_by_none() {
    let authority = Authority::new();
    let server = Server::start(&authority).await;
    let vault = Arc::new(Vault { is_available: false, ..vault(&server, Injection::Bearer) });
    let answer = ask(&vault, authority.roots(), "builder", &get("/forge/a")).await;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(!answer.contains("shares"), "the microVM learns about the vault: {answer}");
    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_server_without_a_certificate_of_a_known_authority_gets_no_request() {
    let authority = Authority::new();
    let server = Server::start(&authority).await;
    let vault = Arc::new(vault(&server, Injection::Bearer));
    let answer = ask(&vault, Authority::new().roots(), "builder", &get("/forge/a")).await;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(server.received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn grpc_keeps_its_trailers_both_ways() {
    let authority = Authority::new();
    let server = Server::start(&authority).await;
    let source: Arc<dyn EgressVault> = Arc::new(vault(&server, Injection::Bearer));
    let gateway = EgressGateway::new(source, authority.roots(), QosClass::P2ForegroundStream).unwrap();
    let (client, guest_side) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move { gateway.serve_connection("builder", guest_side).await });
    let (mut client, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
            .await
            .unwrap();
    tokio::spawn(connection);

    let request = Request::post("http://gateway/forge/service/Method")
        .header("te", "trailers")
        .body(Full::new(Bytes::from("message")))
        .unwrap();
    let answer = client.send_request(request).await.unwrap().collect().await.unwrap();
    assert_eq!(answer.trailers().unwrap()["grpc-status"], "0");
    let (sent, body) = server.last();
    assert_eq!(sent.headers["te"], "trailers");
    assert_eq!(body, "message");
}
