//! The public ingress of this host: a listener for each address that its ingress routes name.

use std::collections::btree_map::{BTreeMap, Entry};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fabric_proxy::ingress::{ClientStream, IngressBackend, IngressListener, IngressRoute};
use fabric_traits::FabricResult;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::daemon::FabricDaemon;
use crate::resumable::new_stream_id;
use crate::routes::Route;

/// How long to wait before accepting again after that failed.
const RETRY_AFTER: Duration = Duration::from_secs(1);

/// The addresses of this host that its routes and published ports name.
#[derive(Default)]
pub(crate) struct Ingress {
    open: BTreeMap<SocketAddr, OpenAddress>,
    /// Those that could not be listened on, and why.
    failed: BTreeMap<SocketAddr, String>,
}

/// An address that this host listens on.
struct OpenAddress {
    /// The routes for the next connection. Those that are open keep the ones they started with.
    listener: Arc<Mutex<Arc<IngressListener>>>,
    accepting: JoinHandle<()>,
}

impl Drop for OpenAddress {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

/// What the listeners of `0` work with.
struct HostIngress(FabricDaemon);

#[async_trait]
impl IngressBackend for HostIngress {
    async fn private_key(&self, route: &IngressRoute) -> FabricResult<Zeroizing<Vec<u8>>> {
        self.0.open_route_secret(&Route::Ingress(route.clone())).await
    }

    async fn forward(&self, route: &IngressRoute, client: Box<dyn ClientStream>) {
        self.0.bridge_resumable_client(client, &route.vm, route.port, new_stream_id()).await;
    }
}

impl FabricDaemon {
    /// Listen on the addresses that the ingress routes and published ports of this host name, and on no other. Returns those that it cannot listen on, and why, which a later call tries again.
    pub(crate) async fn sync_ingress(&self) -> FabricResult<BTreeMap<SocketAddr, String>> {
        let mut ingress = self.ingress.lock().await;
        let mut wanted: BTreeMap<SocketAddr, Vec<IngressRoute>> = BTreeMap::new();
        for route in self.routes.routes()? {
            let Route::Ingress(route) = route else { continue };
            if let Some(address) = route.listeners.get(&self.identity.host_id) {
                wanted.entry(*address).or_default().push(route);
            }
        }
        let mut failed = BTreeMap::new();
        for (address, route) in self.published_routes().await? {
            // An address has one route without TLS.
            match wanted.entry(address) {
                Entry::Vacant(free) => {
                    free.insert(vec![route]);
                }
                Entry::Occupied(_) => {
                    failed.insert(address, "a route of this host has it".to_owned());
                }
            }
        }
        let open = &mut ingress.open;
        let unwanted: Vec<SocketAddr> = open.keys().filter(|address| !wanted.contains_key(address)).copied().collect();
        for address in unwanted {
            if let Some(mut opened) = open.remove(&address) {
                opened.accepting.abort();
                // The address is free once the task is gone.
                let _ = (&mut opened.accepting).await;
            }
        }
        for (address, routes) in wanted {
            let listener = || Arc::new(IngressListener::new(routes.clone(), Arc::new(HostIngress(self.clone()))));
            if let Some(opened) = open.get(&address) {
                let mut current = opened.listener.lock().unwrap_or_else(PoisonError::into_inner);
                if !current.routes().eq(&routes) {
                    *current = listener();
                }
                continue;
            }
            match TcpListener::bind(address).await {
                Ok(socket) => {
                    let listener = Arc::new(Mutex::new(listener()));
                    let accepting = tokio::spawn(accept(self.clone(), socket, Arc::clone(&listener)));
                    open.insert(address, OpenAddress { listener, accepting });
                }
                Err(e) => {
                    failed.insert(address, e.to_string());
                }
            }
        }
        for (address, why) in failed.iter().filter(|(address, why)| ingress.failed.get(address) != Some(why)) {
            eprintln!("fabricd: ingress: listen on {address}: {why}");
        }
        ingress.failed.clone_from(&failed);
        Ok(failed)
    }
}

async fn accept(daemon: FabricDaemon, socket: TcpListener, listener: Arc<Mutex<Arc<IngressListener>>>) {
    // Made once, so that a shutdown between two connections is not missed.
    let mut shutdown = pin!(daemon.shutdown_notify.notified());
    loop {
        let accepted = tokio::select! {
            () = &mut shutdown => return,
            accepted = socket.accept() => accepted,
        };
        match accepted {
            Ok((client, _)) => {
                let listener = Arc::clone(&listener.lock().unwrap_or_else(PoisonError::into_inner));
                tokio::spawn(async move {
                    // The reason a client gets is that its connection ends. A public address sees many that are none.
                    let _ = client.set_nodelay(true);
                    let _ = listener.serve_connection(client).await;
                });
            }
            // The client is gone already, which says nothing about the next one.
            Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => {}
            // Such as no free file descriptor, until a connection ends.
            Err(e) => {
                eprintln!("fabricd: ingress: accept: {e}");
                tokio::time::sleep(RETRY_AFTER).await;
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! Clients connect from outside to two hosts, and a program behind the real agent of a guest on one of them answers.

    use super::*;

    use std::collections::BTreeSet;
    use std::path::Path;
    use std::sync::atomic::{AtomicU32, Ordering};

    use fabric_guest_init::agent::serve_guest_agent_stream;
    use fabric_proxy::ingress::IngressTls;
    use rustls::pki_types::ServerName;
    use rustls::ClientConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixListener};
    use tokio_rustls::TlsConnector;

    use crate::daemon::tests::{enrolled_pair, track_fake_vm};
    use crate::daemon::{send_daemon_request, DaemonConfig, DaemonControlReq, DaemonControlResp};
    use crate::routes::tests::support::Authority;
    use crate::routes::{Direction, RouteKey, RouteSecret, Secret};

    const NAME: &str = "web.example";

    /// The AF_VSOCK socket of a VM whose guest runs the agent of `fabric-guest-init`.
    pub(crate) fn serve_guest(vsock: &Path) {
        let listener = UnixListener::bind(vsock).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut connect = [0; b"CONNECT 5000\n".len()];
                stream.read_exact(&mut connect).await.unwrap();
                stream.write_all(b"OK 5000\n").await.unwrap();
                let stream = stream.into_std().unwrap();
                stream.set_nonblocking(false).unwrap();
                std::thread::spawn(move || serve_guest_agent_stream(stream, true, "test", None));
            }
        });
    }

    /// A program that answers each client with what it sent, once it is done sending. Returns its port.
    pub(crate) async fn echo() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut client, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut sent = Vec::new();
                    client.read_to_end(&mut sent).await.unwrap();
                    client.write_all(&sent).await.unwrap();
                });
            }
        });
        port
    }

    /// An address that nothing listens on, and that no other test is given. It is below the ports that systems pick themselves, so it stays free after its listener is gone.
    pub(crate) fn free_address() -> SocketAddr {
        const PORTS: std::ops::Range<u16> = 20_000..32_000;
        static NEXT: AtomicU32 = AtomicU32::new(0);
        PORTS
            .map(|_| {
                let place = (std::process::id() + NEXT.fetch_add(1, Ordering::Relaxed)) % u32::from(PORTS.end - PORTS.start);
                SocketAddr::from(([127, 0, 0, 1], PORTS.start + u16::try_from(place).unwrap()))
            })
            .find(|address| std::net::TcpStream::connect(address).is_err())
            .unwrap()
    }

    /// Wait for a listener to come or go. On macOS a process that another test starts can inherit a socket made at that moment, and keeps its port until it ends.
    pub(crate) async fn until(what: &str, mut is_so: impl AsyncFnMut() -> bool) {
        let reached = tokio::time::timeout(Duration::from_secs(60), async {
            while !is_so().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        assert!(reached.await.is_ok(), "never: {what}");
    }

    pub(crate) async fn control(daemon: &FabricDaemon, request: &DaemonControlReq) -> DaemonControlResp {
        send_daemon_request(daemon.socket_path(), request).await.unwrap()
    }

    /// What the program answers to `question` over TLS through `address`.
    async fn ask(authority: &Authority, address: SocketAddr, question: &str) -> io::Result<String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(authority.roots())
            .with_no_client_auth();
        let stream = TcpStream::connect(address).await?;
        let name = ServerName::try_from(NAME).unwrap();
        let mut client = TlsConnector::from(Arc::new(config)).connect(name, stream).await?;
        client.write_all(question.as_bytes()).await?;
        client.shutdown().await?;
        let mut answer = String::new();
        client.read_to_string(&mut answer).await?;
        Ok(answer)
    }

    fn put(name: &str, listeners: BTreeMap<fabric_schema::identity::HostId, SocketAddr>, port: u16) -> IngressRoute {
        IngressRoute { name: name.into(), listeners, tls: None, vm: "web".into(), port }
    }

    #[tokio::test]
    async fn a_client_reaches_a_microvm_through_any_of_the_hosts_and_one_can_be_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let pair = &enrolled_pair(tmp.path()).await;
        let [owner, other] = pair;
        let vsock = tmp.path().join("guest.sock");
        serve_guest(&vsock);
        track_fake_vm(owner, [1; 16], Some("web"), vsock).await;

        let authority = Authority::new();
        let addresses = [free_address(), free_address()];
        let hosts = pair.each_ref().map(|daemon| daemon.identity().host_id);
        let (certificate, key) = authority.issue(NAME);
        let tls = IngressTls {
            server_names: BTreeSet::from([NAME.to_owned()]),
            certificates: vec![certificate.to_vec().into()],
            protocols: Vec::new(),
        };
        let route = IngressRoute { tls: Some(tls), ..put("web", hosts.into_iter().zip(addresses).collect(), echo().await) };
        let secret = |value: &[u8]| Some(RouteSecret { value: Secret(value.into()), threshold: 2, holders: hosts.into() });

        let request = |secret| DaemonControlReq::ProxyRoutePut { route: Route::Ingress(route.clone()), secret };
        for refused in [None, Some(&b"not a key"[..])] {
            let answer = control(other, &request(refused.and_then(secret))).await;
            assert!(matches!(answer, DaemonControlResp::Error { .. }), "{answer:?}");
        }
        assert!(TcpStream::connect(addresses[0]).await.is_err());

        let done = DaemonControlResp::ProxyRouteChanged { unreached: Vec::new() };
        assert_eq!(control(other, &request(secret(&key))).await, done);
        for address in addresses {
            assert_eq!(ask(&authority, address, "hello").await.unwrap(), "hello");
        }

        // The remaining host has all it needs for the next client.
        other.shutdown();
        owner.revoke_peer(hosts[1]).await.unwrap();
        assert_eq!(ask(&authority, addresses[0], "still there").await.unwrap(), "still there");
    }

    #[tokio::test]
    async fn a_host_listens_only_where_its_routes_say() {
        let tmp = tempfile::tempdir().unwrap();
        let pair = &enrolled_pair(tmp.path()).await;
        let [daemon, _] = pair;
        let vsock = tmp.path().join("guest.sock");
        serve_guest(&vsock);
        track_fake_vm(daemon, [1; 16], Some("web"), vsock).await;
        let host = daemon.identity().host_id;
        let program = echo().await;
        let [first, second] = [free_address(), free_address()];
        let request = |name: &str, address| DaemonControlReq::ProxyRoutePut {
            route: Route::Ingress(put(name, BTreeMap::from([(host, address)]), program)),
            secret: None,
        };
        let done = DaemonControlResp::ProxyRouteChanged { unreached: Vec::new() };
        let answered = |address| async move {
            let mut client = TcpStream::connect(address).await?;
            client.write_all(b"plain").await?;
            client.shutdown().await?;
            let mut answer = String::new();
            client.read_to_string(&mut answer).await?;
            Ok::<_, io::Error>(answer)
        };

        assert_eq!(control(daemon, &request("web", first)).await, done);
        assert_eq!(answered(first).await.unwrap(), "plain");

        let answer = control(daemon, &request("thief", first)).await;
        assert!(
            matches!(&answer, DaemonControlResp::Error { message } if message.contains("connections of route 'web'")),
            "{answer:?}"
        );
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let answer = control(daemon, &request("busy", taken.local_addr().unwrap())).await;
        assert!(matches!(&answer, DaemonControlResp::Error { message } if message.contains("listen on")), "{answer:?}");
        let remove = |name: &str| DaemonControlReq::ProxyRouteRemove {
            key: RouteKey { direction: Direction::Ingress, name: name.into() },
        };
        assert_eq!(control(daemon, &remove("busy")).await, done);

        assert_eq!(control(daemon, &request("web", second)).await, done);
        assert_eq!(answered(second).await.unwrap(), "plain");
        until("the address of the earlier route is closed", async || TcpStream::connect(first).await.is_err()).await;
        assert_eq!(control(daemon, &remove("web")).await, done);
        until("the last address is closed", async || TcpStream::connect(second).await.is_err()).await;
    }

    #[tokio::test]
    async fn a_daemon_that_starts_again_listens_again() {
        let tmp = tempfile::tempdir().unwrap();
        let config = DaemonConfig {
            state_dir: tmp.path().join("node"),
            node_name: "example-host".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: tmp.path().join("node.sock"),
            bootstrap_peers: Vec::new(),
        };
        let daemon = FabricDaemon::start(config.clone()).await.unwrap();
        let address = free_address();
        let route = put("web", BTreeMap::from([(daemon.identity().host_id, address)]), 80);
        daemon.put_route(Route::Ingress(route), None).await.unwrap();
        drop(TcpStream::connect(address).await.unwrap());
        daemon.shutdown();
        until("the first daemon is gone", async || TcpStream::connect(address).await.is_err()).await;
        let _again = FabricDaemon::start(config).await.unwrap();
        until("the second one listens", async || TcpStream::connect(address).await.is_ok()).await;
    }
}
