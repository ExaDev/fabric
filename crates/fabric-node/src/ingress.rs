//! The public ingress of this host: a listener for each address that its ingress routes name.

use std::collections::btree_map::{BTreeMap, Entry};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use async_trait::async_trait;
use fabric_proxy::ingress::{Ejections, IngressBackend, IngressListener, IngressRoute, NotOpened, Opening, Replica, ReplicaStream};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use overwire::UnderlayTier;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::daemon::FabricDaemon;
use crate::dormant::Entered;
use crate::guest_streams::{OnLoss, Opened};
use crate::l2_tcp_bridge::Ended;
use crate::resumable::new_stream_id;
use crate::routes::Route;
use crate::stack_members::IS_DRAINED;
use crate::workload_groups::GroupMember;

/// How long to wait before accepting again after that failed.
const RETRY_AFTER: Duration = Duration::from_secs(1);

/// How long a stream is looked for after its connection was lost, when the route has other replicas for the client. It is longer than a microVM is stopped to move it.
const RESUME_LIMIT: Duration = Duration::from_secs(5);

/// How much of a stream is held for a side that does not read.
const HELD_BYTES: usize = 64 * 1024;

/// The addresses of this host that its routes and published ports name.
#[derive(Default)]
pub(crate) struct Ingress {
    open: BTreeMap<SocketAddr, OpenAddress>,
    /// Those that could not be listened on, and why.
    failed: BTreeMap<SocketAddr, String>,
    ejections: Arc<Ejections>,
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

    async fn replicas(&self, group: &str) -> Vec<Replica> {
        let members = self.0.endpoints(group).await;
        let peers = self.0.peers.lock().await;
        let weight = |host: Option<HostId>| {
            if host == Some(self.0.identity.host_id) {
                return 8;
            }
            let path = host.and_then(|host| peers.get(&host)).and_then(|peer| self.0.paths.active(&peer.meta));
            match path {
                Some((UnderlayTier::DirectThunderbolt, ..)) => 4,
                Some((UnderlayTier::DirectLan, ..)) => 2,
                Some((UnderlayTier::Wan, ..)) | None => 1,
            }
        };
        let replica = |GroupMember { vm, host, state }| Replica { vm, state, weight: weight(host) };
        members.into_iter().map(replica).collect()
    }

    async fn enter<'a>(&'a self, route: &'a IngressRoute, vm: &'a str) -> Result<Opening<'a>, NotOpened> {
        let entered = self.0.enter_session(vm, route.port).await.map_err(refused)?;
        Ok(Box::pin(self.open(route, vm, entered)))
    }

    async fn await_respawn(&self, vm: &str) -> bool {
        matches!(self.0.await_respawn(vm).await, Ok(true))
    }
}

fn refused(e: FabricError) -> NotOpened {
    // A peer says why it refused in words only.
    if e.to_string().contains(IS_DRAINED) { NotOpened::Drained } else { NotOpened::Failed(e) }
}

impl HostIngress {
    async fn open(&self, route: &IngressRoute, vm: &str, entered: Entered) -> Result<ReplicaStream, NotOpened> {
        let port = route.port;
        let opened = self.0.open_guest_stream(vm, port, new_stream_id()).await.map_err(refused)?;

        let (interrupted, is_interrupted) = watch::channel(false);
        let on_loss = if self.0.groups.members(&route.group).len() > 1 {
            OnLoss { resume_for: RESUME_LIMIT, asks: true, interrupted }
        } else {
            OnLoss { interrupted, ..OnLoss::wait_long() }
        };
        let (accepted, is_accepted) = oneshot::channel();
        let has_no_agent = matches!(opened, Opened::Network(_));
        let (stream, mut served) = duplex(HELD_BYTES);
        let is_lost = Arc::new(AtomicBool::new(false));
        let stream = HostEnd { stream, is_lost: Arc::clone(&is_lost) };
        let (daemon, vm) = (self.0.clone(), vm.to_owned());
        tokio::spawn(async move {
            // Held until the stream ends.
            let _entered = entered;
            if daemon.carry(&mut served, &vm, port, opened, on_loss, Some(accepted)).await == Ended::Lost {
                // Before the end of `served`, which is what the other side sees.
                is_lost.store(true, Ordering::Release);
            }
        });
        if has_no_agent && is_accepted.await.is_err() {
            return Err(NotOpened::Failed(FabricError::Transport("the guest does not take the connection".into())));
        }
        Ok(ReplicaStream { stream: Box::new(stream), interrupted: is_interrupted })
    }
}

/// This side of a stream to a replica, which fails when the replica is lost.
struct HostEnd {
    stream: DuplexStream,
    is_lost: Arc<AtomicBool>,
}

impl AsyncRead for HostEnd {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buffer))?;
        let is_over = buffer.filled().len() == before;
        Poll::Ready(if is_over && self.is_lost.load(Ordering::Acquire) {
            Err(io::Error::new(io::ErrorKind::ConnectionReset, "the replica was lost"))
        } else {
            Ok(())
        })
    }
}

impl AsyncWrite for HostEnd {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl FabricDaemon {
    /// Listen on the addresses that the ingress routes and published ports of this host name, and on no other. Returns those that it cannot listen on, and why, which a later call tries again.
    pub(crate) async fn sync_ingress(&self) -> FabricResult<BTreeMap<SocketAddr, String>> {
        let mut ingress = self.ingress_listeners.lock().await;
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
        let ejections = Arc::clone(&ingress.ejections);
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
            let listener = || {
                let backend = Arc::new(HostIngress(self.clone()));
                Arc::new(IngressListener::new(routes.clone(), backend, Arc::clone(&ejections)))
            };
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
    loop {
        let accepted = tokio::select! {
            () = daemon.shutdown_notify.notified() => return,
            accepted = socket.accept() => accepted,
        };
        match accepted {
            Ok((client, from)) => {
                let listener = Arc::clone(&listener.lock().unwrap_or_else(PoisonError::into_inner));
                tokio::spawn(async move {
                    // The reason a client gets is that its connection ends. A public address sees many that are none.
                    let _ = client.set_nodelay(true);
                    let _ = listener.serve_connection(client, from).await;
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
    use std::future::Future;
    use std::path::Path;
    use std::sync::atomic::AtomicU32;

    use fabric_guest_init::agent::serve_guest_agent_stream;
    use fabric_proxy::ingress::IngressTls;
    use rustls::pki_types::ServerName;
    use rustls::ClientConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixListener, UnixStream};
    use tokio::sync::Semaphore;
    use tokio::task::JoinSet;
    use tokio_rustls::TlsConnector;

    use crate::daemon::tests::{enrolled_pair, track_fake_vm};
    use crate::daemon::{send_daemon_request, DaemonConfig, DaemonControlReq, DaemonControlResp};
    use crate::routes::tests::support::Authority;
    use crate::routes::{Direction, RouteKey, RouteSecret, Secret};
    use crate::stack_members::StackMemberReq;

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

    fn put(name: &str, listeners: BTreeMap<HostId, SocketAddr>, port: u16) -> IngressRoute {
        IngressRoute { name: name.into(), listeners, tls: None, group: "web".into(), port, http: false }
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
    async fn a_route_reaches_whichever_microvm_its_group_has() {
        let tmp = tempfile::tempdir().unwrap();
        let [near, far] = &enrolled_pair(tmp.path()).await;
        let mut cables = Vec::new();
        for (number, host) in (0_u8..).zip([near, far]) {
            let (guest, socket) = (tmp.path().join(format!("guest-{number}.sock")), tmp.path().join(format!("cable-{number}.sock")));
            serve_guest(&guest);
            cables.push(Cable::to_guest(&socket, guest));
            track_fake_vm(host, [number + 1; 16], Some(&format!("web-{number}")), socket).await;
        }
        let server = Server::start().await;
        server.may_answer.add_permits(10);
        let address = free_address();
        let route = IngressRoute {
            http: true,
            ..put("web", BTreeMap::from([(near.identity().host_id, address)]), server.port)
        };
        let request_to_put = DaemonControlReq::ProxyRoutePut { route: Route::Ingress(route), secret: None };
        assert_eq!(control(near, &request_to_put).await, DaemonControlResp::ProxyRouteChanged { unreached: Vec::new() });

        for (member, cable) in ["web-0", "web-1"].into_iter().zip(&cables) {
            // The host with the address hears of it from the other one.
            far.put_workload_groups([("web".to_owned(), [member.to_owned()].into())].into()).await.unwrap();
            until("the host with the address knows the member", async || {
                near.endpoints("web").await.iter().map(|known| known.vm.as_str()).eq([member])
            })
            .await;
            let connections = cable.connections();
            assert!(request(address, "GET").await.unwrap().starts_with("HTTP/1.1 200"));
            assert!(cable.connections() > connections, "{member} got no connection");
        }
    }

    /// A link that can be cut, and be stopped without either side being told.
    struct Cable {
        live: watch::Sender<u32>,
        /// How many connections it ever passed on.
        passed: Arc<AtomicU32>,
        lines: Arc<Mutex<JoinSet<()>>>,
        is_stopped: watch::Sender<bool>,
        accepting: JoinHandle<()>,
    }

    async fn until_stopped(is_stopped: &watch::Sender<bool>) {
        is_stopped.subscribe().wait_for(|is| *is).await.unwrap();
    }

    impl Drop for Cable {
        fn drop(&mut self) {
            self.unplug();
        }
    }

    impl Cable {
        /// Pass on what `accept` returns to what `connect` connects to.
        fn new<S, A, C>(accept: impl Fn() -> A + Send + 'static, connect: impl Fn() -> C + Send + Sync + 'static) -> Self
        where
            S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
            A: Future<Output = S> + Send,
            C: Future<Output = S> + Send + 'static,
        {
            let (live, is_stopped) = (watch::Sender::new(0), watch::Sender::new(false));
            let lines = Arc::new(Mutex::new(JoinSet::new()));
            let (count, stopped, all) = (live.clone(), is_stopped.clone(), Arc::clone(&lines));
            let passed = Arc::new(AtomicU32::new(0));
            let counted = Arc::clone(&passed);
            let accepting = tokio::spawn(async move {
                loop {
                    let mut near = tokio::select! {
                        () = until_stopped(&stopped) => return std::future::pending().await,
                        near = accept() => near,
                    };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let (far, count, stopped) = (connect(), count.clone(), stopped.clone());
                    all.lock().unwrap().spawn(async move {
                        let mut far = far.await;
                        count.send_modify(|live| *live += 1);
                        tokio::select! {
                            () = until_stopped(&stopped) => std::future::pending().await,
                            _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                        }
                        count.send_modify(|live| *live -= 1);
                    });
                }
            });
            Self { live, passed, lines, is_stopped, accepting }
        }

        /// In front of the guest that listens on `guest`.
        fn to_guest(socket: &Path, guest: std::path::PathBuf) -> Self {
            let listener = Arc::new(UnixListener::bind(socket).unwrap());
            let accept = move || {
                let listener = Arc::clone(&listener);
                async move { listener.accept().await.unwrap().0 }
            };
            let connect = move || {
                let guest = guest.clone();
                async move { UnixStream::connect(guest).await.unwrap() }
            };
            Self::new(accept, connect)
        }

        fn connections(&self) -> u32 {
            self.passed.load(Ordering::SeqCst)
        }

        fn is_in_use(&self) -> bool {
            *self.live.borrow() > 0
        }

        /// End every connection. New ones are passed on.
        fn cut(&self) {
            self.lines.lock().unwrap().abort_all();
            self.live.send_replace(0);
        }

        fn unplug(&self) {
            self.accepting.abort();
            self.cut();
        }
    }

    /// A program that answers a request over HTTP when it is let, and counts what it got.
    #[derive(Clone)]
    struct Server {
        port: u16,
        got: watch::Sender<u32>,
        may_answer: Arc<Semaphore>,
    }

    impl Server {
        async fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = Self { port, got: watch::Sender::new(0), may_answer: Arc::new(Semaphore::new(0)) };
            let started = server.clone();
            tokio::spawn(async move {
                loop {
                    let (mut client, _) = listener.accept().await.unwrap();
                    let server = server.clone();
                    tokio::spawn(async move {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            head.push(client.read_u8().await?);
                        }
                        server.got.send_modify(|got| *got += 1);
                        let _let = server.may_answer.acquire().await;
                        client.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await
                    });
                }
            });
            started
        }

        async fn has(&self, count: u32) {
            let mut got = self.got.subscribe();
            let reached = tokio::time::timeout(Duration::from_secs(60), got.wait_for(|got| *got >= count)).await;
            reached.expect("the program gets the request").unwrap();
        }
    }

    /// The whole answer to an empty request of the kind `method` at `address`.
    fn request(address: SocketAddr, method: &'static str) -> JoinHandle<String> {
        tokio::spawn(async move {
            let mut client = TcpStream::connect(address).await.unwrap();
            let head = format!("{method} / HTTP/1.1\r\nhost: web.example\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            client.write_all(head.as_bytes()).await.unwrap();
            let mut answer = String::new();
            let read = tokio::time::timeout(Duration::from_secs(60), client.read_to_string(&mut answer));
            read.await.expect("an answer").unwrap();
            answer
        })
    }

    /// Two replicas on the hosts `on`, each behind a cable, and a route to them through `through`.
    async fn replicas(dir: &Path, on: [&FabricDaemon; 2], through: &FabricDaemon) -> ([Cable; 2], Server, SocketAddr) {
        let server = Server::start().await;
        let mut cables = Vec::new();
        for (number, host) in (0_u8..).zip(on) {
            let (guest, socket) = (dir.join(format!("guest-{number}.sock")), dir.join(format!("cable-{number}.sock")));
            serve_guest(&guest);
            cables.push(Cable::to_guest(&socket, guest));
            track_fake_vm(host, [number + 1; 16], Some(&format!("web-{number}")), socket).await;
        }
        let members = ["web-0", "web-1"].map(str::to_owned).into();
        through.put_workload_groups([("web".to_owned(), members)].into()).await.unwrap();
        let address = free_address();
        let route = IngressRoute {
            http: true,
            ..put("web", BTreeMap::from([(through.identity().host_id, address)]), server.port)
        };
        let request = DaemonControlReq::ProxyRoutePut { route: Route::Ingress(route), secret: None };
        assert_eq!(control(through, &request).await, DaemonControlResp::ProxyRouteChanged { unreached: Vec::new() });
        (cables.try_into().ok().unwrap(), server, address)
    }

    #[tokio::test]
    async fn a_request_that_can_be_repeated_outlasts_its_replica_and_no_other_is_given_twice() {
        for through in [0, 1] {
            for (method, expected, requests) in [("GET", "HTTP/1.1 200", 2), ("POST", "HTTP/1.1 502", 1)] {
                let tmp = tempfile::tempdir().unwrap();
                let pair = enrolled_pair(tmp.path()).await;
                let (cables, server, address) = replicas(tmp.path(), [&pair[0], &pair[0]], &pair[through]).await;
                let answer = request(address, method);
                server.has(1).await;
                let [first, second] = &cables;
                assert_ne!(first.is_in_use(), second.is_in_use());
                if first.is_in_use() { first.unplug() } else { second.unplug() }
                if requests > 1 {
                    server.has(requests).await;
                }
                server.may_answer.add_permits(1);
                let answer = answer.await.unwrap();
                assert!(answer.starts_with(expected), "{method} through host {through}: {answer}");
                assert_eq!(*server.got.borrow(), requests);
            }
        }
    }

    #[tokio::test]
    async fn a_request_goes_on_with_its_replica_after_the_connection_to_it_was_lost() {
        for through in [0, 1] {
            let tmp = tempfile::tempdir().unwrap();
            let pair = enrolled_pair(tmp.path()).await;
            let (cables, server, address) = replicas(tmp.path(), [&pair[0], &pair[0]], &pair[through]).await;
            let answer = request(address, "POST");
            server.has(1).await;
            cables.iter().for_each(Cable::cut);
            server.may_answer.add_permits(1);
            let answer = answer.await.unwrap();
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert_eq!(*server.got.borrow(), 1);
        }
    }

    #[tokio::test]
    async fn a_request_that_can_be_repeated_does_not_wait_for_a_lost_connection_to_come_back() {
        let tmp = tempfile::tempdir().unwrap();
        let pair = enrolled_pair(tmp.path()).await;
        let (cables, server, address) = replicas(tmp.path(), [&pair[0], &pair[0]], &pair[1]).await;
        let answer = request(address, "GET");
        server.has(1).await;
        // The cables take new connections, so the first replica could go on with the request.
        cables.iter().for_each(Cable::cut);
        server.has(2).await;
        server.may_answer.add_permits(2);
        let answer = answer.await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }

    #[tokio::test]
    async fn a_request_outlasts_a_host_that_stops_without_a_word() {
        let tmp = tempfile::tempdir().unwrap();
        let pair = enrolled_pair(tmp.path()).await;
        let [far, near] = &pair;
        let far_address = far.listen_addr();
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let cable_address = listener.local_addr().unwrap().to_string();
        let accept = move || {
            let listener = Arc::clone(&listener);
            async move { listener.accept().await.unwrap().0 }
        };
        let between = Cable::new(accept, move || async move { TcpStream::connect(far_address).await.unwrap() });
        {
            let mut peers = near.peers.lock().await;
            let peer = peers.get_mut(&far.identity().host_id).unwrap();
            peer.connect_addr.clone_from(&cable_address);
            peer.meta.underlays = None;
        }
        let (_cables, server, address) = replicas(tmp.path(), [far, near], near).await;
        near.stack_member(&StackMemberReq::DrainIngress("web-1".into())).await.unwrap();
        let answer = request(address, "GET");
        server.has(1).await;
        near.stack_member(&StackMemberReq::OpenIngress("web-1".into())).await.unwrap();
        between.is_stopped.send_replace(true);
        server.has(2).await;
        server.may_answer.add_permits(2);
        let answer = answer.await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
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
