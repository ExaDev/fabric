//! Clients connect to a route whose microVMs are replicas of each other, some of which refuse, hang, or are lost while they work.
#![allow(clippy::unwrap_used)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use fabric_proxy::ingress::{
    Ejections, IngressBackend, IngressListener, IngressRoute, NotOpened, Opening, Replica, ReplicaStream,
    EJECTED_FOR,
};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EndpointState, HostId};
use fabric_traits::{FabricError, FabricResult};
use http::{header, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::io::{duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{watch, Barrier};
use tokio::task::JoinSet;
use tokio::time::{advance, sleep, timeout, Instant};
use zeroize::Zeroizing;

const PORT: u16 = 80;
/// Enough clients that each of two replicas is the first choice of some, all but surely.
const CLIENTS: u16 = 40;
/// Longer than any client has to wait for a replica that does not answer.
const PATIENCE: Duration = Duration::from_secs(60);
/// How long a replica that sleeps takes to start, which is longer than one that runs may take to accept a stream.
const START: Duration = Duration::from_secs(30);

/// What the program in a replica does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Program {
    Answers,
    Refuses,
    /// Refuses so many streams and answers after that.
    RefusesFirst(usize),
    /// Refuses because it is drained, which the ingress has not heard yet.
    Drained,
    /// The ingress heard that it is drained, and has not heard yet that this is over.
    AnswersThoughDrained,
    /// Never says whether it takes a stream.
    Hangs,
    /// Answers once it has started, which takes [`START`].
    Sleeps,
    /// Fails after [`START`].
    SleepsForGood,
    /// Refuses because its host is gone, until another one has started it, which takes [`START`].
    LostWithItsHost,
    /// Has the connection below its stream cut once it has the request, and comes back neither with an answer nor with an error.
    FallsSilent,
    /// Is lost for good once it has the request.
    Dies,
    /// Is lost in the middle of its answer.
    DiesWhileItAnswers,
}

/// A request that a replica got.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Got {
    vm: String,
    method: Method,
    body: Vec<u8>,
}

#[derive(Default)]
struct Fabric {
    /// The members of the group of the route.
    programs: Mutex<BTreeMap<String, Program>>,
    /// The replica of each stream that was asked for.
    asked: Mutex<Vec<String>>,
    got: Arc<Mutex<Vec<Got>>>,
    /// How many clients waited for a replica to start.
    woken: AtomicUsize,
    /// How many clients waited for a replica that was lost with its host.
    waited: AtomicUsize,
}

impl Fabric {
    fn new(programs: &[(&str, Program)]) -> Arc<Self> {
        let fabric = Self::default();
        for (vm, program) in programs {
            fabric.set(vm, *program);
        }
        Arc::new(fabric)
    }

    /// Take `vm` out of the group.
    fn leaves(&self, vm: &str) {
        self.programs.lock().unwrap().remove(vm);
    }

    fn set(&self, vm: &str, program: Program) {
        self.programs.lock().unwrap().insert(vm.into(), program);
    }

    fn asked(&self, vm: &str) -> usize {
        self.asked.lock().unwrap().iter().filter(|asked| *asked == vm).count()
    }

    fn got(&self) -> Vec<Got> {
        self.got.lock().unwrap().clone()
    }
}

/// A stream whose end is the loss of its replica.
struct Lost(DuplexStream);

impl AsyncRead for Lost {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, buffer))?;
        let is_over = buffer.filled().len() == before;
        Poll::Ready(if is_over { Err(io::ErrorKind::ConnectionReset.into()) } else { Ok(()) })
    }
}

impl AsyncWrite for Lost {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[async_trait]
impl IngressBackend for Fabric {
    async fn private_key(&self, _route: &IngressRoute) -> FabricResult<Zeroizing<Vec<u8>>> {
        Err(FabricError::Denied("no route here has a key".into()))
    }

    async fn replicas(&self, _group: &str) -> Vec<Replica> {
        let replica = |(vm, program): (&String, &Program)| {
            let state = match program {
                Program::Sleeps | Program::SleepsForGood => EndpointState::Dormant,
                Program::AnswersThoughDrained => EndpointState::Draining,
                _ => EndpointState::Active,
            };
            Replica { vm: vm.clone(), state, weight: 1 }
        };
        self.programs.lock().unwrap().iter().map(replica).collect()
    }

    async fn enter<'a>(&'a self, route: &'a IngressRoute, vm: &'a str) -> Result<Opening<'a>, NotOpened> {
        let program = self.programs.lock().unwrap()[vm];
        if matches!(program, Program::Sleeps | Program::SleepsForGood) {
            self.woken.fetch_add(1, Ordering::SeqCst);
            sleep(START).await;
        }
        if program == Program::SleepsForGood {
            return Err(NotOpened::Failed(FabricError::Transport("the guest does not start".into())));
        }
        Ok(Box::pin(self.open(route, vm)))
    }

    async fn await_respawn(&self, vm: &str) -> bool {
        let is_lost = self.programs.lock().unwrap()[vm] == Program::LostWithItsHost;
        if is_lost {
            self.waited.fetch_add(1, Ordering::SeqCst);
            sleep(START).await;
            self.set(vm, Program::Answers);
        }
        is_lost
    }
}

impl Fabric {
    async fn open(&self, route: &IngressRoute, vm: &str) -> Result<ReplicaStream, NotOpened> {
        self.asked.lock().unwrap().push(vm.to_owned());
        let refused = || Err(NotOpened::Failed(FabricError::Transport("connection refused".into())));
        let program = self.programs.lock().unwrap()[vm];
        match program {
            Program::Refuses | Program::LostWithItsHost => return refused(),
            Program::RefusesFirst(count) if self.asked(vm) <= count => return refused(),
            Program::Drained => return Err(NotOpened::Drained),
            Program::Hangs => std::future::pending().await,
            _ => {}
        }
        let (stream, served) = duplex(64 * 1024);
        let (cut, interrupted) = watch::channel(false);
        if route.http {
            tokio::spawn(serve_requests(served, vm.to_owned(), program, cut, Arc::clone(&self.got)));
        } else {
            tokio::spawn(answer_with_name(served, vm.to_owned()));
        }
        Ok(ReplicaStream { stream: Box::new(Lost(stream)), interrupted })
    }
}

/// Answers a client with the name of the replica once it is done sending, and keeps the connection until the client is gone.
async fn answer_with_name(mut client: DuplexStream, vm: String) {
    let mut sent = Vec::new();
    client.read_to_end(&mut sent).await.unwrap();
    client.write_all(vm.as_bytes()).await.unwrap();
}

async fn serve_requests(
    client: DuplexStream,
    vm: String,
    program: Program,
    cut: watch::Sender<bool>,
    got: Arc<Mutex<Vec<Got>>>,
) {
    let died = Arc::new(tokio::sync::Notify::new());
    let service = service_fn(|mut request: Request<Incoming>| {
        let (vm, cut, got, died) = (vm.clone(), cut.clone(), Arc::clone(&got), Arc::clone(&died));
        async move {
            let is_upgrade = request.headers().contains_key(header::UPGRADE);
            let upgraded = hyper::upgrade::on(&mut request);
            let (parts, body) = request.into_parts();
            let body = body.collect().await.unwrap().to_bytes().to_vec();
            got.lock().unwrap().push(Got { vm: vm.clone(), method: parts.method, body });
            match program {
                Program::FallsSilent => {
                    cut.send_replace(true);
                    std::future::pending().await
                }
                Program::Dies => {
                    cut.send_replace(true);
                    died.notify_one();
                    std::future::pending().await
                }
                _ => {}
            }
            let answer = Response::builder();
            if is_upgrade {
                tokio::spawn(async move {
                    let mut client = TokioIo::new(upgraded.await.unwrap());
                    let mut word = [0; 5];
                    client.read_exact(&mut word).await.unwrap();
                    client.write_all(&word).await.unwrap();
                    client.shutdown().await.unwrap();
                });
                let answer = answer.status(StatusCode::SWITCHING_PROTOCOLS);
                let answer = answer.header(header::CONNECTION, "upgrade").header(header::UPGRADE, "echo");
                return answer.body(Full::new(Bytes::new()));
            }
            answer.body(Full::new(Bytes::from(vm)))
        }
    });
    if program == Program::DiesWhileItAnswers {
        return die_while_answering(client, vm, &got).await;
    }
    let http = auto::Builder::new(TokioExecutor::new());
    tokio::select! {
        _ = http.serve_connection_with_upgrades(TokioIo::new(client), service) => {}
        () = died.notified() => {}
    }
}

async fn die_while_answering(mut client: DuplexStream, vm: String, got: &Mutex<Vec<Got>>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    got.lock().unwrap().push(Got { vm, method: Method::GET, body: Vec::new() });
    // Without a length, only the kind of end tells a whole answer from one that broke off.
    client.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nhalf").await.unwrap();
}

fn route(http: bool) -> IngressRoute {
    IngressRoute {
        name: "web".into(),
        listeners: BTreeMap::from([(HostId([1; 32]), "192.0.2.1:443".parse().unwrap())]),
        tls: None,
        group: "web".into(),
        port: PORT,
        http,
    }
}

thread_local! {
    /// When the test of this thread began. The paused time of one test says nothing about that of another.
    static BEGAN: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Ejections that end as the paused time of the test goes on.
fn none_lost() -> Arc<Ejections> {
    BEGAN.set(Some(Instant::now()));
    Arc::new(Ejections::with_clock(|| {
        BootTime::from_millis(BEGAN.get().unwrap().elapsed().as_millis().try_into().unwrap())
    }))
}

fn listen(route: IngressRoute, fabric: &Arc<Fabric>, ejections: &Arc<Ejections>) -> Arc<IngressListener> {
    let backend = Arc::clone(fabric) as Arc<dyn IngressBackend>;
    Arc::new(IngressListener::new(vec![route], backend, Arc::clone(ejections)))
}

fn connect(listener: &Arc<IngressListener>, port: u16) -> DuplexStream {
    let (client, host) = duplex(64 * 1024);
    let listener = Arc::clone(listener);
    tokio::spawn(async move {
        // The client sees how its connection ends.
        let _ = listener.serve_connection(host, SocketAddr::from(([192, 0, 2, 9], port))).await;
    });
    client
}

/// The name of the replica that answers the client at `port`, which is empty when none does.
async fn who_answers(listener: &Arc<IngressListener>, port: u16) -> String {
    let mut client = connect(listener, port);
    client.shutdown().await.unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    answer
}

fn request(method: Method, body: &[u8]) -> Request<Full<Bytes>> {
    let request = Request::builder().method(method).uri("/").header(header::HOST, "web.example");
    request.body(Full::new(Bytes::copy_from_slice(body))).unwrap()
}

/// The status and body of the answer to `request`.
async fn ask(
    listener: &Arc<IngressListener>,
    request: Request<Full<Bytes>>,
) -> (StatusCode, Result<Vec<u8>, hyper::Error>) {
    let (mut sender, connection) = http1::handshake(TokioIo::new(connect(listener, 1))).await.unwrap();
    tokio::spawn(connection);
    let answer = sender.send_request(request).await.unwrap();
    let status = answer.status();
    (status, answer.into_body().collect().await.map(|all| all.to_bytes().to_vec()))
}

/// A route over two replicas, one of which runs `program`: the one that the client of [`ask`] is given first.
async fn first_runs(program: Program) -> (Arc<Fabric>, Arc<IngressListener>, &'static str, &'static str) {
    let fabric = Fabric::new(&[("a", Program::Answers), ("b", Program::Answers)]);
    let listener = listen(route(true), &fabric, &none_lost());
    let (_, answer) = ask(&listener, request(Method::GET, b"")).await;
    let (first, second) = if answer.unwrap() == b"a" { ("a", "b") } else { ("b", "a") };
    fabric.set(first, program);
    fabric.got.lock().unwrap().clear();
    fabric.asked.lock().unwrap().clear();
    (fabric, listener, first, second)
}

#[tokio::test(start_paused = true)]
async fn a_replica_that_refuses_is_left_out_and_later_tried_by_one_client() {
    let fabric = Fabric::new(&[("a", Program::Refuses), ("b", Program::Answers)]);
    let listener = listen(route(false), &fabric, &none_lost());
    for expected in 1..=2 {
        for client in 0..CLIENTS {
            assert_eq!(who_answers(&listener, client).await, "b");
        }
        assert_eq!(fabric.asked("a"), expected, "one client in each period finds out");
        advance(EJECTED_FOR).await;
    }

    fabric.set("a", Program::Answers);
    let mut answers = BTreeSet::new();
    for client in 0..CLIENTS {
        answers.insert(who_answers(&listener, client).await);
    }
    assert_eq!(answers, BTreeSet::from(["a".to_owned(), "b".to_owned()]));
}

#[tokio::test(start_paused = true)]
async fn a_replica_that_does_not_say_whether_it_takes_a_stream_is_left_out() {
    let fabric = Fabric::new(&[("a", Program::Hangs), ("b", Program::Answers)]);
    let ejections = none_lost();
    let listener = listen(route(false), &fabric, &ejections);
    for client in 0..CLIENTS {
        assert_eq!(timeout(PATIENCE, who_answers(&listener, client)).await.unwrap(), "b");
        if fabric.asked("a") > 0 {
            assert!(ejections.contains("a", PORT));
            return;
        }
    }
    panic!("no client was given to the replica");
}

#[tokio::test(start_paused = true)]
async fn a_replica_that_sleeps_starts_only_for_a_client_that_no_other_takes() {
    let fabric = Fabric::new(&[("a", Program::Sleeps), ("b", Program::Answers)]);
    let listener = listen(route(false), &fabric, &none_lost());
    for client in 0..CLIENTS {
        assert_eq!(who_answers(&listener, client).await, "b");
    }
    assert_eq!(fabric.woken.load(Ordering::SeqCst), 0);
    fabric.set("b", Program::Refuses);
    assert_eq!(who_answers(&listener, 0).await, "a");
    assert_eq!(fabric.woken.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_client_does_not_start_a_replica_again_that_did_not_start() {
    let fabric = Fabric::new(&[("a", Program::SleepsForGood)]);
    let listener = listen(route(false), &fabric, &none_lost());
    assert_eq!(who_answers(&listener, 0).await, "");
    assert_eq!(fabric.woken.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn only_one_of_many_clients_at_once_waits_for_a_replica_that_was_left_out() {
    let fabric = Fabric::new(&[("a", Program::Refuses), ("b", Program::Answers)]);
    let ejections = none_lost();
    let listener = listen(route(false), &fabric, &ejections);
    for client in 0..CLIENTS {
        assert_eq!(who_answers(&listener, client).await, "b");
    }
    fabric.set("a", Program::Hangs);
    advance(EJECTED_FOR).await;
    assert!(!ejections.contains("a", PORT));

    let before = fabric.asked("a");
    let mut clients = JoinSet::new();
    for client in 0..CLIENTS {
        let listener = Arc::clone(&listener);
        clients.spawn(async move { who_answers(&listener, client).await });
    }
    while let Some(answer) = clients.join_next().await {
        assert_eq!(answer.unwrap(), "b");
    }
    assert_eq!(fabric.asked("a"), before + 1);
}

#[tokio::test(start_paused = true)]
async fn a_drained_replica_gets_no_client_and_is_back_at_once() {
    let fabric = Fabric::new(&[("a", Program::Drained), ("b", Program::Answers)]);
    let ejections = none_lost();
    let listener = listen(route(false), &fabric, &ejections);
    for client in 0..CLIENTS {
        assert_eq!(who_answers(&listener, client).await, "b");
    }
    assert!(fabric.asked("a") > 1 && !ejections.contains("a", PORT));

    fabric.set("a", Program::Answers);
    fabric.set("b", Program::Drained);
    assert_eq!(who_answers(&listener, 0).await, "a");
    fabric.set("a", Program::Drained);
    let before = fabric.asked("a");
    assert_eq!(who_answers(&listener, 0).await, "");
    assert_eq!(fabric.asked("a"), before + 1, "a drain is no reason to wait");
}

#[tokio::test(start_paused = true)]
async fn a_route_follows_the_members_of_its_group() {
    let fabric = Fabric::new(&[("a", Program::Answers)]);
    let listener = listen(route(false), &fabric, &none_lost());
    let all_answers = async || {
        let mut answers = BTreeSet::new();
        for client in 0..CLIENTS {
            answers.insert(who_answers(&listener, client).await);
        }
        answers.into_iter().collect::<Vec<_>>()
    };
    assert_eq!(all_answers().await, ["a"]);
    fabric.set("b", Program::Answers);
    assert_eq!(all_answers().await, ["a", "b"]);
    fabric.leaves("a");
    assert_eq!(all_answers().await, ["b"]);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_waits_gets_a_replica_that_joins_meanwhile() {
    let fabric = Fabric::new(&[("a", Program::Refuses)]);
    let listener = listen(route(false), &fabric, &none_lost());
    let client = tokio::spawn(async move { who_answers(&listener, 0).await });
    while fabric.asked("a") == 0 {
        tokio::task::yield_now().await;
    }
    fabric.set("b", Program::Answers);
    assert_eq!(client.await.unwrap(), "b");
}

#[tokio::test(start_paused = true)]
async fn a_replica_that_is_known_to_be_drained_is_asked_only_if_no_other_takes_the_client() {
    let fabric = Fabric::new(&[("a", Program::AnswersThoughDrained), ("b", Program::Answers)]);
    let listener = listen(route(false), &fabric, &none_lost());
    for client in 0..CLIENTS {
        assert_eq!(who_answers(&listener, client).await, "b");
    }
    fabric.set("b", Program::Sleeps);
    assert_eq!(who_answers(&listener, 0).await, "b", "one that has to start goes before one that is to stop");
    assert_eq!(fabric.asked("a"), 0);

    fabric.set("b", Program::Drained);
    assert_eq!(who_answers(&listener, 0).await, "a");
}

#[tokio::test(start_paused = true)]
async fn clients_of_all_hosts_start_the_same_one_of_the_replicas_that_sleep() {
    let fabric = Fabric::new(&[("a", Program::Sleeps), ("b", Program::Sleeps), ("c", Program::Sleeps)]);
    let ejections = none_lost();
    let hosts = [listen(route(false), &fabric, &ejections), listen(route(false), &fabric, &Arc::default())];
    let mut clients = JoinSet::new();
    for client in 0..CLIENTS {
        let listener = Arc::clone(&hosts[usize::from(client) % hosts.len()]);
        clients.spawn(async move { who_answers(&listener, client).await });
    }
    let answers: BTreeSet<String> = clients.join_all().await.into_iter().collect();
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_ne!(answers.first().unwrap(), "");
}

#[tokio::test(start_paused = true)]
async fn a_client_waits_for_the_only_replica_to_start() {
    let fabric = Fabric::new(&[("a", Program::RefusesFirst(5))]);
    let listener = listen(route(false), &fabric, &none_lost());
    assert_eq!(who_answers(&listener, 1).await, "a");
    assert_eq!(fabric.asked("a"), 6);

    fabric.set("a", Program::Refuses);
    assert_eq!(who_answers(&listener, 1).await, "", "it does not wait forever");
}

#[tokio::test(start_paused = true)]
async fn a_client_waits_for_a_replica_that_starts_on_another_host_if_no_other_takes_it() {
    let fabric = Fabric::new(&[("a", Program::LostWithItsHost), ("b", Program::Answers)]);
    let listener = listen(route(false), &fabric, &none_lost());
    for client in 0..CLIENTS {
        assert_eq!(who_answers(&listener, client).await, "b");
    }
    assert_eq!(fabric.waited.load(Ordering::SeqCst), 0);

    fabric.set("b", Program::Refuses);
    assert_eq!(who_answers(&listener, 0).await, "a");
    assert_eq!(fabric.waited.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn what_is_known_of_a_replica_outlasts_a_change_of_its_route() {
    let fabric = Fabric::new(&[("a", Program::Refuses), ("b", Program::Answers)]);
    let ejections = none_lost();
    for _ in 0..2 {
        let listener = listen(route(false), &fabric, &ejections);
        for client in 0..CLIENTS {
            assert_eq!(who_answers(&listener, client).await, "b");
        }
    }
    assert_eq!(fabric.asked("a"), 1);
}

#[tokio::test(start_paused = true)]
async fn an_idempotent_request_goes_to_another_replica_when_the_first_is_lost() {
    for program in [Program::FallsSilent, Program::Dies] {
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            let (fabric, listener, first, second) = first_runs(program).await;
            let (status, answer) = ask(&listener, request(method.clone(), b"")).await;
            assert_eq!(status, StatusCode::OK, "{program:?} {method}");
            if method != Method::HEAD {
                assert_eq!(answer.unwrap(), second.as_bytes());
            }
            let got = |vm: &str| Got { vm: vm.into(), method: method.clone(), body: Vec::new() };
            assert_eq!(fabric.got(), [got(first), got(second)]);
            // The next request does not go to the replica that was lost.
            let (status, _) = ask(&listener, request(method.clone(), b"")).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(fabric.asked(first), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn many_clients_lose_no_request_with_a_replica_and_repeat_one_each_at_most() {
    const REQUESTS: usize = 16;
    for program in [Program::Dies, Program::Drained] {
        let fabric = Fabric::new(&[("a", Program::Answers), ("b", Program::Answers), ("c", Program::Answers)]);
        let listener = listen(route(true), &fabric, &none_lost());
        let halfway = Arc::new(Barrier::new(usize::from(CLIENTS) + 1));
        let mut clients = JoinSet::new();
        for port in 0..CLIENTS {
            let (client, halfway) = (connect(&listener, port), Arc::clone(&halfway));
            clients.spawn(async move {
                let (mut sender, connection) = http1::handshake(TokioIo::new(client)).await.unwrap();
                tokio::spawn(connection);
                for number in 0..REQUESTS {
                    if number == REQUESTS / 2 {
                        halfway.wait().await;
                        halfway.wait().await;
                    }
                    sender.ready().await.unwrap();
                    let answer = sender.send_request(request(Method::GET, b"")).await.unwrap();
                    assert_eq!(answer.status(), StatusCode::OK, "request {number} of {port}, {program:?}");
                    answer.into_body().collect().await.unwrap();
                }
            });
        }
        halfway.wait().await;
        let before = fabric.got().len();
        fabric.set("a", program);
        // Every client has a request on its way at once.
        halfway.wait().await;
        while let Some(client) = clients.join_next().await {
            client.unwrap();
        }

        let repeated = fabric.got().len() - usize::from(CLIENTS) * REQUESTS;
        let lost = fabric.got()[before..].iter().filter(|got| got.vm == "a").count();
        assert_eq!(repeated, lost, "only what the replica had goes to another");
        if program == Program::Drained {
            assert_eq!(lost, 0);
        } else {
            assert!((1..=usize::from(CLIENTS)).contains(&lost), "{lost}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn any_other_request_is_given_to_one_replica_only() {
    let (fabric, listener, first, _) = first_runs(Program::Dies).await;
    let (status, _) = ask(&listener, request(Method::POST, b"order")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(fabric.got(), [Got { vm: first.into(), method: Method::POST, body: b"order".to_vec() }]);

    // No replica had it yet when it was refused, so another one can have it.
    let (fabric, listener, _, second) = first_runs(Program::Refuses).await;
    let (status, answer) = ask(&listener, request(Method::POST, b"order")).await;
    assert_eq!((status, answer.unwrap()), (StatusCode::OK, second.as_bytes().to_vec()));
    assert_eq!(fabric.got().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_request_with_an_idempotency_key_is_sent_again_with_its_body() {
    let with_key = |body: &[u8]| {
        let mut request = request(Method::POST, body);
        request.headers_mut().insert("idempotency-key", "order-1".parse().unwrap());
        request
    };
    let (fabric, listener, first, second) = first_runs(Program::Dies).await;
    let (status, answer) = ask(&listener, with_key(b"order")).await;
    assert_eq!((status, answer.unwrap()), (StatusCode::OK, second.as_bytes().to_vec()));
    let got = |vm: &str| Got { vm: vm.into(), method: Method::POST, body: b"order".to_vec() };
    assert_eq!(fabric.got(), [got(first), got(second)]);

    // One that is too large to keep is passed on once.
    let (fabric, listener, ..) = first_runs(Program::Dies).await;
    let large = vec![7; (1 << 20) + 1];
    let (status, _) = ask(&listener, with_key(&large)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(fabric.got().iter().map(|got| got.body.len()).collect::<Vec<_>>(), [large.len()]);
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_breaks_off_is_not_taken_for_a_whole_one() {
    let (fabric, listener, ..) = first_runs(Program::DiesWhileItAnswers).await;
    let (status, answer) = ask(&listener, request(Method::GET, b"")).await;
    assert_eq!(status, StatusCode::OK);
    answer.unwrap_err();
    assert_eq!(fabric.got().len(), 1, "the client has part of the answer of the first");
}

#[tokio::test(start_paused = true)]
async fn a_client_that_stays_connected_leaves_a_drained_replica() {
    let (fabric, listener, first, second) = first_runs(Program::Answers).await;
    let (mut sender, connection) = http1::handshake(TokioIo::new(connect(&listener, 1))).await.unwrap();
    tokio::spawn(connection);
    for (program, expected) in [(Program::Answers, first), (Program::Drained, second), (Program::Answers, first)] {
        fabric.set(first, program);
        sender.ready().await.unwrap();
        let answer = sender.send_request(request(Method::POST, b"")).await.unwrap();
        assert_eq!(answer.into_body().collect().await.unwrap().to_bytes(), expected.as_bytes());
    }
}

#[tokio::test]
async fn a_replica_gets_requests_in_the_version_of_the_client() {
    let (_, listener, first, _) = first_runs(Program::Answers).await;
    let stream = TokioIo::new(connect(&listener, 1));
    let (mut sender, connection) = http2::handshake(TokioExecutor::new(), stream).await.unwrap();
    tokio::spawn(connection);
    let request = Request::get("http://web.example/").body(Full::new(Bytes::new())).unwrap();
    let answer = sender.send_request(request).await.unwrap();
    assert_eq!(answer.version(), Version::HTTP_2);
    assert_eq!(answer.into_body().collect().await.unwrap().to_bytes(), first.as_bytes());
}

#[tokio::test]
async fn a_client_can_change_to_another_protocol() {
    let (_, listener, ..) = first_runs(Program::Answers).await;
    let (mut sender, connection) = http1::handshake(TokioIo::new(connect(&listener, 1))).await.unwrap();
    tokio::spawn(connection.with_upgrades());
    let mut request = request(Method::GET, b"");
    request.headers_mut().insert(header::CONNECTION, "upgrade".parse().unwrap());
    request.headers_mut().insert(header::UPGRADE, "echo".parse().unwrap());
    let mut answer = sender.send_request(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut stream = TokioIo::new(hyper::upgrade::on(&mut answer).await.unwrap());
    stream.write_all(b"hello").await.unwrap();
    let mut word = String::new();
    stream.read_to_string(&mut word).await.unwrap();
    assert_eq!(word, "hello");
}
