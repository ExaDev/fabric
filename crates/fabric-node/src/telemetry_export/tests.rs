//! Daemons whose collector is an OTLP receiver behind a real TLS server.

use super::*;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fabric_otel::OtelRingStore;
use fabric_otel::decode::SenderStamp;
use fabric_otel::receiver::OtlpReceiver;
use fabric_proxy::egress::{EgressRoute, Injection};
use fabric_schema::otel::OtelSignalKind;
use ruzstd::decoding::StreamingDecoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::daemon::tests::{enrolled_pair, track_fake_vm};
use crate::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, hex_encode, send_daemon_request,
};
use crate::routes::tests::support::Authority;
use crate::routes::tests::{CREDENTIAL, ask_as, files_below, server};
use crate::routes::{Route, RouteSecret, Secret};

const ROUTE: &str = "forge";

/// What a request has in it that the collector does not accept.
const POISON: &str = "poison";

struct TestCollector {
    port: u16,
    store: OtelRingStore,
    /// The heads of the requests.
    requests: Arc<Mutex<Vec<String>>>,
    is_down: Arc<AtomicBool>,
    /// Whether it knows no Zstandard, which it says with the status that a request with an error in it gets.
    is_old: Arc<AtomicBool>,
}

impl TestCollector {
    async fn start(authority: &Authority, dir: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = (*server::server_config(authority, "localhost")).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = TlsAcceptor::from(Arc::new(config));
        let collector = Self {
            port: listener.local_addr().unwrap().port(),
            store: OtelRingStore::open(dir, 64).unwrap(),
            requests: Arc::default(),
            is_down: Arc::default(),
            is_old: Arc::default(),
        };
        let receiver = OtlpReceiver::new(collector.store.clone(), SenderStamp::default());
        let requests = Arc::clone(&collector.requests);
        let (is_down, is_old) = (Arc::clone(&collector.is_down), Arc::clone(&collector.is_old));
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(stream) = tls.accept(stream).await else { continue };
                answer(stream, &receiver, &requests, &is_down, &is_old).await;
            }
        });
        collector
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    async fn events(&self) -> Vec<String> {
        let entries = self.store.decode_entries(None).await.unwrap();
        entries.into_iter().map(|entry| entry.event).collect()
    }
}

/// Answer one request, as the receiver does unless the collector is down or the request has [`POISON`] in it. A connection that ends before it had one is a client that went away.
async fn answer(
    mut stream: TlsStream<TcpStream>,
    receiver: &OtlpReceiver,
    requests: &Mutex<Vec<String>>,
    is_down: &AtomicBool,
    is_old: &AtomicBool,
) {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        let Ok(byte) = stream.read_u8().await else { return };
        head.push(char::from(byte));
    }
    let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).unwrap();
    let mut body = vec![0; length.parse().unwrap()];
    if stream.read_exact(&mut body).await.is_err() {
        return;
    }
    requests.lock().unwrap().push(head.clone());

    let mut plain = Vec::new();
    std::io::Read::read_to_end(&mut StreamingDecoder::new(body.as_slice()).unwrap(), &mut plain).unwrap();
    let is_poisoned = plain.windows(POISON.len()).any(|part| part == POISON.as_bytes());
    let status = match (is_down.load(Ordering::SeqCst), is_poisoned || is_old.load(Ordering::SeqCst)) {
        (true, _) => Some("503 Service Unavailable"),
        (false, true) => Some("400 Bad Request"),
        (false, false) => None,
    };
    let mut answer = Vec::new();
    if let Some(status) = status {
        answer.extend(format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n").bytes());
    } else {
        let (mut client, served) = tokio::io::duplex(plain.len() + head.len() + 1024);
        let receiver = receiver.clone();
        tokio::spawn(async move { drop(receiver.serve_connection(served).await) });
        // The receiver is for guests, which send gzip or nothing.
        let head = head
            .replace("content-encoding: zstd\r\n", "")
            .replace(&format!("content-length: {length}\r\n"), &format!("content-length: {}\r\n", plain.len()))
            .replace("\r\n\r\n", "\r\nconnection: close\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(&plain).await.unwrap();
        client.read_to_end(&mut answer).await.unwrap();
    }
    drop(stream.write_all(&answer).await);
    drop(stream.shutdown().await);
}

fn put(port: u16, gateway: &FabricDaemon, holders: &[&FabricDaemon]) -> DaemonControlReq {
    let route = EgressRoute {
        name: ROUTE.into(),
        server: format!("localhost:{port}"),
        base_path: String::new(),
        injection: Injection::Bearer,
        vms: BTreeSet::new(),
        gateways: BTreeSet::from([gateway.identity().host_id]),
        agent: None,
    };
    let secret = RouteSecret {
        value: Secret(CREDENTIAL.into()),
        threshold: holders.len().try_into().unwrap(),
        holders: holders.iter().map(|daemon| daemon.identity().host_id).collect(),
    };
    DaemonControlReq::ProxyRoutePut { route: Route::Egress(route), secret: Some(secret) }
}

async fn control(daemon: &FabricDaemon, request: &DaemonControlReq) -> DaemonControlResp {
    send_daemon_request(daemon.socket_path(), request).await.unwrap()
}

async fn export_to(daemon: &FabricDaemon, link: Link) -> DaemonControlResp {
    export_with_reserve(daemon, link, 0).await
}

async fn export_with_reserve(daemon: &FabricDaemon, link: Link, quota_reserve_bytes: u64) -> DaemonControlResp {
    let request = DaemonControlReq::ExportTelemetry { route: Some(ROUTE.into()), link, quota_reserve_bytes };
    control(daemon, &request).await
}

fn report_quota(daemon: &FabricDaemon, remaining_quota_bytes: u64) {
    let quota = UplinkQuota { shared_domain_id: "example-uplink".into(), remaining_quota_bytes };
    daemon.report_uplink_quota(quota);
}

async fn status(daemon: &FabricDaemon) -> ExportStatus {
    daemon.telemetry_export_status().await.unwrap().expect("the daemon has a collector")
}

/// Records of all signals that wait, and that the collector will never get.
async fn waiting_and_missed(daemon: &FabricDaemon) -> (u64, u64) {
    let progress = status(daemon).await.progress;
    let sum = |field: fn(&ExportProgress) -> u64| progress.iter().map(field).sum();
    (sum(|progress| progress.waiting), sum(|progress| progress.missed))
}

async fn record(daemon: &FabricDaemon, signal: OtelSignalKind, event: &str) {
    daemon
        .telemetry()
        .record_structured(signal, Some([7; 16]), None, "node", event, false, BTreeMap::new())
        .await
        .unwrap();
}

async fn start_in(dir: &Path, socket: &str, authority: &Authority) -> FabricDaemon {
    let daemon = FabricDaemon::start(DaemonConfig {
        state_dir: dir.join("node"),
        node_name: "example-host".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        socket_path: dir.join(socket),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();
    daemon.egress_roots.set(authority.roots()).unwrap();
    daemon
}

fn reached_all() -> DaemonControlResp {
    DaemonControlResp::ProxyRouteChanged { unreached: Vec::new() }
}

#[tokio::test]
async fn the_records_of_a_host_reach_the_collector_with_a_credential_that_no_guest_has() {
    let tmp = tempfile::tempdir().unwrap();
    let hosts = tmp.path().join("hosts");
    std::fs::create_dir(&hosts).unwrap();
    let [gateway, holder] = &enrolled_pair(&hosts).await;
    let authority = Authority::new();
    let collector = TestCollector::start(&authority, &tmp.path().join("collector")).await;
    gateway.egress_roots.set(authority.roots()).unwrap();
    let signals = [
        OtelSignalKind::Traces,
        OtelSignalKind::Metrics,
        OtelSignalKind::Logs,
        OtelSignalKind::Profiles,
    ];
    for signal in signals {
        record(gateway, signal, &format!("{signal:?}")).await;
    }

    let refused = export_to(gateway, Link::Unmetered).await;
    assert!(matches!(refused, DaemonControlResp::Error { .. }), "a route that is not there: {refused:?}");
    assert_eq!(control(gateway, &put(collector.port, gateway, &[gateway, holder])).await, reached_all());
    assert_eq!(export_to(gateway, Link::Unmetered).await, DaemonControlResp::Ack);
    gateway.export_telemetry_once().await;

    assert_eq!(collector.events().await, signals.map(|signal| format!("{signal:?}")));
    for entry in collector.store.decode_entries(None).await.unwrap() {
        assert_eq!(entry.component, "node");
        assert_eq!(entry.attributes["host.id"], hex_encode(&gateway.identity().host_id.0));
    }
    let bearer = format!("authorization: Bearer {CREDENTIAL}\r\n");
    let requests = collector.requests();
    assert!(requests.iter().all(|request| request.contains("content-encoding: zstd\r\n")), "{requests:#?}");
    assert_eq!(requests.len(), signals.len(), "{requests:#?}");
    assert!(requests.iter().all(|request| request.contains(&bearer)), "{requests:#?}");
    assert_eq!(status(gateway).await.outcome, Some(Outcome::Exported));
    assert_eq!(waiting_and_missed(gateway).await, (0, 0));

    let vm = track_fake_vm(gateway, [1; 16], Some("builder"), tmp.path().join("no-guest.sock")).await;
    let answer = ask_as(gateway, &vm).await;
    assert!(answer.starts_with("HTTP/1.1 403"), "a guest used the route of the host: {answer}");
    let has_credential =
        |file: &Vec<u8>| file.windows(CREDENTIAL.len()).any(|part| part == CREDENTIAL.as_bytes());
    assert!(!files_below(&hosts).iter().any(has_credential), "a host has the credential on its disk");

    let end = DaemonControlReq::ExportTelemetry { route: None, link: Link::Detect, quota_reserve_bytes: 0 };
    assert_eq!(control(gateway, &end).await, DaemonControlResp::Ack);
    record(gateway, OtelSignalKind::Logs, "after the end").await;
    gateway.export_telemetry_once().await;
    assert_eq!(collector.requests().len(), signals.len());
    let shown = control(gateway, &DaemonControlReq::TelemetryExport).await;
    assert_eq!(shown, DaemonControlResp::TelemetryExport(None));
}

#[tokio::test]
async fn nothing_is_sent_over_a_metered_link_and_all_of_it_once_the_link_is_free() {
    let tmp = tempfile::tempdir().unwrap();
    let authority = Authority::new();
    let collector = TestCollector::start(&authority, &tmp.path().join("collector")).await;
    let daemon = start_in(tmp.path(), "node.sock", &authority).await;
    assert_eq!(control(&daemon, &put(collector.port, &daemon, &[&daemon])).await, reached_all());

    assert_eq!(export_to(&daemon, Link::Metered).await, DaemonControlResp::Ack);
    for event in ["first", "second", "third"] {
        record(&daemon, OtelSignalKind::Logs, event).await;
        daemon.export_telemetry_once().await;
    }
    assert_eq!(status(&daemon).await.outcome, Some(Outcome::Held(Hold::Metered)));
    assert_eq!(waiting_and_missed(&daemon).await, (3, 0));
    assert_eq!(collector.requests(), Vec::<String>::new());

    assert_eq!(export_to(&daemon, Link::Unmetered).await, DaemonControlResp::Ack);
    daemon.export_telemetry_once().await;
    assert_eq!(collector.events().await, ["first", "second", "third"]);
    assert_eq!(waiting_and_missed(&daemon).await, (0, 0));
}

#[tokio::test]
async fn the_quota_of_the_uplink_slows_the_export_and_then_stops_it() {
    /// Records that are too large for two of them to go in one request.
    const LARGE: usize = 600 * 1024;
    const RESERVE: u64 = 1 << 20;
    let tmp = tempfile::tempdir().unwrap();
    let authority = Authority::new();
    let collector = TestCollector::start(&authority, &tmp.path().join("collector")).await;
    let daemon = start_in(tmp.path(), "node.sock", &authority).await;
    assert_eq!(control(&daemon, &put(collector.port, &daemon, &[&daemon])).await, reached_all());
    for event in ["a", "b", "c", "d"] {
        record(&daemon, OtelSignalKind::Logs, &event.repeat(LARGE)).await;
    }
    assert_eq!(export_with_reserve(&daemon, Link::Unmetered, RESERVE).await, DaemonControlResp::Ack);
    // The only rounds from here on are those of this test.
    daemon.shutdown_notify.stop();
    daemon.export_telemetry_once().await;
    assert_eq!(status(&daemon).await.outcome, Some(Outcome::Held(Hold::QuotaUnknown)));

    report_quota(&daemon, RESERVE + 1);
    for sent in 1..=2 {
        daemon.export_telemetry_once().await;
        assert_eq!(status(&daemon).await.outcome, Some(Outcome::Slowed));
        assert_eq!(collector.requests().len(), sent, "one request in each round");
    }
    report_quota(&daemon, RESERVE);
    daemon.export_telemetry_once().await;
    let held = status(&daemon).await;
    assert_eq!(held.outcome, Some(Outcome::Held(Hold::QuotaReserved)));
    assert_eq!(held.quota.unwrap().remaining_quota_bytes, RESERVE);
    assert_eq!((collector.requests().len(), waiting_and_missed(&daemon).await), (2, (2, 0)));

    report_quota(&daemon, u64::MAX);
    daemon.export_telemetry_once().await;
    assert_eq!(status(&daemon).await.outcome, Some(Outcome::Exported));
    assert_eq!((collector.requests().len(), waiting_and_missed(&daemon).await), (4, (0, 0)));
}

#[test]
fn a_report_about_the_quota_holds_for_as_long_as_its_metric_says() {
    let export = TelemetryExport::default();
    let received = BootTime::now();
    assert_eq!(export.quota(received, 0), Quota::None);
    assert_eq!(export.quota(received, 1), Quota::Unknown, "a reserve is of a quota that nobody reported");
    let report = UplinkQuota { shared_domain_id: "example-uplink".into(), remaining_quota_bytes: 7 };
    *export.quota.lock().unwrap() = Some((report, received));
    assert_eq!(export.quota(received, 0), Quota::Remaining(7));
    assert_eq!(export.quota(class::quota_expires_at(received), 0), Quota::Unknown);
}

#[tokio::test]
async fn a_collector_that_takes_no_request_at_all_costs_no_record() {
    let tmp = tempfile::tempdir().unwrap();
    let authority = Authority::new();
    let collector = TestCollector::start(&authority, &tmp.path().join("collector")).await;
    let daemon = start_in(tmp.path(), "node.sock", &authority).await;
    assert_eq!(control(&daemon, &put(collector.port, &daemon, &[&daemon])).await, reached_all());
    collector.is_old.store(true, Ordering::SeqCst);
    for event in ["a", "b", "c"] {
        record(&daemon, OtelSignalKind::Logs, event).await;
    }
    assert_eq!(export_to(&daemon, Link::Unmetered).await, DaemonControlResp::Ack);
    daemon.export_telemetry_once().await;
    let outcome = status(&daemon).await.outcome;
    assert!(matches!(&outcome, Some(Outcome::Failed(why)) if why.contains("without records")), "{outcome:?}");
    assert_eq!(waiting_and_missed(&daemon).await, (3, 0));
}

#[tokio::test]
async fn what_a_collector_did_not_take_reaches_it_after_a_restart_and_once() {
    let tmp = tempfile::tempdir().unwrap();
    let authority = Authority::new();
    let collector = TestCollector::start(&authority, &tmp.path().join("collector")).await;
    let daemon = start_in(tmp.path(), "before.sock", &authority).await;
    assert_eq!(control(&daemon, &put(collector.port, &daemon, &[&daemon])).await, reached_all());
    assert_eq!(export_to(&daemon, Link::Unmetered).await, DaemonControlResp::Ack);
    record(&daemon, OtelSignalKind::Logs, "taken").await;
    daemon.export_telemetry_once().await;

    collector.is_down.store(true, Ordering::SeqCst);
    record(&daemon, OtelSignalKind::Logs, "not taken").await;
    daemon.export_telemetry_once().await;
    let outcome = status(&daemon).await.outcome;
    assert!(matches!(&outcome, Some(Outcome::Failed(why)) if why.contains("503")), "{outcome:?}");
    assert_eq!(waiting_and_missed(&daemon).await, (1, 0));
    daemon.shutdown();
    daemon.wait_shutdown().await;

    collector.is_down.store(false, Ordering::SeqCst);
    let daemon = start_in(tmp.path(), "after.sock", &authority).await;
    daemon.export_telemetry_once().await;
    assert_eq!(collector.events().await, ["taken", "not taken"]);
    // Naming the same collector again sends nothing twice.
    assert_eq!(export_to(&daemon, Link::Unmetered).await, DaemonControlResp::Ack);
    daemon.export_telemetry_once().await;
    assert_eq!(collector.events().await, ["taken", "not taken"]);
}

#[tokio::test]
async fn a_record_that_a_collector_refuses_does_not_hold_up_the_others() {
    let tmp = tempfile::tempdir().unwrap();
    let authority = Authority::new();
    let collector = TestCollector::start(&authority, &tmp.path().join("collector")).await;
    let daemon = start_in(tmp.path(), "node.sock", &authority).await;
    assert_eq!(control(&daemon, &put(collector.port, &daemon, &[&daemon])).await, reached_all());
    for event in ["a", "b", POISON, "c", "d", "e"] {
        record(&daemon, OtelSignalKind::Logs, event).await;
    }
    assert_eq!(export_to(&daemon, Link::Unmetered).await, DaemonControlResp::Ack);
    daemon.export_telemetry_once().await;
    assert_eq!(collector.events().await, ["a", "b", "c", "d", "e"]);
    assert_eq!(waiting_and_missed(&daemon).await, (0, 1));
}

#[tokio::test]
async fn a_route_that_a_peer_gave_another_server_gets_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let hosts = tmp.path().join("hosts");
    std::fs::create_dir(&hosts).unwrap();
    let [gateway, peer] = &enrolled_pair(&hosts).await;
    let authority = Authority::new();
    let named = TestCollector::start(&authority, &tmp.path().join("named")).await;
    let other = TestCollector::start(&authority, &tmp.path().join("other")).await;
    gateway.egress_roots.set(authority.roots()).unwrap();
    assert_eq!(control(gateway, &put(named.port, gateway, &[gateway, peer])).await, reached_all());
    assert_eq!(export_to(gateway, Link::Unmetered).await, DaemonControlResp::Ack);

    assert_eq!(control(peer, &put(other.port, gateway, &[gateway, peer])).await, reached_all());
    record(gateway, OtelSignalKind::Logs, "for the named one").await;
    gateway.export_telemetry_once().await;
    let outcome = status(gateway).await.outcome;
    assert!(matches!(&outcome, Some(Outcome::Failed(why)) if why.contains("another server")), "{outcome:?}");
    assert_eq!(waiting_and_missed(gateway).await, (1, 0));

    // The operator names it again, and with it the server that the route has now.
    assert_eq!(export_to(gateway, Link::Unmetered).await, DaemonControlResp::Ack);
    gateway.export_telemetry_once().await;
    assert_eq!(other.events().await, ["for the named one"]);
    assert_eq!(named.requests(), Vec::<String>::new());
}
