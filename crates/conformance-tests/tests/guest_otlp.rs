//! A program in a guest exports OTLP to the endpoints of `fabric-guest-init`, and `fabricd` records it.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;

use fabric_guest_init::relay;
use fabric_guest_init::seams::send_fleet_rpc;
use fabric_node::daemon::{
    send_daemon_request, DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon,
};
use fabric_otel::sdk::Telemetry;
use fabric_otel::TelemetryEntry;
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use fabric_schema::otel::OtelSignalKind;
use opentelemetry::trace::{Span, Tracer, TracerProvider};
use opentelemetry::KeyValue;
use opentelemetry_otlp::{SpanExporter, WithExportConfig};
use opentelemetry_sdk::trace::SdkTracerProvider;
use opentelemetry_sdk::Resource;
use tokio::net::UnixListener;

const VM: &str = "0123456789abcdef0123456789abcdef";

async fn node(dir: &Path) -> FabricDaemon {
    FabricDaemon::start(DaemonConfig {
        state_dir: dir.join("node"),
        node_name: "example-host".into(),
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        socket_path: dir.join("node.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap()
}

/// The guest-to-host socket of the VM `vm`, as `daemon` serves it.
fn serve_fleet(daemon: &FabricDaemon, socket: &Path, vm: Option<&'static str>) {
    let listener = UnixListener::bind(socket).unwrap();
    let daemon = daemon.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let daemon = daemon.clone();
            tokio::spawn(async move { drop(daemon.serve_guest_fleet_unix_stream(vm, stream).await) });
        }
    });
}

async fn export_span(exporter: SpanExporter, name: &'static str) {
    // A guest that claims to be another host.
    let resource = Resource::builder_empty()
        .with_service_name("guest-app")
        .with_attribute(KeyValue::new("host.name", "forged-host"))
        .build();
    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(resource)
        .build();
    provider.tracer("app").start(name).end();
    tokio::task::spawn_blocking(move || provider.shutdown())
        .await
        .unwrap()
        .unwrap();
}

fn attribute<'a>(entry: &'a TelemetryEntry, name: &str) -> Option<&'a str> {
    entry.attributes.get(name).map(String::as_str)
}

#[tokio::test(flavor = "multi_thread")]
async fn every_guest_endpoint_reaches_the_ring_of_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = node(dir.path()).await;
    let fleet = dir.path().join("fleet.sock");
    serve_fleet(&daemon, &fleet, Some(VM));
    let socket = dir.path().join("otel.sock");
    let any_port = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let bound = relay::listen(&[any_port; 2], &socket, &GuestFleetReq::OtlpStream, fleet.to_str()).unwrap();
    let [first, second] = bound[..] else {
        panic!("expected two addresses: {bound:?}")
    };

    let grpc = SpanExporter::builder().with_tonic().with_endpoint(format!("http://{first}"));
    export_span(grpc.build().unwrap(), "over-grpc").await;
    let http = SpanExporter::builder()
        .with_http()
        .with_endpoint(format!("http://{second}/v1/traces"));
    export_span(http.build().unwrap(), "over-http").await;

    // OTLP/HTTP with JSON on the unix socket, as an SDK configured for one sends it.
    let body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"over-unix"}]}]}]}"#;
    let answer = tokio::task::spawn_blocking(move || {
        let mut stream = StdUnixStream::connect(socket).unwrap();
        let length = body.len();
        write!(
            stream,
            "POST /v1/traces HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {length}\r\n\r\n{body}",
        )
        .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    })
    .await
    .unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    let entries = daemon.telemetry().decode_entries(Some(VM)).await.unwrap();
    let names: Vec<_> = entries.iter().map(|entry| entry.event.as_str()).collect();
    assert_eq!(names, ["over-grpc", "over-http", "over-unix"]);
    let host_id: String = daemon.identity().host_id.0.iter().map(|byte| format!("{byte:02x}")).collect();
    for entry in &entries {
        assert_eq!(attribute(entry, "host.name"), Some("example-host"));
        assert_eq!(attribute(entry, "host.id"), Some(host_id.as_str()));
        assert_eq!(attribute(entry, "fabric.session.id"), Some(VM));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn telemetry_without_a_vm_is_refused_and_the_guest_connection_closed() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = node(dir.path()).await;
    let fleet = dir.path().join("fleet.sock");
    serve_fleet(&daemon, &fleet, None);

    let path = fleet.clone();
    let answer = tokio::task::spawn_blocking(move || {
        send_fleet_rpc(&GuestFleetReq::OtlpStream, path.to_str()).unwrap()
    })
    .await
    .unwrap();
    assert!(matches!(answer, GuestFleetResp::Error { .. }), "{answer:?}");

    let any_port = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let bound = relay::listen(&[any_port], &dir.path().join("otel.sock"), &GuestFleetReq::OtlpStream, fleet.to_str()).unwrap();
    let address = bound[0];
    let read = tokio::task::spawn_blocking(move || {
        TcpStream::connect(address).unwrap().read(&mut [0; 1]).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(read, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_control_request_leaves_a_span_with_its_outcome_and_none_of_its_contents() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = node(dir.path()).await;
    let telemetry = Telemetry::new(daemon.telemetry(), "fabricd", []);
    telemetry.install_global();

    let stop = DaemonControlReq::VmStop {
        vm_id_hex: "no-such-vm".into(),
    };
    let answer = send_daemon_request(daemon.socket_path(), &stop).await.unwrap();
    assert!(matches!(answer, DaemonControlResp::Error { .. }), "{answer:?}");
    send_daemon_request(daemon.socket_path(), &DaemonControlReq::Status).await.unwrap();
    tokio::task::spawn_blocking(move || telemetry.shutdown()).await.unwrap().unwrap();

    let entries = daemon.telemetry().decode_entries(None).await.unwrap();
    let spans: Vec<_> = entries
        .iter()
        .filter(|entry| entry.signal == OtelSignalKind::Traces)
        .collect();
    let [span] = spans[..] else {
        panic!("expected one span: {spans:#?}")
    };
    assert_eq!((span.component.as_str(), span.event.as_str()), ("fabricd", "fabricd.control"));
    assert!(span.is_error && span.trace_id.is_some());
    assert_eq!(attribute(span, "rpc.method"), Some("VmStop"));
}
