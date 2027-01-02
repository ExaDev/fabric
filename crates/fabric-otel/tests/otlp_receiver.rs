//! The exporters of the OpenTelemetry SDK, and hostile clients, against the OTLP receiver.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

use fabric_otel::decode::SenderStamp;
use fabric_otel::receiver::{OtlpReceiver, MAX_REQUEST_BYTES};
use fabric_otel::sdk::Telemetry;
use fabric_otel::{OtelRingStore, TelemetryEntry};
use fabric_schema::otel::OtelSignalKind;
use fabric_traits::ExplainQuerySource;
use flate2::write::GzEncoder;
use opentelemetry::logs::{AnyValue, LogRecord, Logger, LoggerProvider, Severity};
use opentelemetry::metrics::MeterProvider;
use opentelemetry::trace::{Span, SpanKind, Status, Tracer, TracerProvider};
use opentelemetry::KeyValue;
use opentelemetry_otlp::{
    Compression, LogExporter, MetricExporter, Protocol, SpanExporter, WithExportConfig,
    WithHttpConfig, WithTonicConfig,
};
use opentelemetry_proto::tonic::collector::profiles::v1development::profiles_service_client::ProfilesServiceClient;
use opentelemetry_proto::tonic::collector::profiles::v1development::ExportProfilesServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::profiles::v1development::{
    Function, Line, Link, Location, Profile, ProfilesDictionary, ResourceProfiles, Sample,
    ScopeProfiles, Stack, ValueType,
};
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span as ProtoSpan};
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::trace::SdkTracerProvider;
use opentelemetry_sdk::Resource;
use prost::Message;

const TRACE_ID: [u8; 16] = [7; 16];

struct Server {
    store: OtelRingStore,
    address: SocketAddr,
    _dir: tempfile::TempDir,
}

/// A receiver on a TCP port that files what it gets under the session `guest-session` of the VM `real-vm`.
async fn server() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), 64).unwrap();
    let stamp = SenderStamp {
        session_id: Some("guest-session".into()),
        attributes: BTreeMap::from([("fabric.vm.id".into(), "real-vm".into())]),
    };
    let receiver = OtlpReceiver::new(store.clone(), stamp);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let receiver = receiver.clone();
            // A refused or broken connection is what some of the tests are about.
            tokio::spawn(async move { drop(receiver.serve_connection(stream).await) });
        }
    });
    Server {
        store,
        address,
        _dir: dir,
    }
}

/// How an exporter sends.
#[derive(Debug, Clone, Copy)]
enum Wire {
    Grpc { gzip: bool },
    Http { protocol: Protocol, gzip: bool },
}

const WIRES: [Wire; 6] = [
    Wire::Grpc { gzip: false },
    Wire::Grpc { gzip: true },
    Wire::Http { protocol: Protocol::HttpBinary, gzip: false },
    Wire::Http { protocol: Protocol::HttpBinary, gzip: true },
    Wire::Http { protocol: Protocol::HttpJson, gzip: false },
    Wire::Http { protocol: Protocol::HttpJson, gzip: true },
];

macro_rules! exporter {
    ($builder:expr, $wire:expr, $address:expr, $path:literal) => {
        match $wire {
            Wire::Grpc { gzip } => {
                let builder = $builder.with_tonic().with_endpoint(format!("http://{}", $address));
                if gzip { builder.with_compression(Compression::Gzip) } else { builder }.build()
            }
            Wire::Http { protocol, gzip } => {
                let builder = $builder
                    .with_http()
                    .with_protocol(protocol)
                    .with_endpoint(format!("http://{}{}", $address, $path));
                if gzip { builder.with_compression(Compression::Gzip) } else { builder }.build()
            }
        }
        .unwrap()
    };
}

struct Program {
    traces: SdkTracerProvider,
    metrics: SdkMeterProvider,
    logs: SdkLoggerProvider,
}

impl Program {
    fn new(wire: Wire, address: SocketAddr) -> Self {
        let resource = Resource::builder_empty()
            .with_service_name("checkout")
            .with_attribute(KeyValue::new("fabric.vm.id", "forged-vm"))
            .build();
        let spans = exporter!(SpanExporter::builder(), wire, address, "/v1/traces");
        let metrics = exporter!(MetricExporter::builder(), wire, address, "/v1/metrics");
        let logs = exporter!(LogExporter::builder(), wire, address, "/v1/logs");
        Self {
            traces: SdkTracerProvider::builder()
                .with_batch_exporter(spans)
                .with_resource(resource.clone())
                .build(),
            metrics: SdkMeterProvider::builder()
                .with_periodic_exporter(metrics)
                .with_resource(resource.clone())
                .build(),
            logs: SdkLoggerProvider::builder()
                .with_batch_exporter(logs)
                .with_resource(resource)
                .build(),
        }
    }

    async fn shutdown(self) {
        // The SDK waits for its export threads, which need the runtime this test runs on.
        tokio::task::spawn_blocking(move || {
            self.traces.shutdown().unwrap();
            self.metrics.shutdown().unwrap();
            self.logs.shutdown().unwrap();
        })
        .await
        .unwrap();
    }
}

/// One failed span, one counter and one error log. Returns the trace id of the span.
fn emit(traces: &SdkTracerProvider, metrics: &SdkMeterProvider, logs: &SdkLoggerProvider) -> [u8; 16] {
    let tracer = traces.tracer("orders");
    let mut span = tracer
        .span_builder("POST /orders")
        .with_kind(SpanKind::Server)
        .with_attributes([KeyValue::new("http.response.status_code", 500)])
        .start(&tracer);
    span.set_status(Status::error("card declined"));
    span.add_event("retry", vec![KeyValue::new("attempt", 2)]);
    let trace_id = span.span_context().trace_id().to_bytes();
    span.end();

    let orders = metrics.meter("orders").u64_counter("orders.failed").with_unit("{order}").build();
    orders.add(3, &[KeyValue::new("reason", "declined")]);

    let logger = logs.logger("orders");
    let mut record = logger.create_log_record();
    record.set_severity_number(Severity::Error);
    record.set_severity_text("ERROR");
    record.set_body(AnyValue::from("card declined"));
    logger.emit(record);
    trace_id
}

fn only(entries: &[TelemetryEntry], signal: OtelSignalKind) -> &TelemetryEntry {
    let of_signal: Vec<_> = entries.iter().filter(|entry| entry.signal == signal).collect();
    match of_signal[..] {
        [entry] => entry,
        _ => panic!("expected one {signal:?} entry: {of_signal:#?}"),
    }
}

fn assert_attributes(entry: &TelemetryEntry, expected: &[(&str, &str)]) {
    for (name, value) in expected {
        assert_eq!(entry.attributes.get(*name).map(String::as_str), Some(*value), "{name}: {entry:#?}");
    }
}

fn assert_emitted(entries: &[TelemetryEntry], trace_id: [u8; 16]) {
    assert_eq!(entries.len(), 3, "{entries:#?}");
    assert!(entries.iter().all(|entry| entry.component == "checkout"));

    let span = only(entries, OtelSignalKind::Traces);
    assert_eq!((span.event.as_str(), span.is_error, span.trace_id), ("POST /orders", true, Some(trace_id)));
    assert_attributes(
        span,
        &[
            ("http.response.status_code", "500"),
            ("otel.scope.name", "orders"),
            ("otel.span_kind", "SPAN_KIND_SERVER"),
            ("otel.status_description", "card declined"),
        ],
    );
    let events: serde_json::Value = serde_json::from_str(&span.attributes["otel.events"]).unwrap();
    assert_eq!(events[0]["name"], "retry");
    assert_eq!(events[0]["attributes"]["attempt"], 2);

    let metric = only(entries, OtelSignalKind::Metrics);
    assert_eq!((metric.event.as_str(), metric.is_error), ("orders.failed", false));
    assert_attributes(
        metric,
        &[("otel.metric.value", "3"), ("otel.metric.unit", "{order}"), ("reason", "declined")],
    );

    let log = only(entries, OtelSignalKind::Logs);
    assert_eq!((log.event.as_str(), log.is_error), ("card declined", true));
    assert_attributes(log, &[("otel.log.severity_text", "ERROR"), ("otel.log.severity_number", "17")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sdk_exporters_reach_the_ring_over_every_protocol_on_one_port() {
    for wire in WIRES {
        let server = server().await;
        let program = Program::new(wire, server.address);
        let trace_id = emit(&program.traces, &program.metrics, &program.logs);
        program.shutdown().await;

        let entries = server.store.decode_entries(Some("guest-session")).await.unwrap();
        assert_emitted(&entries, trace_id);
        for entry in &entries {
            assert_attributes(entry, &[("fabric.vm.id", "real-vm")]);
        }
        assert_eq!(server.store.query_trace_fanout(trace_id).await.unwrap().len(), 1, "{wire:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_ring_exporters_record_without_a_collector() {
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), 64).unwrap();
    let telemetry = Telemetry::new(&store, "checkout", [KeyValue::new("host.name", "example-host")]);
    let trace_id =
        emit(&telemetry.tracer_provider, &telemetry.meter_provider, &telemetry.logger_provider);
    tokio::task::spawn_blocking(move || telemetry.shutdown()).await.unwrap().unwrap();

    let entries = store.decode_entries(None).await.unwrap();
    assert_emitted(&entries, trace_id);
    for entry in &entries {
        assert_attributes(entry, &[("host.name", "example-host")]);
    }
}

/// CPU profile with one stack, `main` calling `parse`, seen five times during the trace [`TRACE_ID`].
fn profile() -> ExportProfilesServiceRequest {
    let function = |name_strindex| Function { name_strindex, ..Default::default() };
    let location = |function_index| Location {
        lines: vec![Line { function_index, ..Default::default() }],
        ..Default::default()
    };
    ExportProfilesServiceRequest {
        resource_profiles: vec![ResourceProfiles {
            scope_profiles: vec![ScopeProfiles {
                profiles: vec![Profile {
                    sample_type: Some(ValueType { type_strindex: 1, unit_strindex: 2 }),
                    samples: vec![Sample {
                        stack_index: 1,
                        link_index: 1,
                        values: vec![2, 3],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
        dictionary: Some(ProfilesDictionary {
            string_table: ["", "cpu", "nanoseconds", "main", "parse"].map(String::from).to_vec(),
            function_table: vec![Function::default(), function(3), function(4)],
            location_table: vec![Location::default(), location(1), location(2)],
            stack_table: vec![Stack::default(), Stack { location_indices: vec![2, 1] }],
            link_table: vec![
                Link::default(),
                Link { trace_id: TRACE_ID.to_vec(), span_id: vec![1; 8] },
            ],
            ..Default::default()
        }),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_profile_is_recorded_with_its_stacks_over_grpc_and_http() {
    let server = server().await;
    let mut client = ProfilesServiceClient::connect(format!("http://{}", server.address)).await.unwrap();
    client.export(profile()).await.unwrap();
    let body = profile().encode_to_vec();
    let (code, _) = post(server.address, "/v1development/profiles", "application/x-protobuf", "", body).await;
    assert_eq!(code, 200);

    let entries = server.store.decode_entries(None).await.unwrap();
    assert_eq!(entries.len(), 2);
    for entry in &entries {
        assert_eq!(
            (entry.signal, entry.event.as_str(), entry.trace_id),
            (OtelSignalKind::Profiles, "cpu", Some(TRACE_ID)),
        );
        assert_attributes(
            entry,
            &[("otel.profile.stacks", "main;parse 5\n"), ("otel.profile.unit", "nanoseconds")],
        );
    }
}

/// Send one HTTP/1.1 request and return the status code and the whole answer.
async fn post(
    address: SocketAddr,
    path: &'static str,
    content_type: &'static str,
    more_headers: &'static str,
    body: Vec<u8>,
) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect(address).unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\ncontent-type: {content_type}\r\n{more_headers}content-length: {}\r\n\r\n",
            body.len(),
        );
        stream.write_all(head.as_bytes()).unwrap();
        // The receiver answers a request that is too large before it has read all of it.
        drop(stream.write_all(&body));
        let mut answer = Vec::new();
        drop(stream.read_to_end(&mut answer));
        let answer = String::from_utf8_lossy(&answer).into_owned();
        let code = answer.split(' ').nth(1).unwrap_or_default().parse();
        (code.unwrap_or_else(|_| panic!("no status in {answer:?}")), answer)
    })
    .await
    .unwrap()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// A request with one span whose name is `name_bytes` long.
fn traces_with_name(name_bytes: usize) -> Vec<u8> {
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            scope_spans: vec![ScopeSpans {
                spans: vec![ProtoSpan { name: "n".repeat(name_bytes), ..Default::default() }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
    .encode_to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_is_not_accepted_leaves_the_ring_as_it_was() {
    const PROTOBUF: &str = "application/x-protobuf";
    const GZIP: &str = "content-encoding: gzip\r\n";
    let server = server().await;
    let too_large = traces_with_name(MAX_REQUEST_BYTES);
    let bomb = gzip(&too_large);
    assert!(bomb.len() < MAX_REQUEST_BYTES);
    let refused = [
        (400, "/v1/traces", PROTOBUF, "", b"\xff\xff\xff".to_vec()),
        (400, "/v1/traces", "application/json", "", b"{".to_vec()),
        (400, "/v1/traces", PROTOBUF, GZIP, b"not gzip".to_vec()),
        (413, "/v1/traces", PROTOBUF, "", too_large),
        (413, "/v1/traces", PROTOBUF, GZIP, bomb),
        (415, "/v1/traces", "text/plain", "", traces_with_name(1)),
        (415, "/v1/traces", PROTOBUF, "content-encoding: zstd\r\n", traces_with_name(1)),
        (404, "/v1/unknown", PROTOBUF, "", traces_with_name(1)),
    ];
    for (expected, path, content_type, headers, body) in refused {
        let (code, answer) = post(server.address, path, content_type, headers, body).await;
        assert_eq!(code, expected, "{path} {content_type} {headers:?}: {answer}");
    }
    assert_eq!(server.store.ring_stats(OtelSignalKind::Traces).await.unwrap(), (0, 0, 0));

    // The receiver still serves, and takes the same request at a size below the limit.
    let accepted = gzip(&traces_with_name(MAX_REQUEST_BYTES / 2));
    let (code, _) = post(server.address, "/v1/traces", PROTOBUF, GZIP, accepted).await;
    assert_eq!(code, 200);
    assert_eq!(server.store.ring_stats(OtelSignalKind::Traces).await.unwrap(), (1, 1, 0));
}
