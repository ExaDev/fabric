//! What leaves a ring is what a program sent, once, and in its order.

use std::collections::BTreeMap;

use fabric_otel::decode::{OtlpRequest, SenderStamp};
use fabric_otel::encode::encode;
use fabric_otel::{ExportProgress, OtelRingStore, TelemetryEntry};
use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::profiles::v1development::ExportProfilesServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::metrics::v1::exponential_histogram_data_point::Buckets;
use opentelemetry_proto::tonic::metrics::v1::metric::Data;
use opentelemetry_proto::tonic::metrics::v1::summary_data_point::ValueAtQuantile;
use opentelemetry_proto::tonic::metrics::v1::{
    AggregationTemporality, Exemplar, ExponentialHistogram, ExponentialHistogramDataPoint, Gauge,
    Histogram, HistogramDataPoint, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum,
    Summary, SummaryDataPoint, exemplar, number_data_point,
};
use opentelemetry_proto::tonic::profiles::v1development::{
    Function, KeyValueAndUnit, Line, Link, Location, Profile, ProfilesDictionary, ResourceProfiles,
    Sample, ScopeProfiles, Stack, ValueType,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::span::{Event, Link as SpanLink, SpanKind};
use opentelemetry_proto::tonic::trace::v1::status::StatusCode;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};

const MAX_BYTES: usize = 1024 * 1024;

fn attribute(key: &str, value: &str) -> KeyValue {
    let value = Some(AnyValue { value: Some(Value::StringValue(value.into())) });
    KeyValue { key: key.into(), value, ..Default::default() }
}

fn resource() -> Option<Resource> {
    let attributes = vec![attribute("host.name", "example-host"), attribute("service.name", "checkout")];
    Some(Resource { attributes, ..Default::default() })
}

fn scope() -> Option<InstrumentationScope> {
    Some(InstrumentationScope { name: "orders".into(), version: "1".into(), ..Default::default() })
}

fn traces() -> OtlpRequest {
    let failed = Span {
        trace_id: vec![7; 16],
        span_id: vec![1; 8],
        trace_state: "vendor=1".into(),
        parent_span_id: vec![2; 8],
        name: "POST /orders".into(),
        kind: SpanKind::Server.into(),
        start_time_unix_nano: 10,
        end_time_unix_nano: 20,
        attributes: vec![attribute("http.route", "/orders")],
        events: vec![Event {
            time_unix_nano: 15,
            name: "retry".into(),
            attributes: vec![KeyValue {
                key: "attempt".into(),
                value: Some(AnyValue { value: Some(Value::IntValue(2)) }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        links: vec![SpanLink { trace_id: vec![8; 16], span_id: vec![3; 8], ..Default::default() }],
        status: Some(Status { message: "card declined".into(), code: StatusCode::Error.into() }),
        ..Default::default()
    };
    let plain = Span { status: None, events: Vec::new(), links: Vec::new(), ..failed.clone() };
    OtlpRequest::Traces(ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: resource(),
            scope_spans: vec![ScopeSpans { scope: scope(), spans: vec![failed, plain], ..Default::default() }],
            ..Default::default()
        }],
    })
}

fn logs() -> OtlpRequest {
    let named = LogRecord {
        time_unix_nano: 10,
        observed_time_unix_nano: 11,
        severity_number: 17,
        severity_text: "ERROR".into(),
        body: Some(AnyValue { value: Some(Value::StringValue("card declined".into())) }),
        attributes: vec![attribute("reason", "declined")],
        trace_id: vec![7; 16],
        span_id: vec![1; 8],
        event_name: "payment.failed".into(),
        ..Default::default()
    };
    let unnamed = LogRecord { event_name: String::new(), ..named.clone() };
    OtlpRequest::Logs(ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: resource(),
            scope_logs: vec![ScopeLogs {
                scope: scope(),
                log_records: vec![named, unnamed],
                ..Default::default()
            }],
            ..Default::default()
        }],
    })
}

/// One metric of each kind that the protocol has, and a sum of each type of number.
fn metrics() -> OtlpRequest {
    let attributes = || vec![attribute("region", "north")];
    let exemplars = || {
        vec![Exemplar {
            time_unix_nano: 12,
            span_id: vec![1; 8],
            trace_id: vec![7; 16],
            value: Some(exemplar::Value::AsDouble(2.0)),
            ..Default::default()
        }]
    };
    let number = |value| {
        vec![NumberDataPoint {
            attributes: attributes(),
            start_time_unix_nano: 10,
            time_unix_nano: 20,
            exemplars: exemplars(),
            value: Some(value),
            ..Default::default()
        }]
    };
    let cumulative = AggregationTemporality::Cumulative.into();
    let delta = AggregationTemporality::Delta.into();
    let kinds = [
        Data::Gauge(Gauge { data_points: number(number_data_point::Value::AsDouble(3.0)) }),
        Data::Sum(Sum {
            data_points: number(number_data_point::Value::AsInt(3)),
            aggregation_temporality: cumulative,
            is_monotonic: true,
        }),
        Data::Sum(Sum {
            data_points: number(number_data_point::Value::AsDouble(-0.5)),
            aggregation_temporality: delta,
            is_monotonic: false,
        }),
        Data::Histogram(Histogram {
            data_points: vec![HistogramDataPoint {
                attributes: attributes(),
                start_time_unix_nano: 10,
                time_unix_nano: 20,
                count: 3,
                sum: Some(6.5),
                bucket_counts: vec![1, 2, 0],
                explicit_bounds: vec![1.0, 5.0],
                exemplars: exemplars(),
                min: Some(0.5),
                max: Some(4.0),
                ..Default::default()
            }],
            aggregation_temporality: delta,
        }),
        Data::ExponentialHistogram(ExponentialHistogram {
            data_points: vec![ExponentialHistogramDataPoint {
                attributes: attributes(),
                start_time_unix_nano: 10,
                time_unix_nano: 20,
                count: 4,
                sum: Some(6.5),
                scale: -1,
                zero_count: 1,
                positive: Some(Buckets { offset: -2, bucket_counts: vec![1, 2] }),
                exemplars: exemplars(),
                zero_threshold: 0.25,
                ..Default::default()
            }],
            aggregation_temporality: cumulative,
        }),
        Data::Summary(Summary {
            data_points: vec![SummaryDataPoint {
                attributes: attributes(),
                start_time_unix_nano: 10,
                time_unix_nano: 20,
                count: 3,
                sum: 6.5,
                quantile_values: vec![ValueAtQuantile { quantile: 0.5, value: 2.0 }],
                ..Default::default()
            }],
        }),
    ];
    let metrics = kinds.into_iter().map(|data| Metric {
        name: "orders".into(),
        unit: "{order}".into(),
        data: Some(data),
        ..Default::default()
    });
    OtlpRequest::Metrics(ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: resource(),
            scope_metrics: vec![ScopeMetrics {
                scope: scope(),
                metrics: metrics.collect(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    })
}

fn profiles() -> OtlpRequest {
    let function = |name_strindex| Function { name_strindex, ..Default::default() };
    let location = |function_index| Location {
        lines: vec![Line { function_index, ..Default::default() }],
        ..Default::default()
    };
    let sample = |stack_index, value| Sample {
        stack_index,
        link_index: 1,
        values: vec![value],
        ..Default::default()
    };
    let strings = ["", "cpu", "nanoseconds", "main", "parse", "thread.name"];
    OtlpRequest::Profiles(ExportProfilesServiceRequest {
        resource_profiles: vec![ResourceProfiles {
            resource: resource(),
            scope_profiles: vec![ScopeProfiles {
                scope: scope(),
                profiles: vec![Profile {
                    sample_type: Some(ValueType { type_strindex: 1, unit_strindex: 2 }),
                    samples: vec![sample(1, 5), sample(2, 3), sample(0, 1)],
                    time_unix_nano: 10,
                    duration_nano: 20,
                    profile_id: vec![4; 16],
                    original_payload_format: "pprof".into(),
                    original_payload: vec![1, 2, 3],
                    attribute_indices: vec![1],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
        dictionary: Some(ProfilesDictionary {
            string_table: strings.map(String::from).to_vec(),
            function_table: vec![Function::default(), function(3), function(4)],
            location_table: vec![Location::default(), location(1), location(2)],
            stack_table: vec![
                Stack::default(),
                Stack { location_indices: vec![2, 1] },
                Stack { location_indices: vec![1] },
            ],
            link_table: vec![Link::default(), Link { trace_id: vec![7; 16], ..Default::default() }],
            attribute_table: vec![
                KeyValueAndUnit::default(),
                KeyValueAndUnit {
                    key_strindex: 5,
                    value: Some(AnyValue { value: Some(Value::StringValue("worker".into())) }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }),
    })
}

fn stamp() -> SenderStamp {
    SenderStamp {
        session_id: Some("guest".into()),
        attributes: BTreeMap::from([("fabric.session.id".into(), "guest".into())]),
    }
}

/// The records without the time at which they were received.
fn records(request: OtlpRequest) -> Vec<TelemetryEntry> {
    let mut entries = request.into_entries(&stamp());
    for entry in &mut entries {
        entry.timestamp_boot = BootTime::from_millis(0);
    }
    entries
}

#[test]
fn a_record_that_is_exported_is_the_one_that_was_received() {
    let of_signals = [
        (OtelSignalKind::Traces, traces(), 2),
        (OtelSignalKind::Metrics, metrics(), 6),
        (OtelSignalKind::Logs, logs(), 2),
        (OtelSignalKind::Profiles, profiles(), 1),
    ];
    for (signal, request, count) in of_signals {
        let received = records(request);
        assert_eq!(received.len(), count, "{signal:?}");
        let sent = encode(signal, &received, &BTreeMap::new()).to_protobuf();
        assert_eq!(records(OtlpRequest::from_protobuf(signal, &sent).unwrap()), received, "{signal:?}");
    }
}

#[test]
fn a_metric_is_exported_as_the_kind_that_it_was() {
    let data = |request: &OtlpRequest| -> Vec<Data> {
        let OtlpRequest::Metrics(request) = request else { panic!("not metrics: {request:?}") };
        let scopes = request.resource_metrics.iter().flat_map(|group| &group.scope_metrics);
        scopes.flat_map(|scope| &scope.metrics).filter_map(|metric| metric.data.clone()).collect()
    };
    let received = metrics();
    let sent = encode(OtelSignalKind::Metrics, &records(received.clone()), &BTreeMap::new());
    assert_eq!(data(&sent), data(&received));
}

#[test]
fn attributes_with_the_names_of_fields_do_not_stop_the_export() {
    let names = [
        "otel.span_id",
        "otel.events",
        "otel.links",
        "otel.start_time_unix_nano",
        "otel.status_code",
        "otel.metric.kind",
        "otel.metric.value",
        "otel.log.severity_number",
        "otel.profile.stacks",
        "otel.profile.original_payload",
    ];
    for signal in
        [OtelSignalKind::Traces, OtelSignalKind::Metrics, OtelSignalKind::Logs, OtelSignalKind::Profiles]
    {
        let entry = TelemetryEntry {
            signal,
            timestamp_boot: BootTime::now(),
            trace_id: None,
            session_id: None,
            component: "test".into(),
            event: "forged".into(),
            is_error: false,
            attributes: names.map(|name| (name.to_owned(), "{\"é\": [".to_owned())).into(),
        };
        let sent = encode(signal, &[entry], &BTreeMap::new()).to_protobuf();
        OtlpRequest::from_protobuf(signal, &sent).unwrap();
    }
}

#[tokio::test]
async fn a_record_of_the_host_itself_has_what_a_collector_needs() {
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), 64).unwrap();
    for signal in [OtelSignalKind::Traces, OtelSignalKind::Metrics] {
        store
            .record_structured(signal, Some([7; 16]), Some("guest"), "node", "boot", false, BTreeMap::new())
            .await
            .unwrap();
    }
    let host = BTreeMap::from([("host.name".to_owned(), "example-host".to_owned())]);
    let batch = store.next_export(OtelSignalKind::Traces, 8, MAX_BYTES).await.unwrap().unwrap();
    let OtlpRequest::Traces(request) = encode(OtelSignalKind::Traces, &batch.entries, &host) else {
        panic!("not traces");
    };
    let group = &request.resource_spans[0];
    let attributes = &group.resource.as_ref().unwrap().attributes;
    let expected = [("fabric.session.id", "guest"), ("host.name", "example-host"), ("service.name", "node")];
    assert_eq!(*attributes, expected.map(|(key, value)| attribute(key, value)));
    let span = &group.scope_spans[0].spans[0];
    assert_eq!(span.span_id.len(), 8);
    assert!(span.start_time_unix_nano > 0 && span.end_time_unix_nano >= span.start_time_unix_nano);

    let batch = store.next_export(OtelSignalKind::Metrics, 8, MAX_BYTES).await.unwrap().unwrap();
    let OtlpRequest::Metrics(request) = encode(OtelSignalKind::Metrics, &batch.entries, &host) else {
        panic!("not metrics");
    };
    let data = &request.resource_metrics[0].scope_metrics[0].metrics[0].data;
    let Some(Data::Sum(sum)) = data else { panic!("not a sum: {data:?}") };
    assert_eq!(sum.data_points[0].value, Some(number_data_point::Value::AsInt(1)));
}

async fn log(store: &OtelRingStore, event: &str, is_error: bool) {
    store
        .record_structured(OtelSignalKind::Logs, None, None, "test", event, is_error, BTreeMap::new())
        .await
        .unwrap();
}

/// Export the next batch, and return its events and how many records are missing before its end.
async fn take(store: &OtelRingStore, max_records: usize, max_bytes: usize) -> (Vec<String>, u64) {
    let batch = store.next_export(OtelSignalKind::Logs, max_records, max_bytes).await.unwrap();
    let Some(batch) = batch else { return (Vec::new(), 0) };
    store.mark_exported(&batch, 0).await.unwrap();
    (batch.entries.iter().map(|entry| entry.event.clone()).collect(), batch.missed)
}

async fn progress(store: &OtelRingStore) -> ExportProgress {
    let progress = store.export_progress().await.unwrap();
    progress.into_iter().find(|progress| progress.signal == OtelSignalKind::Logs).unwrap()
}

#[tokio::test]
async fn an_export_goes_on_where_it_was_after_the_ring_was_rewritten_and_opened_again() {
    const CAPACITY: usize = 8;
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), CAPACITY).unwrap();
    log(&store, "error", true).await;
    log(&store, "before", false).await;
    assert_eq!(take(&store, 8, MAX_BYTES).await, (vec!["error".into(), "before".into()], 0));

    // Enough to rewrite the file more than once. The error stays, and the oldest of the others go.
    for record in 0..5 * CAPACITY {
        log(&store, &record.to_string(), false).await;
    }
    let store = OtelRingStore::open(dir.path(), CAPACITY).unwrap();
    let kept = CAPACITY - 1;
    let dropped = 5 * CAPACITY - kept;
    assert_eq!(progress(&store).await.waiting, kept as u64);
    let expected: Vec<_> = (dropped..5 * CAPACITY).map(|record| record.to_string()).collect();
    assert_eq!(take(&store, 8, MAX_BYTES).await, (expected, dropped as u64));
    let after = progress(&store).await;
    assert_eq!((after.waiting, after.missed), (0, dropped as u64));

    // What is exported stays in the ring for this host.
    let entries = store.decode_entries(None).await.unwrap();
    assert_eq!(entries.len(), CAPACITY);
    store.restart_export().await.unwrap();
    assert_eq!(progress(&store).await.waiting, CAPACITY as u64);
}

#[tokio::test]
async fn a_batch_is_bounded_in_records_and_bytes_but_never_empty() {
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), 64).unwrap();
    for event in ["a", "b", "c", "d"] {
        log(&store, event, false).await;
    }
    assert_eq!(take(&store, 2, MAX_BYTES).await.0, ["a", "b"]);
    assert_eq!(take(&store, 2, 1).await.0, ["c"]);
    // A batch that is not marked is given again.
    let again = store.next_export(OtelSignalKind::Logs, 2, MAX_BYTES).await.unwrap().unwrap();
    assert_eq!(store.next_export(OtelSignalKind::Logs, 2, MAX_BYTES).await.unwrap(), Some(again));
    assert_eq!(take(&store, 2, MAX_BYTES).await.0, ["d"]);
    assert_eq!(store.next_export(OtelSignalKind::Logs, 2, MAX_BYTES).await.unwrap(), None);
}
