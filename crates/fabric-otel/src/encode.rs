//! Turns records of a ring back into OTLP export requests, the inverse of [`crate::decode`]: what the encoded form of a record decodes to is that record.
//!
//! The ring keeps attributes as text, so a collector gets them as text, whatever they were.

use std::collections::BTreeMap;
use std::str::FromStr;

use fabric_schema::otel::OtelSignalKind;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use opentelemetry_proto::tonic::collector::logs::v1::{ExportLogsServiceRequest, ExportLogsServiceResponse};
use opentelemetry_proto::tonic::collector::metrics::v1::{
    ExportMetricsServiceRequest, ExportMetricsServiceResponse,
};
use opentelemetry_proto::tonic::collector::profiles::v1development::{
    ExportProfilesServiceRequest, ExportProfilesServiceResponse,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, ArrayValue, InstrumentationScope, KeyValue, KeyValueList,
};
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
use prost::Message;
use serde_json::Value as Json;

use crate::TelemetryEntry;
use crate::decode::{
    EXPONENTIAL_HISTOGRAM, GAUGE, HISTOGRAM, OtlpRequest, SEVERITY_ERROR, SUM, SUMMARY,
    UNKNOWN_SERVICE,
};

/// How the names of the attributes start that say where a record comes from. A record does not say which of its attributes were those of a resource.
const OF_RESOURCE: [&str; 4] = ["service.", "host.", "fabric.", "telemetry.sdk."];

/// The export request with those of `entries` that are of `signal`, in their order. `host` has the attributes for the resource of records that lack them.
///
/// A metric that does not say of which kind it is cannot be sent and is left out.
pub fn encode(
    signal: OtelSignalKind,
    entries: &[TelemetryEntry],
    host: &BTreeMap<String, String>,
) -> OtlpRequest {
    let records = entries.iter().filter(|entry| entry.signal == signal).map(|entry| {
        let mut fields = Fields(entry.attributes.clone());
        (Origin::new(entry, &mut fields, host), entry, fields)
    });
    match signal {
        OtelSignalKind::Traces => {
            let spans = records.map(|(origin, entry, fields)| (origin, span(entry, fields)));
            let resource_spans = grouped(spans, |resource, scope, spans| ResourceSpans {
                resource,
                scope_spans: vec![ScopeSpans { scope, spans, ..Default::default() }],
                ..Default::default()
            });
            OtlpRequest::Traces(ExportTraceServiceRequest { resource_spans })
        }
        OtelSignalKind::Metrics => {
            let metrics = records
                .filter_map(|(origin, entry, fields)| Some((origin, metric(entry, fields)?)));
            let resource_metrics = grouped(metrics, |resource, scope, metrics| ResourceMetrics {
                resource,
                scope_metrics: vec![ScopeMetrics { scope, metrics, ..Default::default() }],
                ..Default::default()
            });
            OtlpRequest::Metrics(ExportMetricsServiceRequest { resource_metrics })
        }
        OtelSignalKind::Logs => {
            let logs = records.map(|(origin, entry, fields)| (origin, log(entry, fields)));
            let resource_logs = grouped(logs, |resource, scope, log_records| ResourceLogs {
                resource,
                scope_logs: vec![ScopeLogs { scope, log_records, ..Default::default() }],
                ..Default::default()
            });
            OtlpRequest::Logs(ExportLogsServiceRequest { resource_logs })
        }
        OtelSignalKind::Profiles => {
            let mut dictionary = Dictionary::new();
            let profiles = records
                .map(|(origin, entry, fields)| (origin, dictionary.profile(entry, fields)));
            let resource_profiles = grouped(profiles, |resource, scope, profiles| ResourceProfiles {
                resource,
                scope_profiles: vec![ScopeProfiles { scope, profiles, ..Default::default() }],
                ..Default::default()
            });
            let dictionary = Some(dictionary.tables);
            OtlpRequest::Profiles(ExportProfilesServiceRequest { resource_profiles, dictionary })
        }
    }
}

/// Resource and scope of a record.
#[derive(PartialEq)]
struct Origin {
    resource: BTreeMap<String, String>,
    scope_name: String,
    scope_version: String,
}

impl Origin {
    /// Takes the attributes that are of the resource or the scope out of `fields`.
    fn new(entry: &TelemetryEntry, fields: &mut Fields, host: &BTreeMap<String, String>) -> Self {
        let of_record = std::mem::take(&mut fields.0);
        let (mut resource, of_record): (BTreeMap<_, _>, _) = of_record
            .into_iter()
            .partition(|(name, _)| OF_RESOURCE.iter().any(|start| name.starts_with(start)));
        fields.0 = of_record;
        if entry.component != UNKNOWN_SERVICE {
            resource.entry("service.name".into()).or_insert_with(|| entry.component.clone());
        }
        if let Some(session) = &entry.session_id {
            resource.entry("fabric.session.id".into()).or_insert_with(|| session.clone());
        }
        for (name, value) in host {
            resource.entry(name.clone()).or_insert_with(|| value.clone());
        }
        Self {
            resource,
            scope_name: fields.text("otel.scope.name"),
            scope_version: fields.text("otel.scope.version"),
        }
    }
}

/// `records` with one group for each run of records of the same origin.
fn grouped<T, G>(
    records: impl Iterator<Item = (Origin, T)>,
    group: impl Fn(Option<Resource>, Option<InstrumentationScope>, Vec<T>) -> G,
) -> Vec<G> {
    let mut runs: Vec<(Origin, Vec<T>)> = Vec::new();
    for (origin, record) in records {
        match runs.last_mut() {
            Some((last, run)) if *last == origin => run.push(record),
            _ => runs.push((origin, vec![record])),
        }
    }
    runs.into_iter()
        .map(|(origin, run)| {
            let attributes = Fields(origin.resource).into_attributes();
            let resource = Resource { attributes, ..Default::default() };
            let scope = InstrumentationScope {
                name: origin.scope_name,
                version: origin.scope_version,
                ..Default::default()
            };
            group(Some(resource), Some(scope), run)
        })
        .collect()
}

/// The attributes of a record, from which the fields that OTLP has for them are taken out.
///
/// A program in a guest can use the name of a field for an attribute of its own. What cannot be read as the field is as good as absent.
struct Fields(BTreeMap<String, String>);

impl Fields {
    /// Empty if there is none, as Protobuf has it.
    fn text(&mut self, name: &str) -> String {
        self.0.remove(name).unwrap_or_default()
    }

    fn parsed<T: FromStr>(&mut self, name: &str) -> Option<T> {
        self.0.remove(name)?.parse().ok()
    }

    /// Nanoseconds, or 0 if there are none, as Protobuf has it.
    fn nanos(&mut self, name: &str) -> u64 {
        self.parsed(name).unwrap_or_default()
    }

    fn bytes(&mut self, name: &str) -> Vec<u8> {
        unhex(&self.text(name))
    }

    fn json(&mut self, name: &str) -> Option<Json> {
        serde_json::from_str(&self.0.remove(name)?).ok()
    }

    fn list<T>(&mut self, name: &str, item: impl Fn(&Json) -> T) -> Vec<T> {
        let list = self.json(name);
        list.as_ref().and_then(Json::as_array).into_iter().flatten().map(item).collect()
    }

    fn into_attributes(self) -> Vec<KeyValue> {
        self.0.into_iter().map(|(name, value)| attribute(name, Value::StringValue(value))).collect()
    }
}

fn attribute(key: String, value: Value) -> KeyValue {
    KeyValue { key, value: Some(AnyValue { value: Some(value) }), ..Default::default() }
}

/// The bytes that `digits` are the hexadecimal form of, or none if they are not.
fn unhex(digits: &str) -> Vec<u8> {
    let byte = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok();
    let (pairs, rest) = digits.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Vec::new();
    }
    pairs.iter().map(|pair| byte(pair)).collect::<Option<_>>().unwrap_or_default()
}

fn trace_id(entry: &TelemetryEntry) -> Vec<u8> {
    entry.trace_id.map(Vec::from).unwrap_or_default()
}

fn any_value(json: &Json) -> AnyValue {
    let value = match json {
        Json::Null => None,
        Json::Bool(flag) => Some(Value::BoolValue(*flag)),
        Json::String(text) => Some(Value::StringValue(text.clone())),
        Json::Number(number) => number
            .as_i64()
            .map(Value::IntValue)
            .or_else(|| number.as_f64().map(Value::DoubleValue)),
        Json::Array(values) => {
            Some(Value::ArrayValue(ArrayValue { values: values.iter().map(any_value).collect() }))
        }
        Json::Object(_) => Some(Value::KvlistValue(KeyValueList { values: members(json) })),
    };
    AnyValue { value }
}

/// The members of a JSON object as attributes.
fn members(json: &Json) -> Vec<KeyValue> {
    let members = json.as_object().into_iter().flatten();
    members
        .map(|(key, value)| KeyValue {
            key: key.clone(),
            value: Some(any_value(value)),
            ..Default::default()
        })
        .collect()
}

fn text_of(json: &Json) -> String {
    json.as_str().unwrap_or_default().to_owned()
}

fn bytes_of(json: &Json) -> Vec<u8> {
    json.as_str().map(unhex).unwrap_or_default()
}

fn nanos_of(json: &Json) -> u64 {
    json.as_u64().unwrap_or_default()
}

fn span(entry: &TelemetryEntry, mut fields: Fields) -> Span {
    let code = StatusCode::from_str_name(&fields.text("otel.status_code"))
        .or_else(|| entry.is_error.then_some(StatusCode::Error));
    let message = fields.text("otel.status_description");
    Span {
        trace_id: trace_id(entry),
        span_id: fields.bytes("otel.span_id"),
        trace_state: fields.text("otel.trace_state"),
        parent_span_id: fields.bytes("otel.parent_span_id"),
        name: entry.event.clone(),
        kind: SpanKind::from_str_name(&fields.text("otel.span_kind")).unwrap_or_default().into(),
        start_time_unix_nano: fields.nanos("otel.start_time_unix_nano"),
        end_time_unix_nano: fields.nanos("otel.end_time_unix_nano"),
        events: fields.list("otel.events", |event| Event {
            time_unix_nano: nanos_of(&event["time_unix_nano"]),
            name: text_of(&event["name"]),
            attributes: members(&event["attributes"]),
            ..Default::default()
        }),
        links: fields.list("otel.links", |link| SpanLink {
            trace_id: bytes_of(&link["trace_id"]),
            span_id: bytes_of(&link["span_id"]),
            attributes: members(&link["attributes"]),
            ..Default::default()
        }),
        status: code.map(|code| Status { message, code: code.into() }),
        attributes: fields.into_attributes(),
        ..Default::default()
    }
}

fn log(entry: &TelemetryEntry, mut fields: Fields) -> LogRecord {
    let body = fields.text("otel.log.body");
    let severity = fields.parsed("otel.log.severity_number");
    LogRecord {
        time_unix_nano: fields.nanos("otel.time_unix_nano"),
        observed_time_unix_nano: fields.nanos("otel.observed_time_unix_nano"),
        severity_number: severity
            .unwrap_or(if entry.is_error { SEVERITY_ERROR } else { SEVERITY_INFO }),
        severity_text: fields.text("otel.log.severity_text"),
        // The event of a record without a name is its body.
        event_name: if entry.event == body { String::new() } else { entry.event.clone() },
        body: (!body.is_empty()).then_some(AnyValue { value: Some(Value::StringValue(body)) }),
        trace_id: trace_id(entry),
        span_id: fields.bytes("otel.span_id"),
        attributes: fields.into_attributes(),
        ..Default::default()
    }
}

/// First severity number of the OpenTelemetry log data model that means information.
const SEVERITY_INFO: i32 = 9;

fn exemplar_of(json: &Json) -> Exemplar {
    let value = &json["value"];
    Exemplar {
        filtered_attributes: members(&json["attributes"]),
        time_unix_nano: nanos_of(&json["time_unix_nano"]),
        span_id: bytes_of(&json["span_id"]),
        trace_id: bytes_of(&json["trace_id"]),
        value: value
            .as_i64()
            .map(exemplar::Value::AsInt)
            .or_else(|| value.as_f64().map(exemplar::Value::AsDouble)),
    }
}

/// The metric with the one data point of `entry`.
fn metric(entry: &TelemetryEntry, mut fields: Fields) -> Option<Metric> {
    let kind = fields.text("otel.metric.kind");
    let unit = fields.text("otel.metric.unit");
    let aggregation_temporality =
        AggregationTemporality::from_str_name(&fields.text("otel.metric.temporality"))
            .unwrap_or_default()
            .into();
    let start_time_unix_nano = fields.nanos("otel.start_time_unix_nano");
    let time_unix_nano = fields.nanos("otel.time_unix_nano");
    let exemplars = fields.list("otel.metric.exemplars", exemplar_of);
    let count = fields.parsed("otel.metric.count").unwrap_or_default();
    let sum: Option<f64> = fields.parsed("otel.metric.sum");
    let min = fields.parsed("otel.metric.min");
    let max = fields.parsed("otel.metric.max");
    let data = match kind.as_str() {
        GAUGE | SUM => {
            let is_monotonic = fields.parsed("otel.metric.is_monotonic").unwrap_or_default();
            let value = fields.text("otel.metric.value");
            let value = value
                .parse()
                .map(number_data_point::Value::AsInt)
                .or_else(|_| value.parse().map(number_data_point::Value::AsDouble));
            let data_points = vec![NumberDataPoint {
                attributes: fields.into_attributes(),
                start_time_unix_nano,
                time_unix_nano,
                exemplars,
                value: value.ok(),
                ..Default::default()
            }];
            if kind == GAUGE {
                Data::Gauge(Gauge { data_points })
            } else {
                Data::Sum(Sum { data_points, aggregation_temporality, is_monotonic })
            }
        }
        HISTOGRAM => {
            let explicit_bounds =
                fields.list("otel.metric.bounds", |bound| bound.as_f64().unwrap_or(f64::INFINITY));
            let bucket_counts = fields.list("otel.metric.buckets", nanos_of);
            let data_points = vec![HistogramDataPoint {
                attributes: fields.into_attributes(),
                start_time_unix_nano,
                time_unix_nano,
                count,
                sum,
                bucket_counts,
                explicit_bounds,
                exemplars,
                min,
                max,
                ..Default::default()
            }];
            Data::Histogram(Histogram { data_points, aggregation_temporality })
        }
        EXPONENTIAL_HISTOGRAM => {
            let mut buckets = |name| {
                let json = fields.json(name)?;
                let counts = json["counts"].as_array()?;
                Some(Buckets {
                    offset: json["offset"].as_i64()?.try_into().ok()?,
                    bucket_counts: counts.iter().map(nanos_of).collect(),
                })
            };
            let positive = buckets("otel.metric.positive");
            let negative = buckets("otel.metric.negative");
            let data_points = vec![ExponentialHistogramDataPoint {
                start_time_unix_nano,
                time_unix_nano,
                count,
                sum,
                scale: fields.parsed("otel.metric.scale").unwrap_or_default(),
                zero_count: fields.parsed("otel.metric.zero_count").unwrap_or_default(),
                positive,
                negative,
                exemplars,
                min,
                max,
                zero_threshold: fields.parsed("otel.metric.zero_threshold").unwrap_or_default(),
                attributes: fields.into_attributes(),
                ..Default::default()
            }];
            Data::ExponentialHistogram(ExponentialHistogram { data_points, aggregation_temporality })
        }
        SUMMARY => {
            let quantile_values = fields.list("otel.metric.quantiles", |pair| ValueAtQuantile {
                quantile: pair[0].as_f64().unwrap_or_default(),
                value: pair[1].as_f64().unwrap_or_default(),
            });
            let data_points = vec![SummaryDataPoint {
                attributes: fields.into_attributes(),
                start_time_unix_nano,
                time_unix_nano,
                count,
                sum: sum.unwrap_or_default(),
                quantile_values,
                ..Default::default()
            }];
            Data::Summary(Summary { data_points })
        }
        _ => return None,
    };
    Some(Metric { name: entry.event.clone(), unit, data: Some(data), ..Default::default() })
}

/// The tables that the profiles of a request share. The first entry of each stands for none.
struct Dictionary {
    tables: ProfilesDictionary,
    strings: BTreeMap<String, i32>,
    /// Locations by the name of their function.
    locations: BTreeMap<String, i32>,
}

/// Append `item` to `table` and return its index.
fn push<T>(table: &mut Vec<T>, item: T) -> i32 {
    let index = i32::try_from(table.len()).expect("a ring holds fewer than 2^31 bytes");
    table.push(item);
    index
}

impl Dictionary {
    fn new() -> Self {
        Self {
            tables: ProfilesDictionary {
                mapping_table: vec![Default::default()],
                location_table: vec![Location::default()],
                function_table: vec![Function::default()],
                link_table: vec![Link::default()],
                string_table: vec![String::new()],
                attribute_table: vec![KeyValueAndUnit::default()],
                stack_table: vec![Stack::default()],
            },
            strings: BTreeMap::from([(String::new(), 0)]),
            locations: BTreeMap::new(),
        }
    }

    fn string(&mut self, text: &str) -> i32 {
        if let Some(index) = self.strings.get(text) {
            return *index;
        }
        let index = push(&mut self.tables.string_table, text.to_owned());
        self.strings.insert(text.to_owned(), index);
        index
    }

    fn location(&mut self, function: &str) -> i32 {
        if let Some(index) = self.locations.get(function) {
            return *index;
        }
        let name_strindex = self.string(function);
        let function_index =
            push(&mut self.tables.function_table, Function { name_strindex, ..Default::default() });
        let lines = vec![Line { function_index, ..Default::default() }];
        let index =
            push(&mut self.tables.location_table, Location { lines, ..Default::default() });
        self.locations.insert(function.to_owned(), index);
        index
    }

    /// The sample of one line of folded stacks.
    fn sample(&mut self, line: &str, link_index: i32) -> Option<Sample> {
        let (frames, value) = line.rsplit_once(' ')?;
        let value = value.parse().ok()?;
        let frames = frames.split(';').filter(|frame| !frame.is_empty());
        // OTLP lists the innermost frame first.
        let location_indices: Vec<_> = frames.rev().map(|frame| self.location(frame)).collect();
        let stack_index = if location_indices.is_empty() {
            0
        } else {
            push(&mut self.tables.stack_table, Stack { location_indices })
        };
        Some(Sample { stack_index, link_index, values: vec![value], ..Default::default() })
    }

    fn profile(&mut self, entry: &TelemetryEntry, mut fields: Fields) -> Profile {
        let link_index = if entry.trace_id.is_some() {
            let link = Link { trace_id: trace_id(entry), ..Default::default() };
            push(&mut self.tables.link_table, link)
        } else {
            0
        };
        let stacks = fields.text("otel.profile.stacks");
        let sample_type = ValueType {
            type_strindex: self.string(&entry.event),
            unit_strindex: self.string(&fields.text("otel.profile.unit")),
        };
        Profile {
            sample_type: Some(sample_type),
            samples: stacks.lines().filter_map(|line| self.sample(line, link_index)).collect(),
            time_unix_nano: fields.nanos("otel.time_unix_nano"),
            duration_nano: fields.nanos("otel.duration_nano"),
            profile_id: fields.bytes("otel.profile.id"),
            original_payload_format: fields.text("otel.profile.original_payload_format"),
            original_payload: fields.bytes("otel.profile.original_payload"),
            attribute_indices: fields
                .into_attributes()
                .into_iter()
                .map(|KeyValue { key, value, .. }| {
                    let key_strindex = self.string(&key);
                    let attribute = KeyValueAndUnit { key_strindex, value, ..Default::default() };
                    push(&mut self.tables.attribute_table, attribute)
                })
                .collect(),
            ..Default::default()
        }
    }
}

/// The binary Protobuf form of `request`, compressed with Zstandard.
pub fn zstd_protobuf(request: &OtlpRequest) -> Vec<u8> {
    compress_to_vec(request.to_protobuf().as_slice(), CompressionLevel::Fastest)
}

/// How many records the receiver rejected, as `answer` to an export request of `signal` over HTTP says it. It counts data points of metrics, of which each record is one.
pub fn rejected(signal: OtelSignalKind, answer: &[u8]) -> u64 {
    let rejected = match signal {
        OtelSignalKind::Traces => ExportTraceServiceResponse::decode(answer)
            .map(|answer| answer.partial_success.map(|partial| partial.rejected_spans)),
        OtelSignalKind::Metrics => ExportMetricsServiceResponse::decode(answer)
            .map(|answer| answer.partial_success.map(|partial| partial.rejected_data_points)),
        OtelSignalKind::Logs => ExportLogsServiceResponse::decode(answer)
            .map(|answer| answer.partial_success.map(|partial| partial.rejected_log_records)),
        OtelSignalKind::Profiles => ExportProfilesServiceResponse::decode(answer)
            .map(|answer| answer.partial_success.map(|partial| partial.rejected_profiles)),
    };
    // Some receivers answer with JSON or text whatever they were asked in. Such an answer says no more than its status.
    rejected.ok().flatten().and_then(|count| count.try_into().ok()).unwrap_or_default()
}
