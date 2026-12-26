//! Turns OTLP export requests into [`TelemetryEntry`] records: one for each span, log record, metric data point and profile.

use std::collections::BTreeMap;

use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;
use fabric_traits::{FabricError, FabricResult};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::profiles::v1development::ExportProfilesServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::metrics::v1::metric::Data;
use opentelemetry_proto::tonic::metrics::v1::{AggregationTemporality, Exemplar, exemplar, number_data_point};
use opentelemetry_proto::tonic::profiles::v1development::{Profile, ProfilesDictionary, Sample};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::status::StatusCode;
use prost::Message;
use serde_json::json;

use crate::TelemetryEntry;

/// First severity number of the OpenTelemetry log data model that means an error.
pub(crate) const SEVERITY_ERROR: i32 = 17;

/// `service.name` of a resource that has none, as the OpenTelemetry resource conventions give it.
pub(crate) const UNKNOWN_SERVICE: &str = "unknown_service";

/// Values of `otel.metric.kind`, which says what the data points of a metric are.
pub(crate) const GAUGE: &str = "gauge";
pub(crate) const SUM: &str = "sum";
pub(crate) const HISTOGRAM: &str = "histogram";
pub(crate) const EXPONENTIAL_HISTOGRAM: &str = "exponential_histogram";
pub(crate) const SUMMARY: &str = "summary";

/// What the receiver knows about the sender. It overrides what the sender says about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SenderStamp {
    /// Session the records are filed under, which `fabric explain` filters by.
    pub session_id: Option<String>,
    /// Canonical resource attributes. They replace an attribute of the same name from the resource, the scope or the record.
    pub attributes: BTreeMap<String, String>,
}

/// Path that OTLP over HTTP has for the export requests of `signal`.
pub const fn http_path(signal: OtelSignalKind) -> &'static str {
    match signal {
        OtelSignalKind::Traces => "/v1/traces",
        OtelSignalKind::Metrics => "/v1/metrics",
        OtelSignalKind::Logs => "/v1/logs",
        OtelSignalKind::Profiles => "/v1development/profiles",
    }
}

/// An OTLP export request of one of the four signals.
#[derive(Debug, Clone, PartialEq)]
pub enum OtlpRequest {
    Traces(ExportTraceServiceRequest),
    Metrics(ExportMetricsServiceRequest),
    Logs(ExportLogsServiceRequest),
    Profiles(ExportProfilesServiceRequest),
}

impl OtlpRequest {
    /// Decode the binary Protobuf form of the export request of `signal`.
    pub fn from_protobuf(signal: OtelSignalKind, bytes: &[u8]) -> FabricResult<Self> {
        match signal {
            OtelSignalKind::Traces => ExportTraceServiceRequest::decode(bytes).map(Self::Traces),
            OtelSignalKind::Metrics => ExportMetricsServiceRequest::decode(bytes).map(Self::Metrics),
            OtelSignalKind::Logs => ExportLogsServiceRequest::decode(bytes).map(Self::Logs),
            OtelSignalKind::Profiles => {
                ExportProfilesServiceRequest::decode(bytes).map(Self::Profiles)
            }
        }
        .map_err(|e| FabricError::InvalidState(format!("decode OTLP request: {e}")))
    }

    /// The binary Protobuf form of the request.
    pub fn to_protobuf(&self) -> Vec<u8> {
        match self {
            Self::Traces(request) => request.encode_to_vec(),
            Self::Metrics(request) => request.encode_to_vec(),
            Self::Logs(request) => request.encode_to_vec(),
            Self::Profiles(request) => request.encode_to_vec(),
        }
    }

    /// The records of the request, in its order, filed as `stamp` says.
    pub fn into_entries(self, stamp: &SenderStamp) -> Vec<TelemetryEntry> {
        let mut out = Records { stamp, received: BootTime::now(), entries: Vec::new() };
        match self {
            Self::Traces(request) => out.traces(request),
            Self::Metrics(request) => out.metrics(request),
            Self::Logs(request) => out.logs(request),
            Self::Profiles(request) => out.profiles(request),
        }
        out.entries
    }
}

/// Attributes and service name shared by the records of one scope of one resource.
struct Origin {
    component: String,
    attributes: BTreeMap<String, String>,
}

impl Origin {
    fn new(resource: Option<&Resource>, scope: Option<&InstrumentationScope>, strings: &[String]) -> Self {
        let mut attributes = BTreeMap::new();
        if let Some(resource) = resource {
            add_attributes(&mut attributes, &resource.attributes, strings);
        }
        let component =
            attributes.get("service.name").cloned().unwrap_or_else(|| UNKNOWN_SERVICE.to_owned());
        if let Some(scope) = scope {
            add_attributes(&mut attributes, &scope.attributes, strings);
            add_text(&mut attributes, "otel.scope.name", &scope.name);
            add_text(&mut attributes, "otel.scope.version", &scope.version);
        }
        Self { component, attributes }
    }
}

struct Records<'a> {
    stamp: &'a SenderStamp,
    received: BootTime,
    entries: Vec<TelemetryEntry>,
}

/// One record before it is stamped.
struct Record<'a> {
    signal: OtelSignalKind,
    trace_id: &'a [u8],
    event: String,
    is_error: bool,
    attributes: BTreeMap<String, String>,
}

impl Records<'_> {
    fn push(&mut self, origin: &Origin, record: Record<'_>) {
        let mut attributes = record.attributes;
        attributes.extend(self.stamp.attributes.clone());
        self.entries.push(TelemetryEntry {
            signal: record.signal,
            timestamp_boot: self.received,
            trace_id: trace_id(record.trace_id),
            session_id: self.stamp.session_id.clone(),
            component: origin.component.clone(),
            event: record.event,
            is_error: record.is_error,
            attributes,
        });
    }

    fn traces(&mut self, request: ExportTraceServiceRequest) {
        for group in request.resource_spans {
            for scope in group.scope_spans {
                let origin = Origin::new(group.resource.as_ref(), scope.scope.as_ref(), &[]);
                for span in scope.spans {
                    let mut attributes = origin.attributes.clone();
                    add_attributes(&mut attributes, &span.attributes, &[]);
                    add_bytes(&mut attributes, "otel.span_id", &span.span_id);
                    add_bytes(&mut attributes, "otel.parent_span_id", &span.parent_span_id);
                    add_text(&mut attributes, "otel.trace_state", &span.trace_state);
                    add_text(&mut attributes, "otel.span_kind", span.kind().as_str_name());
                    add_time(&mut attributes, "otel.start_time_unix_nano", span.start_time_unix_nano);
                    add_time(&mut attributes, "otel.end_time_unix_nano", span.end_time_unix_nano);
                    let events: Vec<_> = span
                        .events
                        .iter()
                        .map(|event| {
                            json!({
                                "name": event.name,
                                "time_unix_nano": event.time_unix_nano,
                                "attributes": object(&event.attributes, &[]),
                            })
                        })
                        .collect();
                    add_list(&mut attributes, "otel.events", events);
                    let links: Vec<_> = span
                        .links
                        .iter()
                        .map(|link| {
                            json!({
                                "trace_id": hex(&link.trace_id),
                                "span_id": hex(&link.span_id),
                                "attributes": object(&link.attributes, &[]),
                            })
                        })
                        .collect();
                    add_list(&mut attributes, "otel.links", links);
                    let mut is_error = false;
                    if let Some(status) = &span.status {
                        is_error = status.code() == StatusCode::Error;
                        add_text(&mut attributes, "otel.status_code", status.code().as_str_name());
                        add_text(&mut attributes, "otel.status_description", &status.message);
                    }
                    self.push(
                        &origin,
                        Record {
                            signal: OtelSignalKind::Traces,
                            trace_id: &span.trace_id,
                            event: span.name,
                            is_error,
                            attributes,
                        },
                    );
                }
            }
        }
    }

    fn logs(&mut self, request: ExportLogsServiceRequest) {
        for group in request.resource_logs {
            for scope in group.scope_logs {
                let origin = Origin::new(group.resource.as_ref(), scope.scope.as_ref(), &[]);
                for log in scope.log_records {
                    let mut attributes = origin.attributes.clone();
                    add_attributes(&mut attributes, &log.attributes, &[]);
                    let body = log.body.as_ref().map(|body| text(body, &[])).unwrap_or_default();
                    add_text(&mut attributes, "otel.log.body", &body);
                    add_text(&mut attributes, "otel.log.severity_text", &log.severity_text);
                    attributes
                        .insert("otel.log.severity_number".into(), log.severity_number.to_string());
                    add_time(&mut attributes, "otel.time_unix_nano", log.time_unix_nano);
                    add_time(
                        &mut attributes,
                        "otel.observed_time_unix_nano",
                        log.observed_time_unix_nano,
                    );
                    add_bytes(&mut attributes, "otel.span_id", &log.span_id);
                    self.push(
                        &origin,
                        Record {
                            signal: OtelSignalKind::Logs,
                            trace_id: &log.trace_id,
                            event: if log.event_name.is_empty() { body } else { log.event_name },
                            is_error: log.severity_number >= SEVERITY_ERROR,
                            attributes,
                        },
                    );
                }
            }
        }
    }

    fn metrics(&mut self, request: ExportMetricsServiceRequest) {
        for group in request.resource_metrics {
            for scope in group.scope_metrics {
                let origin = Origin::new(group.resource.as_ref(), scope.scope.as_ref(), &[]);
                for metric in scope.metrics {
                    let Some(data) = metric.data else { continue };
                    let kind = kind(&data);
                    for point in points(data) {
                        let mut attributes = origin.attributes.clone();
                        add_attributes(&mut attributes, &point.attributes, &[]);
                        attributes.extend(kind.clone());
                        attributes.extend(point.values);
                        add_text(&mut attributes, "otel.metric.unit", &metric.unit);
                        add_time(
                            &mut attributes,
                            "otel.start_time_unix_nano",
                            point.start_time_unix_nano,
                        );
                        add_time(&mut attributes, "otel.time_unix_nano", point.time_unix_nano);
                        let exemplars: Vec<_> = point.exemplars.iter().map(exemplar_json).collect();
                        add_list(&mut attributes, "otel.metric.exemplars", exemplars);
                        let linked = point
                            .exemplars
                            .iter()
                            .map(|exemplar| exemplar.trace_id.as_slice())
                            .find(|id| trace_id(id).is_some());
                        self.push(
                            &origin,
                            Record {
                                signal: OtelSignalKind::Metrics,
                                trace_id: linked.unwrap_or_default(),
                                event: metric.name.clone(),
                                is_error: false,
                                attributes,
                            },
                        );
                    }
                }
            }
        }
    }

    fn profiles(&mut self, request: ExportProfilesServiceRequest) {
        let dictionary = request.dictionary.unwrap_or_default();
        let strings = &dictionary.string_table;
        for group in request.resource_profiles {
            for scope in group.scope_profiles {
                let origin = Origin::new(group.resource.as_ref(), scope.scope.as_ref(), strings);
                for profile in scope.profiles {
                    let mut attributes = origin.attributes.clone();
                    add_indexed(&mut attributes, &profile.attribute_indices, &dictionary);
                    add_bytes(&mut attributes, "otel.profile.id", &profile.profile_id);
                    add_time(&mut attributes, "otel.time_unix_nano", profile.time_unix_nano);
                    add_time(&mut attributes, "otel.duration_nano", profile.duration_nano);
                    let sample_type = profile.sample_type.unwrap_or_default();
                    let name = at(strings, sample_type.type_strindex).cloned().unwrap_or_default();
                    if let Some(unit) = at(strings, sample_type.unit_strindex) {
                        add_text(&mut attributes, "otel.profile.unit", unit);
                    }
                    add_text(
                        &mut attributes,
                        "otel.profile.stacks",
                        &folded_stacks(&profile, &dictionary),
                    );
                    add_text(
                        &mut attributes,
                        "otel.profile.original_payload_format",
                        &profile.original_payload_format,
                    );
                    add_bytes(
                        &mut attributes,
                        "otel.profile.original_payload",
                        &profile.original_payload,
                    );
                    let linked = profile
                        .samples
                        .iter()
                        .filter_map(|sample| at(&dictionary.link_table, sample.link_index))
                        .map(|link| link.trace_id.as_slice())
                        .find(|id| trace_id(id).is_some());
                    self.push(
                        &origin,
                        Record {
                            signal: OtelSignalKind::Profiles,
                            trace_id: linked.unwrap_or_default(),
                            event: name,
                            is_error: false,
                            attributes,
                        },
                    );
                }
            }
        }
    }
}

/// A data point of any kind of metric.
struct Point {
    attributes: Vec<KeyValue>,
    start_time_unix_nano: u64,
    time_unix_nano: u64,
    exemplars: Vec<Exemplar>,
    values: Vec<(String, String)>,
}

/// The value of a data point as an attribute of the record.
fn value(name: &str, value: impl ToString) -> (String, String) {
    (format!("otel.metric.{name}"), value.to_string())
}

/// What the points of `data` are, as attributes of their records.
fn kind(data: &Data) -> Vec<(String, String)> {
    let temporality = |number: i32| {
        // A number that the protocol does not define is as good as none.
        let known = AggregationTemporality::try_from(number).unwrap_or_default();
        value("temporality", known.as_str_name())
    };
    match data {
        Data::Gauge(_) => vec![value("kind", GAUGE)],
        Data::Sum(sum) => vec![
            value("kind", SUM),
            temporality(sum.aggregation_temporality),
            value("is_monotonic", sum.is_monotonic),
        ],
        Data::Histogram(histogram) => {
            vec![value("kind", HISTOGRAM), temporality(histogram.aggregation_temporality)]
        }
        Data::ExponentialHistogram(histogram) => {
            vec![value("kind", EXPONENTIAL_HISTOGRAM), temporality(histogram.aggregation_temporality)]
        }
        Data::Summary(_) => vec![value("kind", SUMMARY)],
    }
}

fn points(data: Data) -> Vec<Point> {
    let number = |point: opentelemetry_proto::tonic::metrics::v1::NumberDataPoint| Point {
        values: match point.value {
            // With a fraction or an exponent even when it is whole, which tells it from an integer.
            Some(number_data_point::Value::AsDouble(number)) => vec![value("value", format!("{number:?}"))],
            Some(number_data_point::Value::AsInt(number)) => vec![value("value", number)],
            None => Vec::new(),
        },
        attributes: point.attributes,
        start_time_unix_nano: point.start_time_unix_nano,
        time_unix_nano: point.time_unix_nano,
        exemplars: point.exemplars,
    };
    let summary = |count: u64, sum: Option<f64>, min: Option<f64>, max: Option<f64>| {
        let mut values = vec![value("count", count)];
        values.extend(sum.map(|sum| value("sum", sum)));
        values.extend(min.map(|min| value("min", min)));
        values.extend(max.map(|max| value("max", max)));
        values
    };
    match data {
        Data::Gauge(gauge) => gauge.data_points.into_iter().map(number).collect(),
        Data::Sum(sum) => sum.data_points.into_iter().map(number).collect(),
        Data::Histogram(histogram) => histogram
            .data_points
            .into_iter()
            .map(|point| {
                let mut values = summary(point.count, point.sum, point.min, point.max);
                values.push(value("bounds", json!(point.explicit_bounds)));
                values.push(value("buckets", json!(point.bucket_counts)));
                Point {
                    attributes: point.attributes,
                    start_time_unix_nano: point.start_time_unix_nano,
                    time_unix_nano: point.time_unix_nano,
                    exemplars: point.exemplars,
                    values,
                }
            })
            .collect(),
        Data::ExponentialHistogram(histogram) => histogram
            .data_points
            .into_iter()
            .map(|point| {
                let mut values = summary(point.count, point.sum, point.min, point.max);
                values.push(value("scale", point.scale));
                values.push(value("zero_count", point.zero_count));
                values.push(value("zero_threshold", point.zero_threshold));
                for (name, buckets) in [("positive", point.positive), ("negative", point.negative)] {
                    if let Some(buckets) = buckets {
                        let buckets =
                            json!({"offset": buckets.offset, "counts": buckets.bucket_counts});
                        values.push(value(name, buckets));
                    }
                }
                Point {
                    attributes: point.attributes,
                    start_time_unix_nano: point.start_time_unix_nano,
                    time_unix_nano: point.time_unix_nano,
                    exemplars: point.exemplars,
                    values,
                }
            })
            .collect(),
        Data::Summary(data) => data
            .data_points
            .into_iter()
            .map(|point| {
                let mut values = summary(point.count, Some(point.sum), None, None);
                let quantiles: Vec<_> =
                    point.quantile_values.iter().map(|q| json!([q.quantile, q.value])).collect();
                values.push(value("quantiles", json!(quantiles)));
                Point {
                    attributes: point.attributes,
                    start_time_unix_nano: point.start_time_unix_nano,
                    time_unix_nano: point.time_unix_nano,
                    exemplars: Vec::new(),
                    values,
                }
            })
            .collect(),
    }
}

fn exemplar_json(exemplar: &Exemplar) -> serde_json::Value {
    json!({
        "trace_id": hex(&exemplar.trace_id),
        "span_id": hex(&exemplar.span_id),
        "time_unix_nano": exemplar.time_unix_nano,
        "value": match exemplar.value {
            Some(exemplar::Value::AsDouble(number)) => json!(number),
            Some(exemplar::Value::AsInt(number)) => json!(number),
            None => serde_json::Value::Null,
        },
        "attributes": object(&exemplar.filtered_attributes, &[]),
    })
}

/// One line for each sample: its frames from the outermost to the innermost, separated by `;`, and its value.
fn folded_stacks(profile: &Profile, dictionary: &ProfilesDictionary) -> String {
    let mut out = String::new();
    for sample in &profile.samples {
        let frames = frames(sample, dictionary);
        // A sample without values stands for one observation at each of its timestamps.
        let total = if sample.values.is_empty() {
            i64::try_from(sample.timestamps_unix_nano.len()).unwrap_or(i64::MAX)
        } else {
            sample.values.iter().fold(0i64, |sum, value| sum.saturating_add(*value))
        };
        out.push_str(&format!("{} {total}\n", frames.join(";")));
    }
    out
}

fn frames(sample: &Sample, dictionary: &ProfilesDictionary) -> Vec<String> {
    let Some(stack) = at(&dictionary.stack_table, sample.stack_index) else {
        return Vec::new();
    };
    let mut frames: Vec<String> = stack
        .location_indices
        .iter()
        .filter_map(|&index| at(&dictionary.location_table, index))
        .flat_map(|location| {
            let named: Vec<String> = location
                .lines
                .iter()
                .filter_map(|line| at(&dictionary.function_table, line.function_index))
                .filter_map(|function| at(&dictionary.string_table, function.name_strindex))
                .cloned()
                .collect();
            if named.is_empty() { vec![format!("0x{:x}", location.address)] } else { named }
        })
        .collect();
    // OTLP lists the innermost frame first.
    frames.reverse();
    frames
}

fn at<T>(table: &[T], index: i32) -> Option<&T> {
    usize::try_from(index).ok().and_then(|index| table.get(index))
}

/// `bytes` as a trace id, or `None` for one that is absent or invalid (all zero or of another length).
fn trace_id(bytes: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(bytes).ok().filter(|id| *id != [0; 16])
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn key<'a>(attribute: &'a KeyValue, strings: &'a [String]) -> &'a str {
    if attribute.key.is_empty() {
        at(strings, attribute.key_strindex).map(String::as_str).unwrap_or_default()
    } else {
        &attribute.key
    }
}

fn json_value(value: &AnyValue, strings: &[String]) -> serde_json::Value {
    match &value.value {
        None => serde_json::Value::Null,
        Some(Value::StringValue(text)) => json!(text),
        Some(Value::BoolValue(flag)) => json!(flag),
        Some(Value::IntValue(number)) => json!(number),
        Some(Value::DoubleValue(number)) => json!(number),
        Some(Value::BytesValue(bytes)) => json!(hex(bytes)),
        Some(Value::ArrayValue(array)) => {
            array.values.iter().map(|value| json_value(value, strings)).collect()
        }
        Some(Value::KvlistValue(list)) => object(&list.values, strings),
        Some(Value::StringValueStrindex(index)) => json!(at(strings, *index)),
    }
}

fn object(attributes: &[KeyValue], strings: &[String]) -> serde_json::Value {
    let members = attributes.iter().map(|attribute| {
        let value = attribute.value.as_ref().map(|value| json_value(value, strings));
        (key(attribute, strings).to_owned(), value.unwrap_or_default())
    });
    serde_json::Value::Object(members.collect())
}

/// Text as it is, bytes as hexadecimal digits, anything else as JSON.
fn text(value: &AnyValue, strings: &[String]) -> String {
    match json_value(value, strings) {
        serde_json::Value::String(text) => text,
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn add_attributes(out: &mut BTreeMap<String, String>, attributes: &[KeyValue], strings: &[String]) {
    for attribute in attributes {
        let value = attribute.value.as_ref().map(|value| text(value, strings)).unwrap_or_default();
        out.insert(key(attribute, strings).to_owned(), value);
    }
}

fn add_indexed(out: &mut BTreeMap<String, String>, indices: &[i32], dictionary: &ProfilesDictionary) {
    let strings = &dictionary.string_table;
    for attribute in indices.iter().filter_map(|&index| at(&dictionary.attribute_table, index)) {
        if let (Some(key), Some(value)) = (at(strings, attribute.key_strindex), &attribute.value) {
            out.insert(key.clone(), text(value, strings));
        }
    }
}

fn add_text(out: &mut BTreeMap<String, String>, name: &str, value: &str) {
    if !value.is_empty() {
        out.insert(name.to_owned(), value.to_owned());
    }
}

fn add_bytes(out: &mut BTreeMap<String, String>, name: &str, value: &[u8]) {
    add_text(out, name, &hex(value));
}

fn add_time(out: &mut BTreeMap<String, String>, name: &str, unix_nano: u64) {
    if unix_nano != 0 {
        out.insert(name.to_owned(), unix_nano.to_string());
    }
}

fn add_list(out: &mut BTreeMap<String, String>, name: &str, list: Vec<serde_json::Value>) {
    if !list.is_empty() {
        out.insert(name.to_owned(), serde_json::Value::Array(list).to_string());
    }
}
