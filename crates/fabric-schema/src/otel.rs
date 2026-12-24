//! 1:1 OpenTelemetry descriptors & W3C traceparent propagation types.
//!
//! Strictly API/descriptor-only (zero OTLP SDK dependency); concrete exporters
//! live exclusively inside `fabric-otel`.

use crate::SchemaError;
use crate::identity::{encode_hex, decode_hex};
use crate::clock::BootTime;
use crate::resources::{
    AggregationSemantics, MetricPolarity, MetricRole, ResourceScope, SourceClass,
};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The four unified OTel signals carried by `fabric-otel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum OtelSignalKind {
    #[n(0)]
    Traces,
    #[n(1)]
    Metrics,
    #[n(2)]
    Logs,
    #[n(3)]
    Profiles,
}

/// Compile-time descriptor emitted 1:1 for every `#[fabric(...)]` field.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OtelMetricDescriptor {
    pub field_name: &'static str,
    pub metric_name: &'static str,
    pub unit: &'static str,
    pub scope: ResourceScope,
    pub aggregation: AggregationSemantics,
    pub role: MetricRole,
    pub polarity: MetricPolarity,
    /// EWMA sampling window in milliseconds, between 500 ms and 10 s.
    pub window_ms: u64,
    /// How long a consumer may use a received sample, in milliseconds, before it expires without any message.
    pub freshness_ttl_ms: u64,
    pub source_class: SourceClass,
    pub delta_publish: f64,
    pub exemplar_attribute: Option<&'static str>,
}

impl OtelMetricDescriptor {
    /// Deadline on the consumer's own boot clock after which a sample it received at `received_at` is stale.
    pub const fn expires_at(&self, received_at: BootTime) -> BootTime {
        received_at.saturating_add_ms(self.freshness_ttl_ms)
    }
}

/// Canonical OTel Resource descriptor attached to spans, metrics, logs, and profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct OtelResourceDescriptor {
    #[n(1)]
    pub service_name: String,
    #[n(2)]
    pub host_id_hex: String,
    #[n(3)]
    pub fabric_id_hex: String,
    #[n(4)]
    pub runtime_id: String,
    #[n(5)]
    pub entity_id_hex: Option<String>,
    #[n(6)]
    pub host_ownership: Option<String>,
    #[n(7)]
    pub cvm_tee_type: Option<String>,
    #[n(8)]
    pub attributes: BTreeMap<String, String>,
}

/// W3C TraceContext (`traceparent`, `tracestate`, `baggage`) propagated on every RPC & stream open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct W3cTraceContext {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub trace_id: [u8; 16],
    #[cbor(n(2), with = "minicbor::bytes")]
    pub span_id: [u8; 8],
    #[n(3)]
    pub trace_flags: u8,
    #[n(4)]
    pub tracestate: Option<String>,
    #[n(5)]
    pub baggage: Vec<(String, String)>,
}

impl W3cTraceContext {
    /// Format as standard W3C `00-<32hex>-<16hex>-<2hex>` string.
    pub fn to_traceparent(&self) -> String {
        format!(
            "00-{}-{}-{}",
            encode_hex(&self.trace_id),
            encode_hex(&self.span_id),
            encode_hex(&[self.trace_flags])
        )
    }

    /// Parse standard version `00` W3C `traceparent` header.
    pub fn from_traceparent(raw: &str) -> Result<Self, SchemaError> {
        let mut parts = raw.trim().split('-');
        let ver = parts.next().ok_or(SchemaError::InvalidTraceparent)?;
        let trace_hex = parts.next().ok_or(SchemaError::InvalidTraceparent)?;
        let span_hex = parts.next().ok_or(SchemaError::InvalidTraceparent)?;
        let flags_hex = parts.next().ok_or(SchemaError::InvalidTraceparent)?;
        if parts.next().is_some() || ver != "00" {
            return Err(SchemaError::InvalidTraceparent);
        }
        let trace_id = decode_hex::<16>(trace_hex)?;
        let span_id = decode_hex::<8>(span_hex)?;
        let flags = decode_hex::<1>(flags_hex)?;
        if trace_id == [0u8; 16] || span_id == [0u8; 8] {
            return Err(SchemaError::InvalidTraceparent);
        }
        Ok(Self {
            trace_id,
            span_id,
            trace_flags: flags[0],
            tracestate: None,
            baggage: Vec::new(),
        })
    }
}
