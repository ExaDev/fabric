#![forbid(unsafe_code)]
//! Telemetry of a Fabric host without an external collector: a ring of the four OpenTelemetry signals on disk ([`store`]), a receiver for OTLP exporters ([`receiver`]), an OpenTelemetry SDK that records into the ring ([`sdk`]) and an export to an attested collector ([`attested`]).

pub mod attested;
pub mod decode;
pub mod encode;
pub mod receiver;
pub mod sdk;
pub mod store;

use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use attested::{AttestedOtlpExporter, AttestedOtlpMtlsClient, AttestedOtlpMtlsServer, OtlpIdentity};
pub use store::{ExportBatch, ExportProgress, OtelRingStore};

/// Structured 4-signal telemetry envelope stored inside circular ring buffers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct TelemetryEntry {
    #[n(1)]
    pub signal: OtelSignalKind,
    #[n(2)]
    pub timestamp_boot: BootTime,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub trace_id: Option<[u8; 16]>,
    #[n(4)]
    pub session_id: Option<String>,
    #[n(5)]
    pub component: String,
    #[n(6)]
    pub event: String,
    #[n(7)]
    pub is_error: bool,
    #[n(8)]
    pub attributes: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use fabric_traits::ExplainQuerySource;

    #[tokio::test]
    async fn o1_circular_ring_wrap_and_error_preserving_retention() {
        let dir = tempfile::tempdir().unwrap();
        let store = OtelRingStore::open(dir.path(), 16).unwrap();

        let err_trace = [0xeeu8; 16];
        store
            .record_structured(
                OtelSignalKind::Traces,
                Some(err_trace),
                Some("sess-1"),
                "fabric-vmm",
                "fatal_trap",
                true,
                BTreeMap::new(),
            )
            .await
            .unwrap();

        // Insert 200 normal trace records into a 16-slot ring; verify ring stays capped and error survives!
        for i in 0..200u32 {
            let mut tid = [0u8; 16];
            tid[0..4].copy_from_slice(&i.to_le_bytes());
            store
                .record_structured(
                    OtelSignalKind::Traces,
                    Some(tid),
                    Some("sess-1"),
                    "fabric-cli",
                    "normal_span",
                    false,
                    BTreeMap::new(),
                )
                .await
                .unwrap();
        }

        let (len, total, dropped) = store.ring_stats(OtelSignalKind::Traces).await.unwrap();
        assert_eq!(len, 16);
        assert_eq!(total, 201);
        assert_eq!(dropped, 185);
        assert_eq!(store.query_trace_fanout(err_trace).await.unwrap().len(), 1);

        // Emit across all 4 signals under one trace_id and verify reload from disk.
        let causal_trace = [0xaa; 16];
        for sig in [
            OtelSignalKind::Traces,
            OtelSignalKind::Metrics,
            OtelSignalKind::Logs,
            OtelSignalKind::Profiles,
        ] {
            store
                .record_structured(
                    sig,
                    Some(causal_trace),
                    Some("sess-2"),
                    "fabric-node",
                    "causal_event",
                    false,
                    BTreeMap::new(),
                )
                .await
                .unwrap();
        }
        drop(store);

        let reloaded = OtelRingStore::open(dir.path(), 16).unwrap();
        assert_eq!(
            reloaded
                .query_trace_fanout(causal_trace)
                .await
                .unwrap()
                .len(),
            4
        );
        assert!(reloaded.export_batch_qos_p4(10).await.unwrap() <= 10);
    }
}
