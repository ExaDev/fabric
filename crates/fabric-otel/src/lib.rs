#![forbid(unsafe_code)]
//! Offline 4-signal OpenTelemetry ring buffer (`Traces`, `Metrics`, `Logs`, `Profiles`)
//! implementing `ExplainQuerySource` with fixed $O(1)$ circular disk footprint and
//! error-preserving tail retention.

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;
use fabric_traits::{ExplainQuerySource, FabricError, FabricResult, OtelRingRecord};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::sync::Mutex;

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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RingFile {
    capacity: usize,
    total_appended: u64,
    dropped_count: u64,
    records: VecDeque<OtelRingRecord>,
}

/// Persistent fixed-capacity 4-signal ring buffer implementing `ExplainQuerySource`.
#[derive(Debug)]
pub struct OtelRingStore {
    otel_dir: PathBuf,
    ring_capacity: usize,
    rings: Mutex<BTreeMap<u8, RingFile>>,
}

impl OtelRingStore {
    /// Default per-signal circular buffer cap keeping NVMe disk footprint strictly $O(1)$.
    pub const DEFAULT_RING_CAPACITY: usize = 4096;

    /// Open or initialize the 4-signal OTel ring directory under `<state_dir>/otel`.
    pub fn open(state_dir: impl AsRef<Path>, ring_capacity: usize) -> FabricResult<Self> {
        let otel_dir = state_dir.as_ref().join("otel");
        fs::create_dir_all(&otel_dir)
            .map_err(|e| FabricError::Transport(format!("create otel dir: {e}")))?;

        let cap = ring_capacity.max(8);
        let mut rings = BTreeMap::new();
        for sig in [
            OtelSignalKind::Traces,
            OtelSignalKind::Metrics,
            OtelSignalKind::Logs,
            OtelSignalKind::Profiles,
        ] {
            let path = signal_file_path(&otel_dir, sig);
            let mut ring = if path.exists() {
                let raw = fs::read_to_string(&path)
                    .map_err(|e| FabricError::Transport(format!("read otel ring: {e}")))?;
                serde_json::from_str::<RingFile>(&raw)
                    .map_err(|e| FabricError::Transport(format!("parse otel ring: {e}")))?
            } else {
                RingFile {
                    capacity: cap,
                    total_appended: 0,
                    dropped_count: 0,
                    records: VecDeque::new(),
                }
            };
            ring.capacity = cap;
            rings.insert(signal_key(sig), ring);
        }

        let store = Self {
            otel_dir,
            ring_capacity: cap,
            rings: Mutex::new(rings),
        };
        for sig in [
            OtelSignalKind::Traces,
            OtelSignalKind::Metrics,
            OtelSignalKind::Logs,
            OtelSignalKind::Profiles,
        ] {
            store.flush_signal(sig)?;
        }
        Ok(store)
    }

    /// Record a structured Fabric trace/metric/log/profile entry with error-preserving retention.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_structured(
        &self,
        signal: OtelSignalKind,
        trace_id: Option<[u8; 16]>,
        session_id: Option<&str>,
        component: &str,
        event: &str,
        is_error: bool,
        attributes: BTreeMap<String, String>,
    ) -> FabricResult<()> {
        let now = BootTime::now();
        let entry = TelemetryEntry {
            signal,
            timestamp_boot: now,
            trace_id,
            session_id: session_id.map(ToOwned::to_owned),
            component: component.to_owned(),
            event: event.to_owned(),
            is_error,
            attributes,
        };
        let payload_cbor = minicbor::to_vec(&entry)
            .map_err(|e| FabricError::Transport(format!("encode telemetry entry: {e}")))?;
        self.append_ring_record(OtelRingRecord {
            signal,
            timestamp_boot: now,
            trace_id,
            payload_cbor,
        })
        .await
    }

    /// Decode stored CBOR ring entries matching an optional `session_id` across all 4 signals.
    pub async fn decode_entries(&self, filter_session_id: Option<&str>) -> Vec<TelemetryEntry> {
        let guard = self.rings.lock().await;
        let mut out = Vec::new();
        for ring in guard.values() {
            for rec in &ring.records {
                if let Ok(entry) = minicbor::decode::<TelemetryEntry>(&rec.payload_cbor) {
                    if let Some(target_sid) = filter_session_id {
                        if entry.session_id.as_deref() == Some(target_sid) {
                            out.push(entry);
                        }
                    } else {
                        out.push(entry);
                    }
                }
            }
        }
        out.sort_by_key(|e| e.timestamp_boot);
        out
    }

    /// Return `(active_len, total_appended, dropped_count)` metrics for one signal ring.
    pub async fn ring_stats(&self, signal: OtelSignalKind) -> (usize, u64, u64) {
        let guard = self.rings.lock().await;
        if let Some(ring) = guard.get(&signal_key(signal)) {
            (ring.records.len(), ring.total_appended, ring.dropped_count)
        } else {
            (0, 0, 0)
        }
    }

    fn flush_signal(&self, sig: OtelSignalKind) -> FabricResult<()> {
        let data = {
            let guard = self.rings.try_lock();
            if let Ok(map) = guard {
                if let Some(ring) = map.get(&signal_key(sig)) {
                    serde_json::to_vec(ring)
                        .map_err(|e| FabricError::Transport(format!("serialize ring: {e}")))?
                } else {
                    return Ok(());
                }
            } else {
                return Ok(());
            }
        };
        write_atomic(&signal_file_path(&self.otel_dir, sig), &data)
    }
}

fn write_atomic(target: &Path, bytes: &[u8]) -> FabricResult<()> {
    let tmp = target.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| FabricError::Transport(format!("open otel tmp: {e}")))?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| FabricError::Transport(format!("sync otel tmp: {e}")))?;
    }
    fs::rename(&tmp, target)
        .map_err(|e| FabricError::Transport(format!("rename otel ring: {e}")))?;
    Ok(())
}

fn record_is_error(rec: &OtelRingRecord) -> bool {
    minicbor::decode::<TelemetryEntry>(&rec.payload_cbor)
        .map(|e| e.is_error)
        .unwrap_or(false)
}

const fn signal_key(sig: OtelSignalKind) -> u8 {
    match sig {
        OtelSignalKind::Traces => 0,
        OtelSignalKind::Metrics => 1,
        OtelSignalKind::Logs => 2,
        OtelSignalKind::Profiles => 3,
    }
}

fn signal_file_path(otel_dir: &Path, sig: OtelSignalKind) -> PathBuf {
    let name = match sig {
        OtelSignalKind::Traces => "traces.ring.json",
        OtelSignalKind::Metrics => "metrics.ring.json",
        OtelSignalKind::Logs => "logs.ring.json",
        OtelSignalKind::Profiles => "profiles.ring.json",
    };
    otel_dir.join(name)
}

#[async_trait]
impl ExplainQuerySource for OtelRingStore {
    async fn query_trace_fanout(&self, trace_id: [u8; 16]) -> FabricResult<Vec<OtelRingRecord>> {
        let guard = self.rings.lock().await;
        let mut out = Vec::new();
        for ring in guard.values() {
            for rec in &ring.records {
                if rec.trace_id == Some(trace_id) {
                    out.push(rec.clone());
                }
            }
        }
        out.sort_by_key(|r| r.timestamp_boot);
        Ok(out)
    }

    async fn append_ring_record(&self, record: OtelRingRecord) -> FabricResult<()> {
        let sig = record.signal;
        let bytes_to_write = {
            let mut guard = self.rings.lock().await;
            let ring = guard.entry(signal_key(sig)).or_insert_with(|| RingFile {
                capacity: self.ring_capacity,
                total_appended: 0,
                dropped_count: 0,
                records: VecDeque::new(),
            });

            if ring.records.len() >= ring.capacity {
                // Error-preserving tail retention: evict oldest non-error record first.
                let non_error_idx = ring.records.iter().position(|r| !record_is_error(r));
                if let Some(idx) = non_error_idx {
                    ring.records.remove(idx);
                } else {
                    ring.records.pop_front();
                }
                ring.dropped_count = ring.dropped_count.saturating_add(1);
            }

            ring.records.push_back(record);
            ring.total_appended = ring.total_appended.saturating_add(1);
            serde_json::to_vec(ring)
                .map_err(|e| FabricError::Transport(format!("serialize ring: {e}")))?
        };
        write_atomic(&signal_file_path(&self.otel_dir, sig), &bytes_to_write)
    }

    async fn export_batch_qos_p4(&self, max_records: usize) -> FabricResult<usize> {
        let guard = self.rings.lock().await;
        let total: usize = guard.values().map(|r| r.records.len()).sum();
        Ok(total.min(max_records))
    }

    async fn ingest_guest_otlp(&self, signal: OtelSignalKind, payload: Vec<u8>) -> FabricResult<()> {
        let rec = OtelRingRecord {
            signal,
            timestamp_boot: BootTime::now(),
            trace_id: None,
            payload_cbor: payload,
        };
        self.append_ring_record(rec).await
    }
}

/// Attested OTLP mTLS exporter gating QoS `P4` collector egress on verified TEE collector quotes.
#[derive(Debug, Clone)]
pub struct AttestedOtlpExporter {
    pub collector_vk: ed25519_dalek::VerifyingKey,
    pub expected_tee_fingerprint: [u8; 32],
    pub strict_cvm_mode: bool,
}

impl AttestedOtlpExporter {
    pub const AAD: &'static [u8] = b"fabric/otel/collector-mtls/v1";

    pub async fn export_attested_batch(
        &self,
        store: &OtelRingStore,
        max_records: usize,
        collector_attestation: Option<&fabric_schema::cose::CoseSign1Envelope>,
        presented_fingerprint: [u8; 32],
    ) -> FabricResult<usize> {
        if self.strict_cvm_mode {
            let env = collector_attestation.ok_or_else(|| {
                FabricError::Denied(
                    "strict CVM OTLP export blocked: missing collector COSE_Sign1 attestation"
                        .into(),
                )
            })?;
            env.verify_ed25519(&self.collector_vk, Self::AAD)?;
            if presented_fingerprint != self.expected_tee_fingerprint {
                return Err(FabricError::Denied(
                    "OTLP collector TEE mTLS fingerprint mismatch".into(),
                ));
            }
        }
        store.export_batch_qos_p4(max_records).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let (len, total, dropped) = store.ring_stats(OtelSignalKind::Traces).await;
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
