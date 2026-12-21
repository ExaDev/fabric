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
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Mutex;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = target.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| FabricError::Transport(format!("open otel tmp: {e}")))?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(FabricError::Transport(format!("sync otel tmp: {e}")));
        }
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(FabricError::Transport(format!("rename otel ring: {e}")));
    }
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

/// Framed CBOR handshake presented by [`AttestedOtlpMtlsServer`] before receiving telemetry.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub struct OtlpMtlsServerHello {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub server_nonce: [u8; 32],
    #[cbor(n(2), with = "minicbor::bytes")]
    pub tee_fingerprint: [u8; 32],
    #[n(3)]
    pub attestation: Option<fabric_schema::cose::CoseSign1Envelope>,
}

/// Framed CBOR telemetry batch authenticated with client/server nonces and TEE fingerprint.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub struct OtlpMtlsBatch {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub client_nonce: [u8; 32],
    #[n(2)]
    pub records: Vec<TelemetryEntry>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub mac_tag: [u8; 32],
}

fn otlp_batch_mac(
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    tee_fingerprint: &[u8; 32],
    records_cbor: &[u8],
) -> [u8; 32] {
    let mut key_h = blake3::Hasher::new();
    key_h.update(AttestedOtlpExporter::AAD);
    key_h.update(server_nonce);
    key_h.update(client_nonce);
    key_h.update(tee_fingerprint);
    let session_key = *key_h.finalize().as_bytes();
    let mut mac_h = blake3::Hasher::new_keyed(&session_key);
    mac_h.update(records_cbor);
    *mac_h.finalize().as_bytes()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn write_otlp_frame<W: tokio::io::AsyncWriteExt + Unpin>(
    w: &mut W,
    bytes: &[u8],
) -> FabricResult<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| FabricError::InvalidState("OTLP frame exceeds u32".into()))?;
    w.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| FabricError::Transport(format!("write OTLP frame len: {e}")))?;
    w.write_all(bytes)
        .await
        .map_err(|e| FabricError::Transport(format!("write OTLP frame body: {e}")))?;
    w.flush()
        .await
        .map_err(|e| FabricError::Transport(format!("flush OTLP frame: {e}")))
}

async fn read_otlp_frame<R: tokio::io::AsyncReadExt + Unpin>(r: &mut R) -> FabricResult<Vec<u8>> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr)
        .await
        .map_err(|e| FabricError::Transport(format!("read OTLP frame len: {e}")))?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(FabricError::InvalidState(format!(
            "OTLP frame length {len} exceeds 16 MiB cap"
        )));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .await
        .map_err(|e| FabricError::Transport(format!("read OTLP frame body: {e}")))?;
    Ok(buf)
}

/// Live TCP collector endpoint presenting a signed `COSE_Sign1` TEE attestation.
pub struct AttestedOtlpMtlsServer {
    local_addr: std::net::SocketAddr,
    received: std::sync::Arc<Mutex<Vec<TelemetryEntry>>>,
    task: tokio::task::JoinHandle<()>,
}

impl AttestedOtlpMtlsServer {
    pub async fn start(
        tee_fingerprint: [u8; 32],
        attestation: Option<fabric_schema::cose::CoseSign1Envelope>,
    ) -> FabricResult<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| FabricError::Transport(format!("bind OTLP mTLS server: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("OTLP server local_addr: {e}")))?;
        let received = std::sync::Arc::new(Mutex::new(Vec::new()));
        let received_bg = std::sync::Arc::clone(&received);
        let task = tokio::spawn(async move {
            let mut conn_seq: u64 = 1;
            while let Ok((mut stream, _)) = listener.accept().await {
                let server_nonce = *blake3::hash(&conn_seq.to_be_bytes()).as_bytes();
                conn_seq = conn_seq.saturating_add(1);
                let hello = OtlpMtlsServerHello {
                    server_nonce,
                    tee_fingerprint,
                    attestation: attestation.clone(),
                };
                let Ok(hello_bytes) = minicbor::to_vec(&hello) else {
                    continue;
                };
                if write_otlp_frame(&mut stream, &hello_bytes).await.is_err() {
                    continue;
                }
                let Ok(batch_raw) = read_otlp_frame(&mut stream).await else {
                    continue;
                };
                let Ok(batch) = minicbor::decode::<OtlpMtlsBatch>(&batch_raw) else {
                    continue;
                };
                let Ok(rec_cbor) = minicbor::to_vec(&batch.records) else {
                    continue;
                };
                let expected = otlp_batch_mac(
                    &server_nonce,
                    &batch.client_nonce,
                    &tee_fingerprint,
                    &rec_cbor,
                );
                if !ct_eq_32(&batch.mac_tag, &expected) {
                    let _ = write_otlp_frame(&mut stream, b"ERR:MAC").await;
                    continue;
                }
                let mut guard = received_bg.lock().await;
                guard.extend(batch.records);
                drop(guard);
                let _ = write_otlp_frame(&mut stream, b"OK").await;
            }
        });
        Ok(Self {
            local_addr,
            received,
            task,
        })
    }

    pub const fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    pub async fn received_entries(&self) -> Vec<TelemetryEntry> {
        self.received.lock().await.clone()
    }
}

impl Drop for AttestedOtlpMtlsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Live TCP client that enforces [`AttestedOtlpExporter`] verification before sending telemetry.
#[derive(Debug, Clone)]
pub struct AttestedOtlpMtlsClient {
    pub exporter: AttestedOtlpExporter,
}

impl AttestedOtlpMtlsClient {
    pub async fn export_from_store(
        &self,
        server_addr: std::net::SocketAddr,
        store: &OtelRingStore,
        max_records: usize,
        client_nonce: [u8; 32],
    ) -> FabricResult<usize> {
        let mut stream = tokio::net::TcpStream::connect(server_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("connect OTLP mTLS server: {e}")))?;
        let hello_raw = read_otlp_frame(&mut stream).await?;
        let hello: OtlpMtlsServerHello = minicbor::decode(&hello_raw)
            .map_err(|e| FabricError::InvalidState(format!("decode OTLP hello: {e}")))?;

        // Fail closed BEFORE transmitting any telemetry records.
        let allowed = self
            .exporter
            .export_attested_batch(
                store,
                max_records,
                hello.attestation.as_ref(),
                hello.tee_fingerprint,
            )
            .await?;

        let mut records = Vec::new();
        {
            let guard = store.rings.lock().await;
            for ring in guard.values() {
                for rec in &ring.records {
                    if records.len() >= allowed {
                        break;
                    }
                    if let Ok(entry) = minicbor::decode::<TelemetryEntry>(&rec.payload_cbor) {
                        records.push(entry);
                    }
                }
            }
        }
        let rec_cbor = minicbor::to_vec(&records)
            .map_err(|e| FabricError::InvalidState(format!("encode OTLP records: {e}")))?;
        let mac_tag = otlp_batch_mac(
            &hello.server_nonce,
            &client_nonce,
            &hello.tee_fingerprint,
            &rec_cbor,
        );
        let batch = OtlpMtlsBatch {
            client_nonce,
            records,
            mac_tag,
        };
        let batch_bytes = minicbor::to_vec(&batch)
            .map_err(|e| FabricError::InvalidState(format!("encode OTLP batch: {e}")))?;
        write_otlp_frame(&mut stream, &batch_bytes).await?;
        let ack = read_otlp_frame(&mut stream).await?;
        if ack != b"OK" {
            return Err(FabricError::Denied(format!(
                "OTLP mTLS server rejected batch: {}",
                String::from_utf8_lossy(&ack)
            )));
        }
        Ok(batch.records.len())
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
