//! Persistent ring of telemetry records, one file for each signal.
//!
//! Every process that opens the same directory sees the same rings: an exclusive lock on `ring.lock` covers each operation, which first replays what other processes appended. An append adds to the end of the signal's file. When the file holds twice what the ring keeps, it is replaced by one with only the kept records, so the bytes written stay proportional to the bytes recorded and the file stays bounded.
//!
//! A ring file is a header of [`HEADER_BYTES`] and then frames. A frame is the length of its body as a big-endian `u32`, and the body as CBOR.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;
use fabric_traits::{ExplainQuerySource, FabricError, FabricResult, OtelRingRecord};
use minicbor::{Decode, Encode};

use crate::decode::{OtlpRequest, SenderStamp};
use crate::TelemetryEntry;

/// `generation`, and `total_appended` and `dropped_count` as they were before the first frame, each a big-endian `u64`.
const HEADER_BYTES: usize = 24;

const SIGNALS: [OtelSignalKind; 4] = [
    OtelSignalKind::Traces,
    OtelSignalKind::Metrics,
    OtelSignalKind::Logs,
    OtelSignalKind::Profiles,
];

/// Persistent fixed-capacity 4-signal ring buffer implementing `ExplainQuerySource`. Clones share the rings.
#[derive(Debug, Clone)]
pub struct OtelRingStore {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    otel_dir: PathBuf,
    ring_capacity: usize,
    rings: Mutex<[Ring; 4]>,
}

/// What a frame holds.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct Frame {
    #[n(1)]
    timestamp_boot: BootTime,
    #[cbor(n(2), with = "minicbor::bytes")]
    trace_id: Option<[u8; 16]>,
    #[n(3)]
    is_error: bool,
    #[cbor(n(4), with = "minicbor::bytes")]
    payload_cbor: Vec<u8>,
}

/// The kept records of one signal, and how far its file has been replayed.
#[derive(Debug, Default)]
struct Ring {
    generation: u64,
    /// Length of the file up to the last frame that is in memory. Zero before the first read.
    replayed: u64,
    /// Frames in the file, kept or not.
    frames: usize,
    total_appended: u64,
    dropped_count: u64,
    /// Encoded length of the kept frames.
    bytes: usize,
    ok: VecDeque<Kept>,
    errors: VecDeque<Kept>,
}

#[derive(Debug)]
struct Kept {
    /// Position among all records ever appended to the ring.
    number: u64,
    /// Length of the frame in the file.
    bytes: usize,
    frame: Frame,
}

impl Ring {
    fn len(&self) -> usize {
        self.ok.len() + self.errors.len()
    }

    /// Keep `frame`, evicting the oldest records that are not errors, and only then the oldest errors, until it fits.
    fn push(&mut self, frame: Frame, bytes: usize, capacity: usize) {
        while self.len() >= capacity || self.bytes + bytes > OtelRingStore::RING_BYTES {
            let Some(evicted) = self.ok.pop_front().or_else(|| self.errors.pop_front()) else {
                break;
            };
            self.bytes -= evicted.bytes;
            self.dropped_count += 1;
        }
        self.bytes += bytes;
        self.frames += 1;
        let place = if frame.is_error {
            &mut self.errors
        } else {
            &mut self.ok
        };
        place.push_back(Kept {
            number: self.total_appended,
            bytes,
            frame,
        });
        self.total_appended += 1;
    }

    /// The kept records in the order they were appended.
    fn records(&self) -> Vec<&Frame> {
        let mut kept: Vec<_> = self.ok.iter().chain(&self.errors).collect();
        kept.sort_by_key(|kept| kept.number);
        kept.into_iter().map(|kept| &kept.frame).collect()
    }
}

/// `frame` as it is in the file.
fn encode_frame(frame: &Frame) -> FabricResult<Vec<u8>> {
    let body = minicbor::to_vec(frame)
        .map_err(|e| FabricError::Transport(format!("encode telemetry record: {e}")))?;
    let length = u32::try_from(body.len())
        .map_err(|_| FabricError::InvalidState("telemetry record exceeds u32".into()))?;
    Ok([&length.to_be_bytes(), body.as_slice()].concat())
}

fn storage(what: &'static str) -> impl Fn(io::Error) -> FabricError {
    move |e| FabricError::Transport(format!("{what}: {e}"))
}

impl Inner {
    /// Run `operation` on the rings as every process has left them, while no other process or thread uses them.
    fn with_rings<T>(
        &self,
        operation: impl FnOnce(&mut [Ring; 4]) -> FabricResult<T>,
    ) -> FabricResult<T> {
        let mut rings = self.rings.lock().unwrap_or_else(PoisonError::into_inner);
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.otel_dir.join("ring.lock"))
            .map_err(storage("open otel ring lock"))?;
        lock.lock().map_err(storage("lock otel rings"))?;
        for (signal, ring) in SIGNALS.into_iter().zip(rings.iter_mut()) {
            self.replay(signal, ring)?;
        }
        operation(&mut rings)
    }

    /// Bring `ring` up to date with its file. Call with the lock held.
    fn replay(&self, signal: OtelSignalKind, ring: &mut Ring) -> FabricResult<()> {
        let path = signal_file_path(&self.otel_dir, signal);
        let mut file = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                *ring = Ring::default();
                return Ok(());
            }
            Err(e) => return Err(storage("open otel ring")(e)),
        };
        let length = file.metadata().map_err(storage("read otel ring"))?.len();
        let mut header = [0u8; HEADER_BYTES];
        file.read_exact(&mut header)
            .map_err(storage("read otel ring header"))?;
        let [generation, total_appended, dropped_count] = decode_header(&header);
        if ring.replayed == 0 || ring.generation != generation || ring.replayed > length {
            *ring = Ring {
                generation,
                total_appended,
                dropped_count,
                replayed: HEADER_BYTES as u64,
                ..Ring::default()
            };
        }
        if ring.replayed == length {
            return Ok(());
        }
        file.seek(SeekFrom::Start(ring.replayed))
            .map_err(storage("read otel ring"))?;
        let mut tail = Vec::new();
        file.read_to_end(&mut tail)
            .map_err(storage("read otel ring"))?;
        let mut rest = tail.as_slice();
        while let Some((prefix, after)) = rest.split_first_chunk::<4>() {
            let Some(body) = after.get(..u32::from_be_bytes(*prefix) as usize) else {
                break;
            };
            let frame = minicbor::decode::<Frame>(body)
                .map_err(|e| FabricError::Transport(format!("decode otel ring: {e}")))?;
            ring.push(frame, prefix.len() + body.len(), self.ring_capacity);
            rest = &after[body.len()..];
            ring.replayed = length - rest.len() as u64;
        }
        if !rest.is_empty() {
            // A process stopped in the middle of an append. What it wrote was never acknowledged.
            file.set_len(ring.replayed)
                .map_err(storage("truncate otel ring"))?;
        }
        Ok(())
    }

    fn append(&self, records: Vec<(OtelSignalKind, Frame)>) -> FabricResult<()> {
        let mut batches: [Vec<(Frame, Vec<u8>)>; 4] = Default::default();
        for (signal, frame) in records {
            let encoded = encode_frame(&frame)?;
            if encoded.len() > OtelRingStore::RING_BYTES {
                return Err(FabricError::InvalidState(format!(
                    "telemetry record of {} bytes is larger than the ring",
                    encoded.len()
                )));
            }
            batches[signal_index(signal)].push((frame, encoded));
        }
        self.with_rings(|rings| {
            for ((signal, ring), batch) in SIGNALS.into_iter().zip(rings).zip(batches) {
                if !batch.is_empty() {
                    self.append_signal(signal, ring, batch)?;
                }
            }
            Ok(())
        })
    }

    fn append_signal(
        &self,
        signal: OtelSignalKind,
        ring: &mut Ring,
        batch: Vec<(Frame, Vec<u8>)>,
    ) -> FabricResult<()> {
        let path = signal_file_path(&self.otel_dir, signal);
        let bytes: Vec<u8> = batch
            .iter()
            .flat_map(|(_, encoded)| encoded)
            .copied()
            .collect();
        let end = ring.replayed + bytes.len() as u64;
        let is_full = ring.frames + batch.len() > 2 * self.ring_capacity
            || end > (HEADER_BYTES + 2 * OtelRingStore::RING_BYTES) as u64;
        if ring.replayed == 0 || is_full {
            for (frame, encoded) in batch {
                ring.push(frame, encoded.len(), self.ring_capacity);
            }
            let replaced = replace(&path, ring);
            if replaced.is_err() {
                // The memory is ahead of the file, so the next operation reads the file again.
                ring.replayed = 0;
            }
            return replaced;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(storage("open otel ring"))?;
        file.seek(SeekFrom::Start(ring.replayed))
            .map_err(storage("append to otel ring"))?;
        if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_data()) {
            // Not acknowledged, so it must not come back in a later replay.
            file.set_len(ring.replayed)
                .map_err(storage("truncate otel ring"))?;
            return Err(storage("append to otel ring")(e));
        }
        for (frame, encoded) in batch {
            ring.push(frame, encoded.len(), self.ring_capacity);
        }
        ring.replayed = end;
        Ok(())
    }
}

/// Replace the file at `path` with one that holds the kept records of `ring` only. Call with the lock held.
fn replace(path: &Path, ring: &mut Ring) -> FabricResult<()> {
    let kept = ring.records();
    let generation = ring.generation + 1;
    let before_first = ring.total_appended - kept.len() as u64;
    let mut bytes = Vec::new();
    for field in [generation, before_first, ring.dropped_count] {
        bytes.extend_from_slice(&field.to_be_bytes());
    }
    for frame in &kept {
        bytes.extend(encode_frame(frame)?);
    }
    let frames = kept.len();
    // The lock makes this the only writer, so one name is enough and a leftover of a stopped process is overwritten.
    let new = path.with_extension("new");
    let mut file = File::create(&new).map_err(storage("create otel ring"))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(storage("write otel ring"))?;
    drop(file);
    fs::rename(&new, path).map_err(storage("replace otel ring"))?;
    ring.generation = generation;
    ring.frames = frames;
    ring.replayed = bytes.len() as u64;
    Ok(())
}

fn decode_header(header: &[u8; HEADER_BYTES]) -> [u64; 3] {
    let mut fields = [0; 3];
    for (field, bytes) in fields.iter_mut().zip(header.as_chunks::<8>().0) {
        *field = u64::from_be_bytes(*bytes);
    }
    fields
}

const fn signal_index(signal: OtelSignalKind) -> usize {
    match signal {
        OtelSignalKind::Traces => 0,
        OtelSignalKind::Metrics => 1,
        OtelSignalKind::Logs => 2,
        OtelSignalKind::Profiles => 3,
    }
}

fn signal_file_path(otel_dir: &Path, signal: OtelSignalKind) -> PathBuf {
    otel_dir.join(match signal {
        OtelSignalKind::Traces => "traces.ring",
        OtelSignalKind::Metrics => "metrics.ring",
        OtelSignalKind::Logs => "logs.ring",
        OtelSignalKind::Profiles => "profiles.ring",
    })
}

impl OtelRingStore {
    /// Default per-signal record cap.
    pub const DEFAULT_RING_CAPACITY: usize = 4096;

    /// Per-signal cap of the encoded records. The file of a signal grows to at most twice this and its header.
    pub const RING_BYTES: usize = 8 * 1024 * 1024;

    /// Open the 4-signal OTel ring directory under `<state_dir>/otel`, creating it when it does not exist. A signal keeps at least 8 records.
    pub fn open(state_dir: impl AsRef<Path>, ring_capacity: usize) -> FabricResult<Self> {
        let otel_dir = state_dir.as_ref().join("otel");
        fs::create_dir_all(&otel_dir).map_err(storage("create otel dir"))?;
        let inner = Inner {
            otel_dir,
            ring_capacity: ring_capacity.max(8),
            rings: Mutex::default(),
        };
        inner.with_rings(|_| Ok(()))?;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    async fn blocking<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Inner) -> FabricResult<T> + Send + 'static,
    ) -> FabricResult<T> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || operation(&inner))
            .await
            .map_err(|e| FabricError::Transport(format!("otel ring task: {e}")))?
    }

    /// Append `entries` in their order. When one is too large for a ring, none is stored.
    pub async fn append_entries(&self, entries: Vec<TelemetryEntry>) -> FabricResult<()> {
        self.blocking(move |inner| inner.append(frames(entries)?))
            .await
    }

    /// [`Self::append_entries`] for a thread that may block.
    pub fn append_entries_blocking(&self, entries: Vec<TelemetryEntry>) -> FabricResult<()> {
        self.inner.append(frames(entries)?)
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
        self.append_entries(vec![TelemetryEntry {
            signal,
            timestamp_boot: BootTime::now(),
            trace_id,
            session_id: session_id.map(ToOwned::to_owned),
            component: component.to_owned(),
            event: event.to_owned(),
            is_error,
            attributes,
        }])
        .await
    }

    /// Entries of all four signals, oldest first, or only those of the session `filter_session_id`.
    pub async fn decode_entries(
        &self,
        filter_session_id: Option<&str>,
    ) -> FabricResult<Vec<TelemetryEntry>> {
        let mut entries = self.entries().await?;
        entries.retain(|entry| {
            filter_session_id.is_none() || entry.session_id.as_deref() == filter_session_id
        });
        entries.sort_by_key(|entry| entry.timestamp_boot);
        Ok(entries)
    }

    /// Entries of all four signals, signal by signal. Records that hold something else are left out.
    pub(crate) async fn entries(&self) -> FabricResult<Vec<TelemetryEntry>> {
        self.blocking(|inner| {
            inner.with_rings(|rings| {
                Ok(rings
                    .iter()
                    .flat_map(Ring::records)
                    .filter_map(|frame| minicbor::decode(&frame.payload_cbor).ok())
                    .collect())
            })
        })
        .await
    }

    /// Return `(active_len, total_appended, dropped_count)` metrics for one signal ring.
    pub async fn ring_stats(&self, signal: OtelSignalKind) -> FabricResult<(usize, u64, u64)> {
        self.blocking(move |inner| {
            inner.with_rings(|rings| {
                let ring = &rings[signal_index(signal)];
                Ok((ring.len(), ring.total_appended, ring.dropped_count))
            })
        })
        .await
    }
}

fn frames(entries: Vec<TelemetryEntry>) -> FabricResult<Vec<(OtelSignalKind, Frame)>> {
    entries
        .into_iter()
        .map(|entry| {
            let payload_cbor = minicbor::to_vec(&entry)
                .map_err(|e| FabricError::Transport(format!("encode telemetry entry: {e}")))?;
            let frame = Frame {
                timestamp_boot: entry.timestamp_boot,
                trace_id: entry.trace_id,
                is_error: entry.is_error,
                payload_cbor,
            };
            Ok((entry.signal, frame))
        })
        .collect()
}

#[async_trait]
impl ExplainQuerySource for OtelRingStore {
    async fn query_trace_fanout(&self, trace_id: [u8; 16]) -> FabricResult<Vec<OtelRingRecord>> {
        self.blocking(move |inner| {
            inner.with_rings(|rings| {
                let mut out = Vec::new();
                for (signal, ring) in SIGNALS.into_iter().zip(rings.iter()) {
                    let kept = ring.records().into_iter();
                    let of_trace = kept.filter(|record| record.trace_id == Some(trace_id));
                    out.extend(of_trace.map(|record| OtelRingRecord {
                        signal,
                        timestamp_boot: record.timestamp_boot,
                        trace_id: record.trace_id,
                        payload_cbor: record.payload_cbor.clone(),
                    }));
                }
                out.sort_by_key(|record| record.timestamp_boot);
                Ok(out)
            })
        })
        .await
    }

    async fn append_ring_record(&self, record: OtelRingRecord) -> FabricResult<()> {
        let is_error = minicbor::decode::<TelemetryEntry>(&record.payload_cbor)
            .is_ok_and(|entry| entry.is_error);
        let frame = Frame {
            timestamp_boot: record.timestamp_boot,
            trace_id: record.trace_id,
            is_error,
            payload_cbor: record.payload_cbor,
        };
        self.blocking(move |inner| inner.append(vec![(record.signal, frame)]))
            .await
    }

    async fn export_batch_qos_p4(&self, max_records: usize) -> FabricResult<usize> {
        self.blocking(move |inner| {
            inner
                .with_rings(|rings| Ok(rings.iter().map(Ring::len).sum::<usize>().min(max_records)))
        })
        .await
    }

    async fn ingest_guest_otlp(
        &self,
        signal: OtelSignalKind,
        payload: Vec<u8>,
    ) -> FabricResult<()> {
        let request = OtlpRequest::from_protobuf(signal, &payload)?;
        self.append_entries(request.into_entries(&SenderStamp::default()))
            .await
    }
}
