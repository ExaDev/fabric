//! Persistent ring of telemetry records, one file for each signal.
//!
//! Every process that opens the same directory sees the same rings: an exclusive lock on `ring.lock` covers each operation, which first replays what other processes appended. An append adds to the end of the signal's file. When the file holds twice what the ring keeps, it is replaced by one with only the kept records, so the bytes written stay proportional to the bytes recorded and the file stays bounded.
//!
//! What a collector has got is a position in the ring of each signal, so an export removes nothing from a ring. The positions are in `export.cbor`, under the same lock.
//!
//! A ring file is a header of [`HEADER_BYTES`] and then frames. A frame is the length of its body as a big-endian `u32`, and the body as CBOR.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;
use fabric_traits::{ExplainQuerySource, FabricError, FabricResult, OtelRingRecord};
use minicbor::{Decode, Encode};
use opentelemetry_proto::tonic::metrics::v1::AggregationTemporality;

use crate::decode::{OtlpRequest, SUM, SenderStamp, hex};
use crate::TelemetryEntry;

/// `generation`, and `total_appended` and `dropped_count` as they were before the first frame, each a big-endian `u64`.
const HEADER_BYTES: usize = 24;

/// How far the export of each signal is.
const EXPORT_FILE: &str = "export.cbor";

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
    /// Position among all records ever appended to the ring. It stays when a replaced file has no longer all the records before it. A frame without one is at the position that the header and the frames before it give.
    #[n(5)]
    number: Option<u64>,
}

/// What an export has done with the ring of each signal, in the order of [`SIGNALS`].
#[derive(Debug, Default, Encode, Decode)]
#[cbor(map)]
struct Exported {
    /// Number of the first record that is still to be exported.
    #[n(0)]
    next: [u64; 4],
    /// Records before that which the collector has not got.
    #[n(1)]
    missed: [u64; 4],
}

/// Records of one signal that a collector has not got yet. The ring takes them as exported after [`OtelRingStore::mark_exported`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportBatch {
    pub signal: OtelSignalKind,
    /// The records, oldest first. Empty if the ring has only something else than entries here.
    pub entries: Vec<TelemetryEntry>,
    /// Records before the end of the batch that the ring has dropped, or that hold something else than an entry.
    pub missed: u64,
    /// Number of the first record after the batch.
    next: u64,
}

/// How far the export of one signal is.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ExportProgress {
    #[n(0)]
    pub signal: OtelSignalKind,
    /// Records in the ring that the collector has not got yet.
    #[n(1)]
    pub waiting: u64,
    /// Records that the collector will never get, because the ring dropped them first or the collector refused them.
    #[n(2)]
    pub missed: u64,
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
            number: frame.number.unwrap_or(self.total_appended),
            bytes,
            frame,
        });
        self.total_appended += 1;
    }

    /// The kept records in the order they were appended.
    fn records(&self) -> Vec<&Frame> {
        self.kept_from(0).into_iter().map(|kept| &kept.frame).collect()
    }

    /// The kept records whose number is `first` or higher, in the order they were appended.
    fn kept_from(&self, first: u64) -> Vec<&Kept> {
        let kept = self.ok.iter().chain(&self.errors);
        let mut kept: Vec<_> = kept.filter(|kept| kept.number >= first).collect();
        kept.sort_by_key(|kept| kept.number);
        kept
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
        self.with_rings(|rings| {
            let mut batches: [Vec<(Frame, Vec<u8>)>; 4] = Default::default();
            for (signal, mut frame) in records {
                let index = signal_index(signal);
                let batch = &mut batches[index];
                frame.number = Some(rings[index].total_appended + batch.len() as u64);
                let encoded = encode_frame(&frame)?;
                if encoded.len() > OtelRingStore::RING_BYTES {
                    return Err(FabricError::InvalidState(format!(
                        "telemetry record of {} bytes is larger than the ring",
                        encoded.len()
                    )));
                }
                batch.push((frame, encoded));
            }
            for ((signal, ring), batch) in SIGNALS.into_iter().zip(rings).zip(batches) {
                if !batch.is_empty() {
                    self.append_signal(signal, ring, batch)?;
                }
            }
            Ok(())
        })
    }

    /// Call with the lock held.
    fn exported(&self) -> FabricResult<Exported> {
        match fs::read(self.otel_dir.join(EXPORT_FILE)) {
            Ok(bytes) => minicbor::decode(&bytes)
                .map_err(|e| FabricError::Transport(format!("decode the export position: {e}"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Exported::default()),
            Err(e) => Err(storage("read the export position")(e)),
        }
    }

    /// Call with the lock held.
    fn set_exported(&self, exported: &Exported) -> FabricResult<()> {
        let bytes = minicbor::to_vec(exported)
            .map_err(|e| FabricError::Transport(format!("encode the export position: {e}")))?;
        replace_file(&self.otel_dir.join(EXPORT_FILE), &bytes, "write the export position")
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
    replace_file(path, &bytes, "replace otel ring")?;
    ring.generation = generation;
    ring.frames = frames;
    ring.replayed = bytes.len() as u64;
    Ok(())
}

/// Replace the file at `path` with one that holds `bytes`, or leave it as it is. Call with the lock held.
fn replace_file(path: &Path, bytes: &[u8], what: &'static str) -> FabricResult<()> {
    // The lock makes this the only writer, so one name is enough and a leftover of a stopped process is overwritten.
    let new = path.with_extension("new");
    let mut file = File::create(&new).map_err(storage(what))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(storage(what))?;
    drop(file);
    fs::rename(&new, path).map_err(storage(what))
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

    /// The oldest records of `signal` that are still to be exported, at most `max_records` of them and `max_bytes` as they are in the ring, but at least one. `None` if there are none.
    pub async fn next_export(
        &self,
        signal: OtelSignalKind,
        max_records: usize,
        max_bytes: usize,
    ) -> FabricResult<Option<ExportBatch>> {
        self.blocking(move |inner| {
            inner.with_rings(|rings| {
                let index = signal_index(signal);
                let first = inner.exported()?.next[index];
                let mut bytes = 0;
                let batch: Vec<_> = rings[index]
                    .kept_from(first)
                    .into_iter()
                    .take(max_records)
                    .enumerate()
                    .take_while(|(taken, kept)| {
                        bytes += kept.bytes;
                        *taken == 0 || bytes <= max_bytes
                    })
                    .map(|(_, kept)| kept)
                    .collect();
                let Some(last) = batch.last() else { return Ok(None) };
                let next = last.number + 1;
                let entries: Vec<TelemetryEntry> = batch
                    .iter()
                    .filter_map(|kept| minicbor::decode(&kept.frame.payload_cbor).ok())
                    .collect();
                let missed = next - first - entries.len() as u64;
                Ok(Some(ExportBatch { signal, entries, missed, next }))
            })
        })
        .await
    }

    /// Go on after `batch` with the next export. `refused` of its records were not taken by the collector and never will be.
    pub async fn mark_exported(&self, batch: &ExportBatch, refused: u64) -> FabricResult<()> {
        let (index, next) = (signal_index(batch.signal), batch.next);
        let missed = batch.missed + refused;
        self.blocking(move |inner| {
            inner.with_rings(|_| {
                let mut exported = inner.exported()?;
                exported.next[index] = next;
                exported.missed[index] += missed;
                inner.set_exported(&exported)
            })
        })
        .await
    }

    /// Export everything that the rings hold again, for a collector that has none of it.
    pub async fn restart_export(&self) -> FabricResult<()> {
        self.blocking(|inner| inner.with_rings(|_| inner.set_exported(&Exported::default()))).await
    }

    /// How far the export of each signal is.
    pub async fn export_progress(&self) -> FabricResult<Vec<ExportProgress>> {
        self.blocking(|inner| {
            inner.with_rings(|rings| {
                let exported = inner.exported()?;
                Ok(SIGNALS
                    .into_iter()
                    .zip(rings.iter())
                    .enumerate()
                    .map(|(index, (signal, ring))| ExportProgress {
                        signal,
                        waiting: ring.kept_from(exported.next[index]).len() as u64,
                        missed: exported.missed[index],
                    })
                    .collect())
            })
        })
        .await
    }

    /// Record a structured Fabric trace/metric/log/profile entry with error-preserving retention. It gets the time, and the span id and the value that a collector needs, unless `attributes` have them.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_structured(
        &self,
        signal: OtelSignalKind,
        trace_id: Option<[u8; 16]>,
        session_id: Option<&str>,
        component: &str,
        event: &str,
        is_error: bool,
        mut attributes: BTreeMap<String, String>,
    ) -> FabricResult<()> {
        complete(signal, &mut attributes)?;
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

/// Add to `attributes` what the OTLP form of a record of `signal` cannot do without. Done once here, so that a record that is sent twice is the same both times.
fn complete(signal: OtelSignalKind, attributes: &mut BTreeMap<String, String>) -> FabricResult<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| FabricError::InvalidState(format!("the clock is before 1970: {e}")))?
        .as_nanos()
        .to_string();
    let mut add = |name: &str, value: &str| {
        attributes.entry(name.to_owned()).or_insert_with(|| value.to_owned());
    };
    match signal {
        OtelSignalKind::Traces => {
            let mut id = [0; 8];
            getrandom::fill(&mut id)
                .map_err(|e| FabricError::Transport(format!("no randomness for a span id: {e}")))?;
            add("otel.span_id", &hex(&id));
            add("otel.start_time_unix_nano", &now);
            add("otel.end_time_unix_nano", &now);
        }
        // One more of the event.
        OtelSignalKind::Metrics => {
            add("otel.metric.kind", SUM);
            add("otel.metric.temporality", AggregationTemporality::Delta.as_str_name());
            add("otel.metric.is_monotonic", "true");
            add("otel.metric.value", "1");
            add("otel.start_time_unix_nano", &now);
            add("otel.time_unix_nano", &now);
        }
        OtelSignalKind::Logs | OtelSignalKind::Profiles => add("otel.time_unix_nano", &now),
    }
    Ok(())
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
                number: None,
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
            number: None,
        };
        self.blocking(move |inner| inner.append(vec![(record.signal, frame)]))
            .await
    }

    /// How many records an export of at most `max_records` has to send. [`OtelRingStore::next_export`] gives them.
    async fn export_batch_qos_p4(&self, max_records: usize) -> FabricResult<usize> {
        self.blocking(move |inner| {
            inner.with_rings(|rings| {
                let next = inner.exported()?.next;
                let waiting = rings.iter().zip(next).map(|(ring, next)| ring.kept_from(next).len());
                Ok(waiting.sum::<usize>().min(max_records))
            })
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
