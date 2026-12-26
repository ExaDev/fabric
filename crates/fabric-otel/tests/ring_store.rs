//! The ring store as several processes and a crash see it.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use fabric_otel::{OtelRingStore, TelemetryEntry};
use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;
use fabric_traits::ExplainQuerySource;

fn entry(event: String, is_error: bool, attributes: BTreeMap<String, String>) -> TelemetryEntry {
    TelemetryEntry {
        signal: OtelSignalKind::Logs,
        timestamp_boot: BootTime::now(),
        trace_id: None,
        session_id: None,
        component: "test".into(),
        event,
        is_error,
        attributes,
    }
}

fn small(event: impl ToString) -> TelemetryEntry {
    entry(event.to_string(), false, BTreeMap::new())
}

fn large(event: impl ToString, is_error: bool, bytes: usize) -> TelemetryEntry {
    let attributes = BTreeMap::from([("filler".to_owned(), "f".repeat(bytes))]);
    entry(event.to_string(), is_error, attributes)
}

async fn events(store: &OtelRingStore) -> Vec<String> {
    let entries = store.decode_entries(None).await.unwrap();
    entries.into_iter().map(|entry| entry.event).collect()
}

fn ring_file(dir: &Path) -> std::path::PathBuf {
    dir.join("otel/logs.ring")
}

#[tokio::test(flavor = "multi_thread")]
async fn stores_on_one_directory_do_not_lose_the_records_of_each_other() {
    const WRITERS: usize = 4;
    const RECORDS: usize = 50;
    let dir = tempfile::tempdir().unwrap();
    // Each store has a file handle and a memory of its own, as another process would.
    let stores: Vec<_> =
        (0..WRITERS).map(|_| OtelRingStore::open(dir.path(), WRITERS * RECORDS).unwrap()).collect();
    let writers: Vec<_> = stores
        .iter()
        .cloned()
        .enumerate()
        .map(|(writer, store)| {
            tokio::spawn(async move {
                for record in 0..RECORDS {
                    store.append_entries(vec![small(format!("{writer}-{record}"))]).await.unwrap();
                }
            })
        })
        .collect();
    for writer in writers {
        writer.await.unwrap();
    }
    let mut expected: Vec<_> = (0..WRITERS)
        .flat_map(|writer| (0..RECORDS).map(move |record| format!("{writer}-{record}")))
        .collect();
    expected.sort();
    for store in &stores {
        let mut seen = events(store).await;
        seen.sort();
        assert_eq!(seen, expected);
    }
}

#[tokio::test]
async fn a_store_sees_a_ring_that_another_one_has_rewritten() {
    const CAPACITY: usize = 8;
    let dir = tempfile::tempdir().unwrap();
    let writer = OtelRingStore::open(dir.path(), CAPACITY).unwrap();
    let reader = OtelRingStore::open(dir.path(), CAPACITY).unwrap();
    for record in 0..10 * CAPACITY {
        writer.append_entries(vec![small(record)]).await.unwrap();
        assert_eq!(
            reader.ring_stats(OtelSignalKind::Logs).await.unwrap(),
            writer.ring_stats(OtelSignalKind::Logs).await.unwrap(),
        );
        assert_eq!(events(&reader).await, events(&writer).await);
    }
    assert_eq!(
        reader.ring_stats(OtelSignalKind::Logs).await.unwrap(),
        (CAPACITY, 10 * CAPACITY as u64, 9 * CAPACITY as u64),
    );
}

#[tokio::test]
async fn an_append_that_a_crash_cut_short_is_dropped_and_the_ring_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), 8).unwrap();
    store.append_entries(vec![small("before")]).await.unwrap();
    // The length of a frame of 65536 bytes, and fewer of them, but more than the next append has.
    let mut file = OpenOptions::new().append(true).open(ring_file(dir.path())).unwrap();
    file.write_all(&[&[0, 1, 0, 0][..], &[0; 4096]].concat()).unwrap();

    let reopened = OtelRingStore::open(dir.path(), 8).unwrap();
    assert_eq!(events(&reopened).await, ["before"]);
    reopened.append_entries(vec![small("after")]).await.unwrap();
    assert_eq!(events(&store).await, ["before", "after"]);
}

#[tokio::test]
async fn the_ring_is_bounded_in_bytes_and_drops_errors_last() {
    const RECORD: usize = OtelRingStore::RING_BYTES / 8;
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), 4096).unwrap();
    store.append_entries(vec![large("error", true, RECORD)]).await.unwrap();
    for record in 0..40 {
        store.append_entries(vec![large(record, false, RECORD)]).await.unwrap();
        let on_disk = fs::metadata(ring_file(dir.path())).unwrap().len();
        // Twice the ring, and the header.
        assert!(on_disk <= 2 * OtelRingStore::RING_BYTES as u64 + 24, "{on_disk}");
    }
    let kept = events(&store).await;
    assert_eq!(kept.first().map(String::as_str), Some("error"));
    assert_eq!(kept.last().map(String::as_str), Some("39"));
    assert_eq!(kept.len(), 7, "{kept:?}");
}

#[tokio::test]
async fn a_batch_with_a_record_larger_than_the_ring_is_refused_as_a_whole() {
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), 8).unwrap();
    let batch = vec![small("fits"), large("does not", false, OtelRingStore::RING_BYTES)];
    let refused = store.append_entries(batch).await.unwrap_err();
    assert!(refused.to_string().contains("larger than the ring"), "{refused}");
    assert_eq!(store.ring_stats(OtelSignalKind::Logs).await.unwrap(), (0, 0, 0));
}

#[tokio::test]
async fn an_otlp_payload_from_a_guest_is_decoded_and_garbage_is_refused() {
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
    use prost::Message;

    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), 8).unwrap();
    let trace_id = [9; 16];
    let request = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            scope_logs: vec![ScopeLogs {
                log_records: vec![LogRecord {
                    event_name: "guest.ready".into(),
                    trace_id: trace_id.to_vec(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    store.ingest_guest_otlp(OtelSignalKind::Logs, request.encode_to_vec()).await.unwrap();
    assert_eq!(events(&store).await, ["guest.ready"]);
    assert_eq!(store.query_trace_fanout(trace_id).await.unwrap().len(), 1);

    assert!(store.ingest_guest_otlp(OtelSignalKind::Logs, vec![0xff; 3]).await.is_err());
    assert_eq!(events(&store).await, ["guest.ready"]);
}
