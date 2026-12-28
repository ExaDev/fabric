//! A storm of all four signals at once, against the disk that the host gives to telemetry.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use fabric_otel::{OtelRingStore, TelemetryEntry};
use fabric_schema::clock::BootTime;
use fabric_schema::otel::OtelSignalKind;

const SIGNALS: [OtelSignalKind; 4] =
    [OtelSignalKind::Traces, OtelSignalKind::Metrics, OtelSignalKind::Logs, OtelSignalKind::Profiles];
const RECORD_BYTES: usize = 16 * 1024;
const BATCH: usize = 64;
/// Four times what the ring of a signal holds.
const BATCHES: usize = 4 * OtelRingStore::RING_BYTES / (RECORD_BYTES * BATCH);
/// A ring is compacted once its file has twice its bytes, after a header.
const MOST_ON_DISK: u64 = 2 * OtelRingStore::RING_BYTES as u64 + 24;

fn files(dir: &Path) -> BTreeMap<String, u64> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.insert(path.display().to_string(), fs::metadata(&path).unwrap().len());
        }
    }
    found
}

#[test]
fn a_storm_of_every_signal_takes_no_more_disk_than_its_rings() {
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), OtelRingStore::DEFAULT_RING_CAPACITY).unwrap();
    let mut names = None;
    for batch in 0..BATCHES {
        for signal in SIGNALS {
            let entry = |record| TelemetryEntry {
                signal,
                timestamp_boot: BootTime::now(),
                trace_id: None,
                session_id: None,
                component: "storm".into(),
                event: format!("{batch}-{record}"),
                is_error: false,
                attributes: BTreeMap::from([("filler".to_owned(), "f".repeat(RECORD_BYTES))]),
            };
            store.append_entries_blocking((0..BATCH).map(entry).collect()).unwrap();
        }
        let now = files(dir.path());
        assert!(now.values().all(|bytes| *bytes <= MOST_ON_DISK), "{now:?}");
        // No file is added for what comes later, which something would have to collect.
        let now: Vec<_> = now.into_keys().collect();
        assert_eq!(names.get_or_insert_with(|| now.clone()), &now);
    }
}
