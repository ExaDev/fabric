//! What a read through nested live overlays costs, counted in what it reads from the store and compared with a volume that lies on nothing.
#![allow(clippy::unwrap_used)]

use cascade_leasefs::{BaseView, LocalCasLeaseStore, MAX_OVERLAY_DEPTH, ViewReads};
use fabric_schema::clock::LeaseTimingPolicy;
use fabric_schema::tree::CAS_CHUNK_BYTES;
use fabric_traits::CasLeaseStore;

const CHUNK: u64 = CAS_CHUNK_BYTES as u64;
const FILE_CHUNKS: u8 = 64;
const READS: u8 = 32;

/// Volumes named by their depth, from "0" that has the file up to the deepest overlay that is allowed.
async fn stack(dir: &std::path::Path) -> LocalCasLeaseStore {
    let store = LocalCasLeaseStore::open(dir.join("store"), LeaseTimingPolicy::default()).unwrap();
    write(&store, 0).await;
    for depth in 1..=MAX_OVERLAY_DEPTH {
        store.create_overlay(&depth.to_string(), &(depth - 1).to_string(), BaseView::LiveLower).unwrap();
    }
    store
}

/// Give the lowest volume a file in which every chunk is another one, and differs with `seed`.
async fn write(store: &LocalCasLeaseStore, seed: u8) {
    let source = tempfile::tempdir().unwrap();
    let content: Vec<u8> = (0..FILE_CHUNKS).flat_map(|chunk| [[chunk, seed]; CAS_CHUNK_BYTES / 2]).flatten().collect();
    std::fs::write(source.path().join("file"), content).unwrap();
    let root = store.ingest_tree(source.path()).await.unwrap();
    store.publish_volume("0", root).unwrap();
}

/// Read the first chunks of the file one by one through the overlay `depth`. Returns what that took from the store.
fn read(store: &LocalCasLeaseStore, depth: u32, seed: u8) -> ViewReads {
    let view = store.volume_view(&depth.to_string());
    for chunk in 0..READS {
        let content = view.read("file", u64::from(chunk) * CHUNK, CHUNK).unwrap();
        assert_eq!(content, [chunk, seed].repeat(CAS_CHUNK_BYTES / 2));
    }
    view.reads()
}

#[tokio::test]
async fn a_read_through_the_deepest_overlay_takes_no_more_data_than_one_without() {
    let dir = tempfile::tempdir().unwrap();
    let store = stack(dir.path()).await;
    let reads = u64::from(READS);
    let mut costs = Vec::new();
    for depth in [0, MAX_OVERLAY_DEPTH] {
        let cost = read(&store, depth, 0);
        let volumes = u64::from(depth) + 1;
        // Each read looks at every volume of the stack again, since any of them may have changed. A tree is read once.
        assert_eq!(cost.records, reads * volumes);
        assert!(cost.trees <= volumes, "{cost:?}");
        assert_eq!((cost.chunks, cost.chunk_bytes), (reads, reads * CHUNK));
        costs.push(cost);
    }
    assert_eq!(costs[0].chunk_bytes, costs[1].chunk_bytes);

    // Another file below is there at the next read, from the one tree that changed.
    let view = store.volume_view(&MAX_OVERLAY_DEPTH.to_string());
    assert_eq!(view.read("file", 0, 2).unwrap(), [0, 0]);
    let before = view.reads();
    write(&store, 1).await;
    assert_eq!(view.read("file", 0, 2).unwrap(), [0, 1]);
    let after = view.reads();
    assert_eq!((after.trees - before.trees, after.chunks - before.chunks), (1, 1));
}
