//! `CasLeaseStore` chunk, tree, fsync-epoch and swap contract, run through the trait object against every implementation in the workspace.

use conformance_tests::InMemoryCasLeaseStore;
use cascade_leasefs::LocalCasLeaseStore;
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::identity::HostId;
use fabric_schema::lease::{Digest32, FencingToken, LeaseRecord, TargetKind};
use fabric_schema::tree::{TreeDiff, CAS_CHUNK_BYTES};
use fabric_traits::{CasLeaseStore, FabricError};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const PAGE: u64 = CAS_CHUNK_BYTES as u64;
const UNKNOWN: Digest32 = Digest32([0x5a; 32]);

/// Every implementation, with the directory that keeps its files alive.
fn stores() -> Vec<(&'static str, Box<dyn CasLeaseStore>, TempDir)> {
    let dir = || tempfile::tempdir().unwrap();
    let local = dir();
    let store = LocalCasLeaseStore::open(local.path(), LeaseTimingPolicy::default()).unwrap();
    vec![
        ("in-memory", Box::new(InMemoryCasLeaseStore::default()), dir()),
        ("local", Box::new(store), local),
    ]
}

fn write(root: &Path, relative: &str, content: &[u8]) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test]
async fn chunks_are_addressed_by_their_blake3_digest() {
    for (name, store, _dir) in stores() {
        let data = vec![7u8; CAS_CHUNK_BYTES];
        let expected = Digest32(*blake3::hash(&data).as_bytes());
        assert!(!store.has_chunk(expected).await.unwrap(), "{name}");
        assert!(matches!(store.get_chunk(expected).await, Err(FabricError::NotFound(_))), "{name}");

        assert_eq!(store.put_chunk(&data).await.unwrap(), expected, "{name}");
        assert_eq!(store.put_chunk(&data).await.unwrap(), expected, "{name}");
        assert!(store.has_chunk(expected).await.unwrap(), "{name}");
        assert_eq!(store.get_chunk(expected).await.unwrap(), data, "{name}");

        let oversized = vec![7u8; CAS_CHUNK_BYTES + 1];
        assert!(store.put_chunk(&oversized).await.is_err(), "{name}: oversized chunk accepted");
    }
}

#[tokio::test]
async fn a_corrupted_chunk_is_never_returned() {
    let dir = tempfile::tempdir().unwrap();
    let local = LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();
    let store: &dyn CasLeaseStore = &local;
    let digest = store.put_chunk(b"intact").await.unwrap();
    let chunk = fs::read_dir(dir.path().join("chunks")).unwrap().next().unwrap().unwrap();
    fs::write(chunk.path(), b"damage").unwrap();
    assert!(store.get_chunk(digest).await.is_err());
}

#[tokio::test]
async fn trees_round_trip_and_share_one_root_across_stores() {
    let source = tempfile::tempdir().unwrap();
    let multi_chunk: Vec<u8> = (0..CAS_CHUNK_BYTES * 2 + 3).map(|i| (i % 251) as u8).collect();
    write(source.path(), "nested/deep/data.bin", &multi_chunk);
    write(source.path(), "empty", b"");
    write(source.path(), "run.sh", b"#!/bin/sh\n");
    #[cfg(unix)]
    set_mode(&source.path().join("run.sh"), 0o755);

    let mut roots = Vec::new();
    for (name, store, dir) in stores() {
        let root = store.ingest_tree(source.path()).await.unwrap();
        let target = dir.path().join("out");
        write(&target, "stale", b"left over from an earlier snapshot");
        store.materialise_tree(root, &target).await.unwrap();

        assert_eq!(fs::read(target.join("nested/deep/data.bin")).unwrap(), multi_chunk, "{name}");
        assert_eq!(fs::read(target.join("empty")).unwrap(), b"", "{name}");
        assert!(!target.join("stale").exists(), "{name}: target was merged into, not replaced");
        assert_eq!(store.ingest_tree(&target).await.unwrap(), root, "{name}: round trip changed the root");

        assert!(matches!(store.materialise_tree(UNKNOWN, &target).await, Err(FabricError::NotFound(_))), "{name}");
        assert!(target.join("empty").exists(), "{name}: an unknown root cleared the target");
        let missing = dir.path().join("missing");
        assert!(matches!(store.ingest_tree(&missing).await, Err(FabricError::NotFound(_))), "{name}");
        roots.push(root);
    }
    assert!(roots.windows(2).all(|pair| pair[0] == pair[1]), "stores disagree on a tree root");
}

/// Globs come from the command line of `fabric run`.
#[tokio::test]
async fn an_overlay_brings_the_files_that_its_globs_name() {
    let (base, overlay) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write(base.path(), "kept", b"base");
    let files = ["src/deep/a.rs", "src2/a.rs", "target/out.bin", "notes.tmp"];
    for file in files {
        write(overlay.path(), file, b"overlay");
    }
    let dir = tempfile::tempdir().unwrap();
    let store = LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();
    let from = store.ingest_tree(base.path()).await.unwrap();
    let to = store.ingest_tree(overlay.path()).await.unwrap();
    let cases: [(&[&str], &[&str], &[&str]); 5] = [
        (&[], &[], &files),
        (&["**"], &["*.tmp"], &files[..3]),
        (&["src/**"], &[], &files[..1]),
        (&[], &["target/**", "notes.tmp"], &files[..2]),
        (&["src*"], &[], &files[..2]),
    ];
    let globs = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
    for (include, exclude, expected) in cases {
        let merged = store.reconcile_merkle(from, to, &globs(include), &globs(exclude)).await.unwrap();
        let mut added = store.diff_trees(from, merged.new_cas_root).await.unwrap().added;
        let mut expected = globs(expected);
        added.sort();
        expected.sort();
        assert_eq!(added, expected, "include {include:?}, exclude {exclude:?}");
    }
}

#[tokio::test]
async fn tree_diff_lists_added_modified_and_removed_files() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    for (name, store, _dir) in stores() {
        write(root, "changed", b"before");
        write(root, "kept", b"same");
        write(root, "removed", b"12");
        write(root, "tool", b"tool");
        #[cfg(unix)]
        set_mode(&root.join("tool"), 0o644);
        let base = store.ingest_tree(root).await.unwrap();

        write(root, "changed", b"after!!");
        write(root, "added", b"123");
        fs::remove_file(root.join("removed")).unwrap();
        #[cfg(unix)]
        set_mode(&root.join("tool"), 0o755);
        let next = store.ingest_tree(root).await.unwrap();
        fs::remove_file(root.join("added")).unwrap();

        let paths = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        let (modified, mode_bytes) = if cfg!(unix) { (paths(&["changed", "tool"]), 4) } else { (paths(&["changed"]), 0) };
        let expected = TreeDiff {
            added: paths(&["added"]),
            modified,
            removed: paths(&["removed"]),
            bytes_changed: 7 + 3 + 2 + mode_bytes,
        };
        assert_eq!(store.diff_trees(base, next).await.unwrap(), expected, "{name}");
        assert_eq!(store.diff_trees(base, base).await.unwrap(), TreeDiff::default(), "{name}");
        assert!(store.diff_trees(base, UNKNOWN).await.is_err(), "{name}");
    }
}

#[tokio::test]
async fn fsync_epoch_only_rises_and_a_commit_raises_it() {
    for (name, store, _dir) in stores() {
        let start = store.latest_fsync_epoch().await.unwrap();
        let advanced = store.advance_fsync_epoch().await.unwrap();
        assert!(advanced > start, "{name}");
        assert_eq!(store.latest_fsync_epoch().await.unwrap(), advanced, "{name}");

        let now = BootTime::now();
        let lease = LeaseRecord {
            lease_id: [1; 16],
            target_kind: TargetKind::Volume,
            owner_host_id: HostId([2; 32]),
            membership_epoch: 1,
            lease_ttl_ms: 10_000,
            fencing_token: FencingToken::new(1, 1),
            issued_at_boot: now,
            deadline_boot: now.saturating_add_ms(10_000),
            local_epoch_e_expiry_ms: 10_000,
            extra: BTreeMap::new(),
        };
        store.commit_extents_fenced(&lease, &[(0, vec![1])]).await.unwrap();
        assert!(store.latest_fsync_epoch().await.unwrap() > advanced, "{name}");
    }
}

#[tokio::test]
async fn fsync_epoch_survives_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let open = || LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();
    let advanced = CasLeaseStore::advance_fsync_epoch(&open()).await.unwrap();
    assert_eq!(CasLeaseStore::latest_fsync_epoch(&open()).await.unwrap(), advanced);
}

#[tokio::test]
async fn swap_pages_read_back_until_discarded() {
    let (a, b) = ([0xa; 16], [0xb; 16]);
    let page = |fill: u8| vec![fill; CAS_CHUNK_BYTES];
    for (name, store, _dir) in stores() {
        let epoch = store.latest_fsync_epoch().await.unwrap();
        store.write_swap_extent(a, PAGE, &[page(1), page(2), page(3)].concat()).await.unwrap();
        store.write_swap_extent(b, PAGE, &page(9)).await.unwrap();
        let read = store.read_swap_extent(a, 0, 5 * PAGE).await.unwrap();
        assert_eq!(read, [page(0), page(1), page(2), page(3), page(0)].concat(), "{name}");

        store.write_swap_extent(a, PAGE, &page(4)).await.unwrap();
        store.discard_swap_extent(a, 2 * PAGE, PAGE).await.unwrap();
        let read = store.read_swap_extent(a, PAGE, 3 * PAGE).await.unwrap();
        assert_eq!(read, [page(4), page(0), page(3)].concat(), "{name}: discard range");
        assert_eq!(store.read_swap_extent(b, PAGE, PAGE).await.unwrap(), page(9), "{name}: devices are separate");

        assert_eq!(store.latest_fsync_epoch().await.unwrap(), epoch, "{name}: swap moved the fsync epoch");
        let digest = Digest32(*blake3::hash(&page(9)).as_bytes());
        assert!(!store.has_chunk(digest).await.unwrap(), "{name}: swap reached the CAS");

        for (offset, len) in [(1, PAGE), (0, PAGE - 1), (u64::MAX - PAGE + 1, PAGE)] {
            assert!(store.read_swap_extent(a, offset, len).await.is_err(), "{name}: read {offset}+{len}");
            assert!(store.discard_swap_extent(a, offset, len).await.is_err(), "{name}: discard {offset}+{len}");
        }
        assert!(store.write_swap_extent(a, 0, &[1, 2, 3]).await.is_err(), "{name}: partial page");
    }
}
