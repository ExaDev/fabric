//! `CheckpointDag` over a `CasLeaseStore`: bisecting a history, comparing its ends and forking from it.

use cascade_leasefs::LocalCasLeaseStore;
use fabric_checkpoint::vm_snapshot::{DISK, Layout, PIECE_BYTES};
use fabric_checkpoint::{CHECKPOINT_ABI, CheckpointDag};
use fabric_schema::clock::LeaseTimingPolicy;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::CheckpointAbi;
use fabric_traits::{CasLeaseStore, FabricError};
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

const COMMITS: usize = 12;
const FIRST_BAD: usize = 5;
const KVM: CheckpointAbi = CheckpointAbi::KvmDirtyRam;

#[tokio::test]
async fn bisect_finds_the_first_bad_checkpoint_of_a_history() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();
    let cas: &dyn CasLeaseStore = &store;
    // The first epoch belongs to the store itself.
    cas.advance_fsync_epoch().await.unwrap();
    let mut dag = CheckpointDag::open(dir.path(), 64).unwrap();
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();

    let mut ids: Vec<String> = Vec::new();
    for step in 0..COMMITS {
        let state = if step >= FIRST_BAD { "BUG" } else { "ok" };
        fs::write(workspace.join("app.txt"), format!("step={step} {state}\n")).unwrap();
        fs::write(workspace.join("ignore.tmp"), b"noise").unwrap();
        let root = cas.ingest_tree(&workspace).await.unwrap();
        let node = dag
            .record_checkpoint(
                cas,
                ids.last().cloned(),
                "sess-main".into(),
                root,
                None,
                None,
                BTreeMap::from([("vault_secret_ref/api".into(), "secret://k/1".into())]),
            )
            .await
            .unwrap();
        ids.push(node.checkpoint_id);
    }

    let older_dir = tempfile::tempdir().unwrap();
    let older = LocalCasLeaseStore::open(older_dir.path(), LeaseTimingPolicy::default()).unwrap();
    let root = dag.get(&ids[0]).unwrap().cas_root;
    let stale = dag
        .record_checkpoint(&older, ids.last().cloned(), "sess-main".into(), root, None, None, BTreeMap::new())
        .await;
    assert!(stale.is_err(), "an fsync epoch behind the checkpoints must be refused");

    let found = dag
        .bisect_chain(cas, &dir.path().join("bisect"), &ids[0], &ids[COMMITS - 1], |tree, checkpoint| {
            assert!(checkpoint.egress_blocked);
            assert_eq!(checkpoint.reconcile_mode, "none");
            assert!(checkpoint.cold_base_view_snapshot_tcp);
            Ok(!fs::read_to_string(tree.join("app.txt")).unwrap().contains("BUG"))
        })
        .await
        .unwrap();
    assert_eq!(found.culprit_checkpoint_id, ids[FIRST_BAD]);
    assert!(
        found.checked_steps <= COMMITS.ilog2() as usize + 1,
        "{} checks is not a binary search of {COMMITS}",
        found.checked_steps
    );

    let first = dag.get(&ids[0]).unwrap().cas_root;
    let last = dag.get(&ids[COMMITS - 1]).unwrap().cas_root;
    assert_eq!(cas.diff_trees(first, last).await.unwrap().modified, ["app.txt"]);

    fs::remove_file(workspace.join("ignore.tmp")).unwrap();
    let base = cas.ingest_tree(&workspace).await.unwrap();
    let merged = cas
        .reconcile_merkle(base, last, &["app.txt".into()], &["*.tmp".into()])
        .await
        .unwrap();
    let view = dir.path().join("view");
    cas.materialise_tree(merged.new_cas_root, &view).await.unwrap();
    assert!(view.join("app.txt").exists());
    assert!(!view.join("ignore.tmp").exists());

    let fork = dag
        .fork_cow(cas, &ids[FIRST_BAD], "sess-fork".into(), Some("snapshot".into()))
        .await
        .unwrap();
    assert!(fork.egress_blocked);
    assert!(!fork.metadata.contains_key("vault_secret_ref/api"));
}

/// Each writer has a graph of its own, as another process would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checkpoints_that_are_recorded_at_the_same_time_are_all_kept() {
    const WRITERS: usize = 8;
    const RECORDS: usize = 25;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap());
    store.advance_fsync_epoch().await.unwrap();
    let writers: Vec<_> = (0..WRITERS)
        .map(|writer| {
            let store = Arc::clone(&store);
            let mut dag = CheckpointDag::open(dir.path(), 2 * WRITERS * RECORDS).unwrap();
            tokio::spawn(async move {
                let mut parent = None;
                for _ in 0..RECORDS {
                    let (session, root) = (format!("sess-{writer}"), Digest32([0; 32]));
                    let node = dag
                        .record_checkpoint(store.as_ref(), parent, session, root, None, None, BTreeMap::new())
                        .await
                        .unwrap();
                    parent = Some(node.checkpoint_id);
                }
            })
        })
        .collect();
    for writer in writers {
        writer.await.unwrap();
    }

    let dag = CheckpointDag::open(dir.path(), 2 * WRITERS * RECORDS).unwrap();
    for writer in 0..WRITERS {
        let mut next = dag.latest_for_session(&format!("sess-{writer}"));
        let mut recorded = 0;
        while let Some(node) = next {
            recorded += 1;
            next = node.parent_id.as_deref().and_then(|parent| dag.get(parent));
        }
        assert_eq!(recorded, RECORDS, "of writer {writer}");
    }
}

#[tokio::test]
async fn a_checkpoint_that_waits_for_the_graph_takes_its_epoch_after_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();
    store.advance_fsync_epoch().await.unwrap();
    let mut dag = CheckpointDag::open(dir.path(), 64).unwrap();
    // What another process has while it changes the graph.
    let graph = fs::File::create(dir.path().join("checkpoints/dag.lock")).unwrap();
    graph.lock().unwrap();

    let mut checkpoint = std::pin::pin!(dag.record_checkpoint(
        &store,
        None,
        "sess-main".into(),
        Digest32([0; 32]),
        None,
        None,
        BTreeMap::new(),
    ));
    // One poll takes it as far as it gets without the graph, because the store advances its epoch without a wait.
    tokio::select! {
        biased;
        early = &mut checkpoint => panic!("the graph is locked: {early:?}"),
        () = std::future::ready(()) => {}
    }
    let of_the_other = store.advance_fsync_epoch().await.unwrap();
    drop(graph);
    let node = checkpoint.await.unwrap();
    assert!(node.fsync_epoch > of_the_other, "{} is not after {of_the_other}", node.fsync_epoch);
}

/// Checkpoints of the snapshots of one VM, whose guest writes to one page between two of them.
#[tokio::test]
async fn the_snapshots_of_a_vm_share_the_memory_that_its_guest_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();
    // The first epoch belongs to the store itself.
    store.advance_fsync_epoch().await.unwrap();
    let mut dag = CheckpointDag::open(dir.path(), 64).unwrap();
    let snapshot = dir.path().join("snapshot");
    fs::create_dir_all(&snapshot).unwrap();
    fs::write(snapshot.join("config.json"), b"{}").unwrap();

    // Two pieces that differ, one of zeros, and a part of a piece.
    let mut memory = [vec![1; PIECE_BYTES], vec![2; PIECE_BYTES], vec![0; PIECE_BYTES], vec![3; PIECE_BYTES / 2]].concat();
    let mut images = Vec::new();
    let mut nodes = Vec::new();
    let mut chunks = Vec::new();
    for step in 0..3u8 {
        memory[PIECE_BYTES + 7] = 10 + step;
        fs::write(snapshot.join("memory-ranges"), &memory).unwrap();
        fs::write(snapshot.join("state.json"), format!("{{\"step\": {step}}}")).unwrap();
        let metadata = BTreeMap::from([("mig_id".to_owned(), format!("mig-{step}"))]);
        nodes.push(dag.commit_vm_snapshot(&store, (&snapshot, KVM), "app", metadata).await.unwrap());
        images.push(memory.clone());
        chunks.push(store.stored_chunk_count().unwrap());
    }
    // The snapshot itself is as it was.
    assert_eq!(fs::read_dir(&snapshot).unwrap().count(), 3);

    // The piece that the guest wrote to, the state, and the index.
    assert_eq!([chunks[1] - chunks[0], chunks[2] - chunks[1]], [3, 3]);
    assert_eq!(nodes[0].parent_id, None);
    for pair in nodes.windows(2) {
        assert_eq!(pair[1].parent_id.as_ref(), Some(&pair[0].checkpoint_id));
        assert_eq!(pair[1].metadata[CHECKPOINT_ABI], "KvmDirtyRam");
    }
    assert_eq!(nodes[2].metadata["mig_id"], "mig-2");

    let ids = (&nodes[0].checkpoint_id, &nodes[2].checkpoint_id);
    let mut seen = Vec::new();
    dag.bisect_chain(&store, &dir.path().join("bisect"), ids.0, ids.1, |restored, _| {
        seen.push(fs::read(restored.join("memory-ranges")).unwrap());
        assert_eq!(fs::read_to_string(restored.join("state.json")).unwrap(), "{\"step\": 1}");
        assert_eq!(fs::read_dir(restored).unwrap().count(), 3);
        Ok(true)
    })
    .await
    .unwrap();
    assert!(seen == [images[1].clone()], "the memory is not the one of the snapshot");
}

/// A template is what clones start from, so nothing takes it away until it is retired or another one takes its place.
#[tokio::test]
async fn only_a_template_that_is_not_retired_is_kept_for_clones() {
    const CAP: usize = 4;
    let dir = tempfile::tempdir().unwrap();
    let store = LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();
    store.advance_fsync_epoch().await.unwrap();
    let mut dag = CheckpointDag::open(dir.path(), CAP).unwrap();
    let snapshot = dir.path().join("snapshot");
    fs::create_dir_all(&snapshot).unwrap();
    fs::write(snapshot.join("memory-ranges"), [7; 100]).unwrap();
    let disk = [vec![0; PIECE_BYTES], vec![5; 10]].concat();
    fs::write(snapshot.join(DISK), &disk).unwrap();

    let first = dag.commit_template(&store, (&snapshot, KVM), "app", BTreeMap::new()).await.unwrap();
    let restored = dir.path().join("restored");
    CheckpointDag::materialise(&store, dag.template(&first.checkpoint_id).unwrap(), &restored).await.unwrap();
    assert!(fs::read(restored.join(DISK)).unwrap() == disk, "the disk is not the one of the snapshot");
    assert_eq!(fs::read_dir(&restored).unwrap().count(), 2);

    let overflow = async |dag: &mut CheckpointDag, id: &str| {
        for _ in 0..2 * CAP {
            dag.commit_vm_snapshot(&store, (&snapshot, KVM), "app", BTreeMap::new()).await.unwrap();
        }
        dag.get(id).is_some()
    };
    assert!(overflow(&mut dag, &first.checkpoint_id).await);
    let reopened = CheckpointDag::open(dir.path(), CAP).unwrap();
    assert_eq!(reopened.template(&first.checkpoint_id).unwrap(), &first);
    assert_eq!(reopened.template_roots().folded_roots, [first.cas_root]);

    // A checkpoint that is no template, and a fork of one that is.
    let plain = dag.latest_for_session("app").unwrap().checkpoint_id.clone();
    let fork = dag.fork_cow(&store, &first.checkpoint_id, "fork".into(), None).await.unwrap().checkpoint_id;
    for id in [&plain, &fork] {
        assert!(matches!(dag.template(id), Err(FabricError::Denied(_))), "{id}");
        assert!(dag.retire_template(&store, id).await.is_err(), "{id}");
    }

    // The next template of the session takes the place of the first.
    fs::write(snapshot.join("memory-ranges"), [8; 100]).unwrap();
    let second = dag.commit_template(&store, (&snapshot, KVM), "app", BTreeMap::new()).await.unwrap();
    assert!(dag.template(&first.checkpoint_id).is_err());
    let pinned = dag.template_roots().clone();
    assert_eq!(pinned.folded_roots, [second.cas_root]);

    dag.retire_template(&store, &second.checkpoint_id).await.unwrap();
    assert!(dag.template(&second.checkpoint_id).is_err());
    assert_eq!(dag.template_roots().folded_roots, []);
    assert!(dag.template_roots().gc_epoch > pinned.gc_epoch);
    assert!(!overflow(&mut dag, &second.checkpoint_id).await, "a retired template leaves the ring");
}

/// The snapshots of each VMM have their large files in pieces, so that the store holds what two of them share once, and come back as they were.
#[tokio::test]
async fn the_large_files_of_every_vmm_go_to_the_store_in_pieces() {
    for (abi, state) in [(KVM, "state.json"), (CheckpointAbi::UnifiedArm64Vmm, "core-vmm-state.cbor")] {
        let layout = Layout::of(abi).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();
        store.advance_fsync_epoch().await.unwrap();
        let mut dag = CheckpointDag::open(dir.path(), 64).unwrap();
        let snapshot = dir.path().join("snapshot");
        fs::create_dir_all(&snapshot).unwrap();
        fs::write(snapshot.join(state), b"state").unwrap();
        let large: Vec<&str> = [layout.memory, DISK].into_iter().chain(layout.plugged_memory).collect();
        // Each has a piece of its own, one of zeros, and one that all have.
        for (number, name) in (1u8..).zip(&large) {
            let contents = [vec![number; PIECE_BYTES], vec![0; PIECE_BYTES], vec![9; 10]].concat();
            fs::write(snapshot.join(name), contents).unwrap();
        }
        let template = dag.commit_template(&store, (&snapshot, abi), "app", BTreeMap::new()).await.unwrap();
        assert_eq!(template.vm_abi(), Some(abi));

        // What the tree has in the place of a large file is small, whatever the size of the file is.
        let tree = dir.path().join("tree");
        store.materialise_tree(template.cas_root, &tree).await.unwrap();
        for entry in fs::read_dir(&tree).unwrap().map(Result::unwrap) {
            let (name, bytes) = (entry.file_name(), entry.metadata().unwrap().len());
            assert!(bytes < PIECE_BYTES as u64, "{} has {bytes} bytes in the tree of {abi:?}", name.display());
        }

        let restored = dir.path().join("restored");
        CheckpointDag::materialise(&store, &template, &restored).await.unwrap();
        let files = |dir: &std::path::Path| -> BTreeMap<_, _> {
            let entries = fs::read_dir(dir).unwrap().map(Result::unwrap);
            entries.map(|entry| (entry.file_name(), fs::read(entry.path()).unwrap())).collect()
        };
        assert!(files(&restored) == files(&snapshot), "a snapshot of {abi:?} came back as another one");
    }
    for abi in [CheckpointAbi::None, CheckpointAbi::OpaqueCasDag] {
        assert_eq!(Layout::of(abi), None);
    }
}
