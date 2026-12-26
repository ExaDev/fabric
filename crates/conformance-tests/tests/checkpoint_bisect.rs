//! `CheckpointDag` over a `CasLeaseStore`: bisecting a history, comparing its ends and forking from it.

use cascade_leasefs::LocalCasLeaseStore;
use fabric_checkpoint::CheckpointDag;
use fabric_schema::clock::LeaseTimingPolicy;
use fabric_traits::CasLeaseStore;
use std::collections::BTreeMap;
use std::fs;

const COMMITS: usize = 12;
const FIRST_BAD: usize = 5;

#[tokio::test]
async fn bisect_finds_the_first_bad_checkpoint_of_a_history() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalCasLeaseStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();
    let cas: &dyn CasLeaseStore = &store;
    let mut dag = CheckpointDag::open(dir.path(), 64).unwrap();
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();

    let mut ids: Vec<String> = Vec::new();
    let mut epoch = 10;
    for step in 0..COMMITS {
        let state = if step >= FIRST_BAD { "BUG" } else { "ok" };
        fs::write(workspace.join("app.txt"), format!("step={step} {state}\n")).unwrap();
        fs::write(workspace.join("ignore.tmp"), b"noise").unwrap();
        let root = cas.ingest_tree(&workspace).await.unwrap();
        epoch += 1;
        let node = dag
            .record_checkpoint(
                ids.last().cloned(),
                "sess-main".into(),
                root,
                epoch,
                None,
                None,
                BTreeMap::from([("vault_secret_ref/api".into(), "secret://k/1".into())]),
            )
            .unwrap();
        ids.push(node.checkpoint_id);
    }

    let stale = dag.record_checkpoint(
        ids.last().cloned(),
        "sess-main".into(),
        dag.get(&ids[0]).unwrap().cas_root,
        1,
        None,
        None,
        BTreeMap::new(),
    );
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
        .fork_cow(&ids[FIRST_BAD], "sess-fork".into(), epoch + 1, Some("snapshot".into()))
        .unwrap();
    assert!(fork.egress_blocked);
    assert!(!fork.metadata.contains_key("vault_secret_ref/api"));
}
