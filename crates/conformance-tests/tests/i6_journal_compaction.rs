//! What small objects take of the disks of ten hosts, before and after their journal is compacted into stripes.
#![cfg(unix)]

mod journal_hosts;

use fabric_node::daemon::FabricDaemon;
use fabric_schema::clock::BootTime;
use journal_hosts::enrolled;

/// As many as `(8, 2)` needs.
const HOSTS: usize = 10;
const OBJECT: usize = 4096;
const OBJECTS: u64 = 128;
/// Longer than an entry stays in the journal of a host that is there.
const AGE_MS: u64 = 10 * 60 * 1_000;

fn stored(daemons: &[FabricDaemon]) -> u64 {
    daemons.iter().map(|daemon| daemon.wal_stored_bytes().unwrap().total()).sum()
}

#[tokio::test(flavor = "multi_thread")]
async fn small_objects_take_less_than_half_the_disk_once_they_are_in_stripes() {
    let dir = tempfile::tempdir().unwrap();
    let sockets = tempfile::tempdir().unwrap();
    let daemons = enrolled(HOSTS, dir.path(), sockets.path()).await;

    let mut objects = Vec::new();
    for number in 0..OBJECTS {
        let object = number.to_le_bytes().repeat(OBJECT / 8);
        let (digest, ..) = daemons[0].cas_put(&object).await.unwrap();
        objects.push((digest, object));
    }
    let written = OBJECTS * OBJECT as u64;
    let journalled = stored(&daemons);
    assert!(journalled >= 3 * written, "{journalled} bytes for {written}");

    let aged = BootTime::now().saturating_add_ms(AGE_MS);
    for daemon in &daemons {
        daemon.compact_wal_once(aged).await.unwrap();
    }
    let compacted = stored(&daemons);
    println!("{journalled} bytes, then {compacted}, for {written}");
    // `(8, 2)` is 5/4, and the implementation plan allows up to 3/2 with all that goes with it.
    assert!(4 * compacted >= 5 * written && 2 * compacted <= 3 * written, "{compacted} bytes for {written}");

    // Any two hosts can be lost, the one that wrote the objects too.
    for lost in &daemons[..2] {
        lost.shutdown();
    }
    for (digest, object) in objects {
        assert!(daemons[HOSTS - 1].cas_get(digest).await.unwrap() == object);
    }
    for daemon in &daemons[2..] {
        daemon.shutdown();
    }
}
