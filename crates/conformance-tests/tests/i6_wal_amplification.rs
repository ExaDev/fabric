//! What a small synchronous write costs the disks that keep it, by the count of the kernel. That count is of the whole process, so this file has one test.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;

use cascade_leasefs::LocalCasLeaseStore;
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::identity::HostId;
use fabric_schema::lease::{FencingToken, LeaseRecord, TargetKind};
use fabric_traits::CasLeaseStore;

const WRITE: usize = 4096;
const WRITES: u64 = 128;
const GROUP: u64 = 16;

/// Bytes that this process has caused to be sent to a disk.
fn written() -> u64 {
    let io = fs::read_to_string("/proc/self/io").unwrap();
    let count = io.lines().find_map(|line| line.strip_prefix("write_bytes: ")).unwrap();
    count.parse().unwrap()
}

/// Content of a write that no other has.
fn block(write: u64) -> Vec<u8> {
    write.to_le_bytes().repeat(WRITE / 8)
}

/// The bytes for each byte of the first and of the last [`GROUP`] of writes.
fn amplification(costs: &[u64]) -> (u64, u64) {
    let group = GROUP as usize;
    let of = |costs: &[u64]| costs.iter().sum::<u64>() / (GROUP * WRITE as u64);
    (of(&costs[..group]), of(&costs[costs.len() - group..]))
}

fn lease(fencing_token: FencingToken) -> LeaseRecord {
    let now = BootTime::now();
    let deadline_boot = now.saturating_add_ms(15_000);
    LeaseRecord {
        lease_id: [1; 16],
        target_kind: TargetKind::Volume,
        owner_host_id: HostId([1; 32]),
        membership_epoch: 1,
        lease_ttl_ms: 15_000,
        fencing_token,
        issued_at_boot: now,
        deadline_boot,
        local_epoch_e_expiry_ms: deadline_boot.as_millis(),
        extra: BTreeMap::new(),
    }
}

#[tokio::test]
async fn a_small_write_costs_the_same_however_many_came_before_it() {
    // Not the directory for temporary files, which may be in memory.
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();

    let store = LocalCasLeaseStore::open(dir.path().join("local"), LeaseTimingPolicy::default()).unwrap();
    let mut fence = FencingToken::new(1, 1);
    let mut costs = Vec::new();
    for write in 0..WRITES {
        let before = written();
        fence = store.commit_extents_fenced(&lease(fence), &[(0, block(write))]).await.unwrap().applied_fence;
        costs.push(written() - before);
    }
    let (first, last) = amplification(&costs);
    println!("{first} bytes for each byte at first, {last} at last");
    // The kernel counts nothing for a file system in memory.
    assert!(first >= 1, "{costs:?}");
    assert!(last <= first, "{costs:?}");
}
