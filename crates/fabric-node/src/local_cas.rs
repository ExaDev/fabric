//! The `CasLeaseStore` of a host, in the directory `cas` of its state, and the one of the snapshots of its microVMs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use cascade_leasefs::LocalCasLeaseStore;
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::lease::{Digest32, FencingToken};
use fabric_traits::{CasLeaseStore, FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::daemon::hex_encode;
use crate::daemon_m20::write_atomic_local;

/// `wal/fence.cbor` as a host wrote it that kept its store with `fabric-checkpoint`.
#[derive(Decode)]
#[cbor(map)]
struct EarlierFences {
    #[n(1)]
    persisted_gen: u64,
    #[n(2)]
    fsync_epoch: u64,
    #[n(3)]
    fences: BTreeMap<[u8; 16], FencingToken>,
    #[n(4)]
    pinned: BTreeMap<[u8; 32], BootTime>,
    #[n(5)]
    latest_root: Digest32,
}

/// The same file as `cascade-leasefs` reads it.
#[derive(Encode)]
#[cfg_attr(test, derive(Decode))]
#[cbor(map)]
struct Fences {
    #[n(1)]
    persisted_gen: u64,
    #[n(2)]
    fences: BTreeMap<[u8; 16], FencingToken>,
    #[n(3)]
    pinned: BTreeMap<[u8; 32], BootTime>,
    #[n(4)]
    latest_root: Digest32,
    #[n(5)]
    fsync_epoch: u64,
}

/// Open the store below `state_dir`, which gives it a new `persisted_gen`.
///
/// A store that an earlier version left there keeps its chunks, trees and volumes, and its fences and epochs, since a fence that went back would let a stale owner write.
pub async fn open(state_dir: &Path) -> FabricResult<LocalCasLeaseStore> {
    let root = state_dir.join("cas");
    carry_over(&root)?;
    let store = LocalCasLeaseStore::open(root, LeaseTimingPolicy::default())?;
    // The first epoch belongs to the store itself, whose generation is durable by now. A checkpoint needs an epoch above its own number, so the first one would be refused without it.
    if store.latest_fsync_epoch().await? == 0 {
        store.advance_fsync_epoch().await?;
    }
    Ok(store)
}

/// The snapshots of the microVMs of a host, which only its checkpoint graph writes.
pub struct SnapshotStore {
    /// The store itself.
    pub store: LocalCasLeaseStore,
    root: PathBuf,
}

impl SnapshotStore {
    /// Open the store below `state_dir`.
    pub fn open(state_dir: &Path) -> FabricResult<Self> {
        let root = state_dir.join("checkpoints/snapshots");
        let store = LocalCasLeaseStore::open(&root, LeaseTimingPolicy::default())?;
        Ok(Self { store, root })
    }

    /// Remove every tree and chunk whose digest is not in `digests`, and return how many files that were. Nobody may use the store meanwhile.
    pub fn keep_only(&self, digests: &BTreeSet<Digest32>) -> FabricResult<u64> {
        let failed = |e: std::io::Error| FabricError::Transport(format!("collect the snapshots: {e}"));
        let mut removed = 0;
        for (directory, extension) in [("trees", "cbor"), ("chunks", "blk")] {
            let names: BTreeSet<_> = digests.iter().map(|digest| format!("{}.{extension}", hex_encode(&digest.0))).collect();
            for entry in fs::read_dir(self.root.join(directory)).map_err(failed)? {
                let entry = entry.map_err(failed)?;
                // A file of another name is what a crash left of one.
                if !entry.file_name().to_str().is_some_and(|name| names.contains(name)) {
                    fs::remove_file(entry.path()).map_err(failed)?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
}

fn carry_over(root: &Path) -> FabricResult<()> {
    let failed = |what: &str, e: std::io::Error| FabricError::Transport(format!("{what} of the earlier store: {e}"));
    let path = root.join("wal/fence.cbor");
    if !path.exists() {
        return Ok(());
    }
    let bytes = fs::read(&path).map_err(|e| failed("read the fences", e))?;
    // The epoch is a number where the other form has the fences, so a file is of one form only.
    let Ok(earlier) = minicbor::decode::<EarlierFences>(&bytes) else {
        return Ok(());
    };
    // The fences come last, because they say that the rest is done.
    let volumes = root.join("volumes");
    if volumes.exists() {
        let manifests = root.join("manifests");
        fs::create_dir_all(&manifests).map_err(|e| failed("make room for the volumes", e))?;
        for entry in fs::read_dir(&volumes).map_err(|e| failed("list the volumes", e))? {
            let entry = entry.map_err(|e| failed("list the volumes", e))?;
            fs::rename(entry.path(), manifests.join(entry.file_name())).map_err(|e| failed("move a volume", e))?;
        }
        fs::remove_dir(&volumes).map_err(|e| failed("remove the directory", e))?;
    }
    let fences = Fences {
        persisted_gen: earlier.persisted_gen,
        fences: earlier.fences,
        pinned: earlier.pinned,
        latest_root: earlier.latest_root,
        fsync_epoch: earlier.fsync_epoch,
    };
    let bytes = minicbor::to_vec(&fences).map_err(|e| FabricError::InvalidState(format!("encode fences: {e}")))?;
    write_atomic_local(&path, &bytes)
}

#[cfg(test)]
mod tests {
    use fabric_schema::identity::HostId;
    use fabric_schema::lease::{LeaseRecord, TargetKind};

    use super::*;

    fn lease(fence: FencingToken) -> LeaseRecord {
        let now = BootTime::now();
        LeaseRecord {
            lease_id: [1; 16],
            target_kind: TargetKind::Volume,
            owner_host_id: HostId([2; 32]),
            membership_epoch: 1,
            lease_ttl_ms: 10_000,
            fencing_token: fence,
            issued_at_boot: now,
            deadline_boot: now.saturating_add_ms(10_000),
            local_epoch_e_expiry_ms: 10_000,
            extra: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn a_new_store_has_an_epoch_for_its_first_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path()).await.unwrap();
        assert_eq!(store.persisted_gen().unwrap(), 1);
        let first = store.advance_fsync_epoch().await.unwrap();
        assert!(first > 1);
        drop(store);
        let store = open(dir.path()).await.unwrap();
        assert_eq!(store.persisted_gen().unwrap(), 2);
        assert_eq!(store.latest_fsync_epoch().await.unwrap(), first);
    }

    #[tokio::test]
    async fn a_store_of_an_earlier_version_keeps_its_data_fences_and_epochs() {
        let dir = tempfile::tempdir().unwrap();
        // A volume of today's form without layers is a volume of the earlier one.
        let written = open(dir.path()).await.unwrap();
        let volume = written
            .commit_extents_fenced(&lease(FencingToken::new(1, 1)), &[(0, vec![7; 4096])])
            .await
            .unwrap()
            .new_cas_root;
        drop(written);
        let root = dir.path().join("cas");
        fs::rename(root.join("manifests"), root.join("volumes")).unwrap();
        let pinned = BTreeMap::from([([3u8; 32], BootTime::from_millis(12_345))]);
        // Field by field, because a file made with `EarlierFences` would agree with it whatever its numbers are.
        let mut earlier = minicbor::Encoder::new(Vec::new());
        earlier.map(5).unwrap();
        earlier.u8(1).unwrap().u64(6).unwrap();
        earlier.u8(2).unwrap().u64(40).unwrap();
        earlier.u8(3).unwrap().encode(BTreeMap::from([([1u8; 16], FencingToken::new(5, 9))])).unwrap();
        earlier.u8(4).unwrap().encode(&pinned).unwrap();
        earlier.u8(5).unwrap().encode(volume).unwrap();
        fs::write(root.join("wal/fence.cbor"), earlier.into_writer()).unwrap();

        let store = open(dir.path()).await.unwrap();
        // The store has written its file again by now, with what it understood of it.
        let kept: Fences = minicbor::decode(&fs::read(root.join("wal/fence.cbor")).unwrap()).unwrap();
        assert_eq!(kept.pinned, pinned);
        assert_eq!(store.persisted_gen().unwrap(), 7);
        assert_eq!(store.latest_fsync_epoch().await.unwrap(), 40);
        assert_eq!(store.fetch_range(volume, 0, 4096).await.unwrap(), vec![7; 4096]);
        let stale = store.commit_extents_fenced(&lease(FencingToken::new(5, 8)), &[(0, vec![1])]).await;
        assert!(matches!(stale, Err(FabricError::StaleFence { .. })));
        // What the volume held before is still below the next write.
        let next = store
            .commit_extents_fenced(&lease(FencingToken::new(5, 9)), &[(4096, vec![8; 4096])])
            .await
            .unwrap();
        assert_eq!(store.fetch_range(next.new_cas_root, 0, 4096).await.unwrap(), vec![7; 4096]);
        drop(store);
        assert_eq!(open(dir.path()).await.unwrap().persisted_gen().unwrap(), 8);
    }
}
