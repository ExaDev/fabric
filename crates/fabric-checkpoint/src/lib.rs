#![forbid(unsafe_code)]
//! Tier A content-addressed `4 KB` BLAKE3 storage, fenced `CasLeaseStore`, Merkle
//! `overlay_of` reconciliation, `$O(1)` tree diffs, and `checkpoint_dag` `bisect`.
//!
//! Strictly free of `VmmDriver`, `fabric-oci`, FUSE/POSIX kernel types, and `std::time::Instant`.

pub mod loops;

use async_trait::async_trait;
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::lease::{Digest32, FencingToken, LeaseRecord, StackReleaseSpec};
use fabric_schema::runtime::ArtifactRoot;
use fabric_schema::tree::{MerkleTree, TreeDiff, TreeFileEntry, CAS_CHUNK_BYTES};
use fabric_traits::{
    swap_pages, CasLeaseStore, ExtentCommitResult, FabricError, FabricResult, ReconcileReport,
};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Mutex;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
struct ExtentRef {
    #[n(1)]
    offset: u64,
    #[n(2)]
    chunk_digest: Digest32,
    #[n(3)]
    len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
struct ExtentVolume {
    #[n(1)]
    total_len: u64,
    #[n(2)]
    extents: Vec<ExtentRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
struct WalFenceState {
    #[n(1)]
    persisted_gen: u64,
    #[n(2)]
    latest_fsync_epoch: u64,
    #[n(3)]
    fences: BTreeMap<[u8; 16], FencingToken>,
    #[n(4)]
    pinned: BTreeMap<[u8; 32], BootTime>,
    #[n(5)]
    latest_extent_root: Digest32,
}

/// Swap pages by device and page number.
type SwapPages = BTreeMap<([u8; 16], u64), Vec<u8>>;

/// Local Tier A `CasLeaseStore` storing `4 KB` CAS chunks, Merkle directory trees, and `fsync()` WAL fences.
#[derive(Debug)]
pub struct LocalCasStore {
    cas_dir: PathBuf,
    policy: LeaseTimingPolicy,
    state: Mutex<WalFenceState>,
    /// Held in memory only, so guest memory never reaches the disk in the clear.
    swap: Mutex<SwapPages>,
}

impl LocalCasStore {
    pub fn open(state_dir: impl AsRef<Path>, policy: LeaseTimingPolicy) -> FabricResult<Self> {
        let cas_dir = state_dir.as_ref().join("cas");
        for sub in ["chunks", "volumes", "trees", "wal"] {
            fs::create_dir_all(cas_dir.join(sub))
                .map_err(|e| FabricError::Transport(format!("create cas/{sub}: {e}")))?;
        }

        let wal_path = cas_dir.join("wal/fence.cbor");
        let state = if wal_path.exists() {
            let bytes = fs::read(&wal_path)
                .map_err(|e| FabricError::Transport(format!("read cas wal: {e}")))?;
            let mut decoded: WalFenceState = minicbor::decode(&bytes)
                .map_err(|e| FabricError::Transport(format!("decode cas wal: {e}")))?;
            decoded.persisted_gen = decoded.persisted_gen.saturating_add(1);
            decoded
        } else {
            WalFenceState {
                persisted_gen: 1,
                latest_fsync_epoch: 1,
                fences: BTreeMap::new(),
                pinned: BTreeMap::new(),
                latest_extent_root: Digest32([0u8; 32]),
            }
        };

        let store = Self {
            cas_dir,
            policy,
            state: Mutex::new(state),
            swap: Mutex::default(),
        };
        store.flush_wal_blocking()?;
        Ok(store)
    }

    pub async fn latest_fsync_epoch(&self) -> u64 {
        self.state.lock().await.latest_fsync_epoch
    }

    pub async fn persisted_gen(&self) -> u64 {
        self.state.lock().await.persisted_gen
    }

    pub async fn bump_fsync_epoch(&self) -> FabricResult<u64> {
        let mut guard = self.state.lock().await;
        guard.latest_fsync_epoch = guard.latest_fsync_epoch.saturating_add(1);
        let next = guard.latest_fsync_epoch;
        let bytes = minicbor::to_vec(&*guard)
            .map_err(|e| FabricError::Transport(format!("encode wal: {e}")))?;
        write_atomic_sync(&self.cas_dir.join("wal/fence.cbor"), &bytes)?;
        Ok(next)
    }

    fn flush_wal_blocking(&self) -> FabricResult<()> {
        let guard = self
            .state
            .try_lock()
            .map_err(|_| FabricError::Transport("cas wal locked".into()))?;
        let bytes = minicbor::to_vec(&*guard)
            .map_err(|e| FabricError::Transport(format!("encode wal: {e}")))?;
        write_atomic_sync(&self.cas_dir.join("wal/fence.cbor"), &bytes)
    }

    /// Put raw bytes (`<= 4 KB` chunk) into content-addressed disk store.
    pub fn put_chunk(&self, data: &[u8]) -> FabricResult<Digest32> {
        let digest = Digest32(*blake3::hash(data).as_bytes());
        let p = self.cas_dir.join("chunks").join(format!("{}.blk", hex(&digest.0)));
        if !p.exists() {
            write_atomic_sync(&p, data)?;
        }
        Ok(digest)
    }

    pub fn get_chunk(&self, digest: Digest32) -> FabricResult<Vec<u8>> {
        let p = self.cas_dir.join("chunks").join(format!("{}.blk", hex(&digest.0)));
        fs::read(&p).map_err(|e| FabricError::NotFound(format!("missing chunk {}: {e}", hex(&digest.0))))
    }

    pub fn put_tree(&self, tree: &MerkleTree) -> FabricResult<Digest32> {
        let (cbor, digest) = tree.encode_with_root()?;
        let p = self.cas_dir.join("trees").join(format!("{}.cbor", hex(&digest.0)));
        if !p.exists() {
            write_atomic_sync(&p, &cbor)?;
        }
        Ok(digest)
    }

    pub fn get_tree(&self, root: Digest32) -> FabricResult<MerkleTree> {
        let p = self.cas_dir.join("trees").join(format!("{}.cbor", hex(&root.0)));
        if !p.exists() && root == Digest32([0u8; 32]) {
            return Ok(MerkleTree::default());
        }
        let bytes = fs::read(&p)
            .map_err(|e| FabricError::NotFound(format!("missing tree {}: {e}", hex(&root.0))))?;
        minicbor::decode(&bytes)
            .map_err(|e| FabricError::Transport(format!("decode merkle tree: {e}")))
    }

    /// Walk `dir` recursively, deduplicate all file contents into `4 KB` CAS chunks, and return root digest.
    pub fn ingest_directory(&self, dir: &Path) -> FabricResult<Digest32> {
        let mut tree = MerkleTree::default();
        self.walk_ingest(dir, dir, &mut tree)?;
        self.put_tree(&tree)
    }

    fn walk_ingest(&self, root: &Path, dir: &Path, tree: &mut MerkleTree) -> FabricResult<()> {
        if !dir.exists() {
            return Ok(());
        }
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| FabricError::Transport(format!("read_dir: {e}")))?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let p = entry.path();
            if p.is_dir() {
                self.walk_ingest(root, &p, tree)?;
            } else if p.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .map_err(|e| FabricError::Transport(e.to_string()))?;
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let bytes = fs::read(&p)
                    .map_err(|e| FabricError::Transport(format!("read file {}: {e}", rel_str)))?;
                let file_digest = Digest32(*blake3::hash(&bytes).as_bytes());
                let mut chunks = Vec::new();
                for slice in bytes.chunks(CAS_CHUNK_BYTES) {
                    chunks.push(self.put_chunk(slice)?);
                }
                #[cfg(unix)]
                let executable = {
                    use std::os::unix::fs::PermissionsExt;
                    fs::metadata(&p)
                        .map(|m| (m.permissions().mode() & 0o111) != 0)
                        .unwrap_or(false)
                };
                #[cfg(not(unix))]
                let executable = false;

                tree.files.insert(
                    rel_str,
                    TreeFileEntry {
                        size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                        executable,
                        file_digest,
                        chunks,
                    },
                );
            }
        }
        Ok(())
    }

    /// Reconstruct a directory cleanly from CAS chunks into `target_dir`.
    pub fn materialize_tree(&self, root: Digest32, target_dir: &Path) -> FabricResult<()> {
        let tree = self.get_tree(root)?;
        if target_dir.exists() {
            fs::remove_dir_all(target_dir)
                .map_err(|e| FabricError::Transport(format!("clean target_dir: {e}")))?;
        }
        fs::create_dir_all(target_dir)
            .map_err(|e| FabricError::Transport(format!("create target_dir: {e}")))?;
        for (rel, entry) in &tree.files {
            if let Some(parent) = Path::new(rel).parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(target_dir.join(parent))
                        .map_err(|e| FabricError::Transport(format!("mkdir parent: {e}")))?;
                }
            }
            let out_path = target_dir.join(rel);
            let mut buf = Vec::with_capacity(usize::try_from(entry.size_bytes).unwrap_or(0));
            for &chunk_digest in &entry.chunks {
                buf.extend_from_slice(&self.get_chunk(chunk_digest)?);
            }
            write_atomic_sync(&out_path, &buf)?;
            #[cfg(unix)]
            if entry.executable {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&out_path, fs::Permissions::from_mode(0o755))
                    .map_err(|e| FabricError::Transport(format!("chmod: {e}")))?;
            }
        }
        Ok(())
    }

    /// Compare two snapshots by their metadata, without reading chunks.
    pub fn diff_trees(&self, root_a: Digest32, root_b: Digest32) -> FabricResult<TreeDiff> {
        Ok(self.get_tree(root_a)?.diff(&self.get_tree(root_b)?))
    }

    /// Apply `include_globs` / `exclude_globs` overlay reconciliation over directory trees.
    pub fn reconcile_directory_overlay(
        &self,
        base_root: Digest32,
        overlay_root: Digest32,
        include_globs: &[String],
        exclude_globs: &[String],
    ) -> FabricResult<ReconcileReport> {
        let mut base = self.get_tree(base_root)?;
        let overlay = self.get_tree(overlay_root)?;
        let mut merged_files = 0u64;
        for (path, entry) in overlay.files {
            if matches_path_globs(&path, include_globs, exclude_globs) {
                base.files.insert(path, entry);
                merged_files = merged_files.saturating_add(1);
            }
        }
        let new_cas_root = self.put_tree(&base)?;
        Ok(ReconcileReport {
            merged_files,
            conflicts_resolved: 0,
            new_cas_root,
        })
    }

    pub fn stored_chunk_count(&self) -> FabricResult<usize> {
        Ok(fs::read_dir(self.cas_dir.join("chunks"))
            .map_err(|e| FabricError::Transport(e.to_string()))?
            .filter_map(Result::ok)
            .count())
    }

    fn load_extent_vol(&self, root: Digest32) -> FabricResult<ExtentVolume> {
        let p = self.cas_dir.join("volumes").join(format!("{}.cbor", hex(&root.0)));
        if !p.exists() {
            return Ok(ExtentVolume {
                total_len: 0,
                extents: Vec::new(),
            });
        }
        let bytes = fs::read(&p).map_err(|e| FabricError::NotFound(e.to_string()))?;
        minicbor::decode(&bytes).map_err(|e| FabricError::Transport(e.to_string()))
    }

    fn store_extent_vol(&self, vol: &ExtentVolume) -> FabricResult<Digest32> {
        let bytes = minicbor::to_vec(vol).map_err(|e| FabricError::Transport(e.to_string()))?;
        let digest = Digest32(*blake3::hash(&bytes).as_bytes());
        let p = self.cas_dir.join("volumes").join(format!("{}.cbor", hex(&digest.0)));
        if !p.exists() {
            write_atomic_sync(&p, &bytes)?;
        }
        Ok(digest)
    }
}

#[async_trait]
impl CasLeaseStore for LocalCasStore {
    async fn fetch_range(&self, cas_root: Digest32, offset: u64, len: u64) -> FabricResult<Vec<u8>> {
        let out_len = usize::try_from(len).unwrap_or(0);
        let mut out = vec![0u8; out_len];
        let vol = self.load_extent_vol(cas_root)?;
        let req_end = offset.saturating_add(len);
        for ext in &vol.extents {
            let ext_end = ext.offset.saturating_add(u64::from(ext.len));
            if ext.offset >= req_end || ext_end <= offset {
                continue;
            }
            let chunk = self.get_chunk(ext.chunk_digest)?;
            let overlap_start = offset.max(ext.offset);
            let overlap_end = req_end.min(ext_end);
            let src_off = usize::try_from(overlap_start.saturating_sub(ext.offset)).unwrap_or(0);
            let dst_off = usize::try_from(overlap_start.saturating_sub(offset)).unwrap_or(0);
            let copy_len = usize::try_from(overlap_end.saturating_sub(overlap_start)).unwrap_or(0);
            if let (Some(src), Some(dst)) = (
                chunk.get(src_off..src_off + copy_len),
                out.get_mut(dst_off..dst_off + copy_len),
            ) {
                dst.copy_from_slice(src);
            }
        }
        Ok(out)
    }

    async fn commit_extents_fenced(
        &self,
        lease: &LeaseRecord,
        writes: &[(u64, Vec<u8>)],
    ) -> FabricResult<ExtentCommitResult> {
        lease.validate(&self.policy)?;
        if !lease.is_active_at(BootTime::now()) {
            return Err(FabricError::Denied("lease expired at CLOCK_BOOTTIME".into()));
        }

        let (prev_root, next_fence) = {
            let mut guard = self.state.lock().await;
            if let Some(&prev) = guard.fences.get(&lease.lease_id) {
                if lease.fencing_token < prev {
                    return Err(FabricError::StaleFence {
                        have: prev,
                        incoming: lease.fencing_token,
                    });
                }
            }
            let next = lease.fencing_token.next_seq()?;
            guard.fences.insert(lease.lease_id, next);
            (guard.latest_extent_root, next)
        };

        let mut vol = self.load_extent_vol(prev_root)?;
        for (write_off, payload) in writes {
            let mut pos = 0usize;
            for slice in payload.chunks(CAS_CHUNK_BYTES) {
                let dig = self.put_chunk(slice)?;
                let off = write_off.saturating_add(pos as u64);
                let l = u32::try_from(slice.len()).unwrap_or(u32::MAX);
                vol.extents.push(ExtentRef {
                    offset: off,
                    chunk_digest: dig,
                    len: l,
                });
                vol.total_len = vol.total_len.max(off + u64::from(l));
                pos += slice.len();
            }
        }
        let new_cas_root = self.store_extent_vol(&vol)?;
        let mut guard = self.state.lock().await;
        guard.latest_extent_root = new_cas_root;
        guard.latest_fsync_epoch = guard.latest_fsync_epoch.saturating_add(1);
        let wal_bytes = minicbor::to_vec(&*guard)
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        write_atomic_sync(&self.cas_dir.join("wal/fence.cbor"), &wal_bytes)?;
        drop(guard);

        Ok(ExtentCommitResult {
            applied_fence: next_fence,
            new_cas_root,
            active_rolled_c1_signed: true,
        })
    }

    async fn advance_fence(&self, lease_id: [u8; 16], next: FencingToken) -> FabricResult<FencingToken> {
        let mut guard = self.state.lock().await;
        if let Some(&prev) = guard.fences.get(&lease_id) {
            if next <= prev {
                return Err(FabricError::StaleFence {
                    have: prev,
                    incoming: next,
                });
            }
        }
        guard.fences.insert(lease_id, next);
        let wal_bytes = minicbor::to_vec(&*guard)
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        write_atomic_sync(&self.cas_dir.join("wal/fence.cbor"), &wal_bytes)?;
        Ok(next)
    }

    async fn snapshot_cow(&self, source_root: Digest32) -> FabricResult<Digest32> {
        let vol = self.load_extent_vol(source_root)?;
        self.store_extent_vol(&vol)
    }

    async fn reconcile_merkle(
        &self,
        base_root: Digest32,
        overlay_root: Digest32,
        include_globs: &[String],
        exclude_globs: &[String],
    ) -> FabricResult<ReconcileReport> {
        self.reconcile_directory_overlay(base_root, overlay_root, include_globs, exclude_globs)
    }

    async fn pin_cas_pack(&self, root: &ArtifactRoot, ttl_ms: u64) -> FabricResult<Digest32> {
        let deadline = BootTime::now().checked_add_ms(ttl_ms)?;
        let mut guard = self.state.lock().await;
        guard.pinned.insert(root.root_hash, deadline);
        let wal_bytes = minicbor::to_vec(&*guard)
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        write_atomic_sync(&self.cas_dir.join("wal/fence.cbor"), &wal_bytes)?;
        Ok(Digest32(root.root_hash))
    }

    async fn put_chunk(&self, data: &[u8]) -> FabricResult<Digest32> {
        if data.len() > CAS_CHUNK_BYTES {
            return Err(FabricError::InvalidState(format!(
                "chunk of {} bytes exceeds {CAS_CHUNK_BYTES}",
                data.len()
            )));
        }
        LocalCasStore::put_chunk(self, data)
    }

    async fn get_chunk(&self, digest: Digest32) -> FabricResult<Vec<u8>> {
        let data = LocalCasStore::get_chunk(self, digest)?;
        if blake3::hash(&data).as_bytes() != &digest.0 {
            return Err(FabricError::Transport(format!("chunk {} is corrupt", hex(&digest.0))));
        }
        Ok(data)
    }

    async fn has_chunk(&self, digest: Digest32) -> FabricResult<bool> {
        self.cas_dir
            .join("chunks")
            .join(format!("{}.blk", hex(&digest.0)))
            .try_exists()
            .map_err(|e| FabricError::Transport(e.to_string()))
    }

    async fn ingest_tree(&self, source: &Path) -> FabricResult<Digest32> {
        if !source.is_dir() {
            return Err(FabricError::NotFound(format!("directory {}", source.display())));
        }
        self.ingest_directory(source)
    }

    async fn materialise_tree(&self, root: Digest32, target: &Path) -> FabricResult<()> {
        self.materialize_tree(root, target)
    }

    async fn diff_trees(&self, base: Digest32, next: Digest32) -> FabricResult<TreeDiff> {
        LocalCasStore::diff_trees(self, base, next)
    }

    async fn latest_fsync_epoch(&self) -> FabricResult<u64> {
        Ok(LocalCasStore::latest_fsync_epoch(self).await)
    }

    async fn advance_fsync_epoch(&self) -> FabricResult<u64> {
        self.bump_fsync_epoch().await
    }

    async fn write_swap_extent(&self, swap_id: [u8; 16], offset: u64, data: &[u8]) -> FabricResult<()> {
        let pages = swap_pages(offset, data.len() as u64)?;
        let mut swap = self.swap.lock().await;
        swap.extend(pages.zip(data.chunks(CAS_CHUNK_BYTES)).map(|(page, bytes)| ((swap_id, page), bytes.to_vec())));
        Ok(())
    }

    async fn read_swap_extent(&self, swap_id: [u8; 16], offset: u64, len: u64) -> FabricResult<Vec<u8>> {
        let swap = self.swap.lock().await;
        Ok(swap_pages(offset, len)?
            .flat_map(|page| match swap.get(&(swap_id, page)) {
                Some(bytes) => bytes.clone(),
                None => vec![0; CAS_CHUNK_BYTES],
            })
            .collect())
    }

    async fn discard_swap_extent(&self, swap_id: [u8; 16], offset: u64, len: u64) -> FabricResult<()> {
        let pages = swap_pages(offset, len)?;
        self.swap
            .lock()
            .await
            .retain(|(id, page), _| *id != swap_id || !pages.contains(page));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Layer 7 `checkpoint_dag`, `diff`, `fork`, & `bisect` Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointNode {
    pub checkpoint_id: String,
    pub parent_id: Option<String>,
    pub session_id: String,
    pub cas_root: Digest32,
    pub fsync_epoch: u64,
    pub checkpoint_epoch: u64,
    pub created_at_boot: BootTime,
    pub overlay_of: Option<String>,
    pub overlay_mode: Option<String>,
    pub egress_blocked: bool,
    pub reconcile_mode: String,
    pub cold_base_view_snapshot_tcp: bool,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedDag {
    ring_cap: usize,
    next_seq: u64,
    latest_checkpoint_epoch: u64,
    nodes: BTreeMap<String, CheckpointNode>,
    order: Vec<String>,
    /// Overlay depths, where not zero, of the checkpoints that left the ring, because a session can still build on one of them. A file without this field was written before any depth was kept.
    #[serde(default)]
    evicted_overlay_depths: BTreeMap<String, u32>,
}

/// The most `live-lower` overlays that one view can stack, each a live subscription to the tree below it (architecture section 6.8, `max_overlay_depth`).
pub const MAX_OVERLAY_DEPTH: u32 = 16;

/// `CheckpointNode::overlay_mode` of an overlay that keeps reading the live tree of its base. Every other mode copies an immutable catalogue and so flattens what is below it.
pub const OVERLAY_MODE_LIVE_LOWER: &str = "live-lower";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BisectResult {
    pub culprit_checkpoint_id: String,
    pub checked_steps: usize,
    pub isolated_cow_roots: Vec<(String, Digest32, bool)>,
}

/// Persistent `checkpoint_dag` supporting anti-rollback epochs, $O(1)$ fork w/ secret-strip, and `bisect`.
#[derive(Debug)]
pub struct CheckpointDag {
    dag_path: PathBuf,
    inner: PersistedDag,
}

impl CheckpointDag {
    pub const DEFAULT_RING_CAP: usize = 512;

    pub fn open(state_dir: impl AsRef<Path>, ring_cap: usize) -> FabricResult<Self> {
        let dir = state_dir.as_ref().join("checkpoints");
        fs::create_dir_all(&dir)
            .map_err(|e| FabricError::Transport(format!("create checkpoints dir: {e}")))?;
        let dag_path = dir.join("dag.json");
        let inner = if dag_path.exists() {
            let raw = fs::read_to_string(&dag_path)
                .map_err(|e| FabricError::Transport(format!("read dag.json: {e}")))?;
            serde_json::from_str(&raw)
                .map_err(|e| FabricError::Transport(format!("parse dag.json: {e}")))?
        } else {
            PersistedDag {
                ring_cap: ring_cap.max(4),
                next_seq: 1,
                latest_checkpoint_epoch: 0,
                nodes: BTreeMap::new(),
                order: Vec::new(),
                evicted_overlay_depths: BTreeMap::new(),
            }
        };
        Ok(Self { dag_path, inner })
    }

    pub fn get(&self, id: &str) -> Option<&CheckpointNode> {
        self.inner.nodes.get(id)
    }

    pub fn latest_for_session(&self, session_id: &str) -> Option<&CheckpointNode> {
        self.inner
            .order
            .iter()
            .rev()
            .filter_map(|id| self.inner.nodes.get(id))
            .find(|node| node.session_id == session_id)
    }

    /// The number of `live-lower` overlays stacked in the view of a checkpoint. Zero for a checkpoint this graph has never held.
    pub fn overlay_depth(&self, checkpoint_id: &str) -> u32 {
        let mut stacked = 0u32;
        let mut cursor = checkpoint_id;
        loop {
            let Some(node) = self.inner.nodes.get(cursor) else {
                let evicted = self.inner.evicted_overlay_depths.get(cursor);
                return stacked.saturating_add(evicted.copied().unwrap_or(0));
            };
            if node.overlay_of.is_some() {
                if node.overlay_mode.as_deref() != Some(OVERLAY_MODE_LIVE_LOWER) {
                    return stacked;
                }
                stacked = stacked.saturating_add(1);
            }
            match &node.parent_id {
                Some(parent) => cursor = parent,
                None => return stacked,
            }
        }
    }

    /// Refuses an overlay that would stack more than `MAX_OVERLAY_DEPTH` `live-lower` views. `base` is the checkpoint the overlay is taken of, if the graph has one.
    ///
    /// # Errors
    /// `FabricError::Denied` when `mode` is `live-lower` and `base` already has the greatest depth.
    pub fn check_overlay_depth(&self, base: Option<&str>, mode: Option<&str>) -> FabricResult<()> {
        if mode != Some(OVERLAY_MODE_LIVE_LOWER) {
            return Ok(());
        }
        let below = base.map_or(0, |id| self.overlay_depth(id));
        if below >= MAX_OVERLAY_DEPTH {
            return Err(FabricError::Denied(format!(
                "a live-lower overlay on {below} others exceeds max_overlay_depth ({MAX_OVERLAY_DEPTH}); use a snapshot overlay, which flattens the views below it"
            )));
        }
        Ok(())
    }

    /// Append a checkpoint strictly enforcing `latest_fsync_epoch > checkpoint_epoch` and, for an overlay, `MAX_OVERLAY_DEPTH`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_checkpoint(
        &mut self,
        parent_id: Option<String>,
        session_id: String,
        cas_root: Digest32,
        latest_fsync_epoch: u64,
        overlay_of: Option<String>,
        overlay_mode: Option<String>,
        mut metadata: BTreeMap<String, String>,
    ) -> FabricResult<CheckpointNode> {
        let checkpoint_epoch = self.inner.latest_checkpoint_epoch.saturating_add(1);
        if latest_fsync_epoch <= checkpoint_epoch {
            return Err(FabricError::InvalidState(format!(
                "anti-rollback violated: latest_fsync_epoch ({latest_fsync_epoch}) must exceed checkpoint_epoch ({checkpoint_epoch})"
            )));
        }
        if overlay_of.is_some() {
            self.check_overlay_depth(parent_id.as_deref(), overlay_mode.as_deref())?;
        }

        let seq = self.inner.next_seq;
        self.inner.next_seq = seq.saturating_add(1);
        self.inner.latest_checkpoint_epoch = checkpoint_epoch;
        let checkpoint_id = format!("ckpt-{seq:06}");
        metadata
            .entry("runtime_epoch".into())
            .or_insert_with(|| checkpoint_epoch.to_string());

        let node = CheckpointNode {
            checkpoint_id: checkpoint_id.clone(),
            parent_id,
            session_id,
            cas_root,
            fsync_epoch: latest_fsync_epoch,
            checkpoint_epoch,
            created_at_boot: BootTime::now(),
            overlay_of,
            overlay_mode,
            egress_blocked: false,
            reconcile_mode: "none".into(),
            cold_base_view_snapshot_tcp: false,
            metadata,
        };

        self.inner.order.push(checkpoint_id.clone());
        self.inner.nodes.insert(checkpoint_id, node.clone());

        // Enforce checkpoint_ring_cap while never deleting nodes referenced as parents/overlays if above half cap.
        let mut protected: BTreeSet<String> = BTreeSet::new();
        for n in self.inner.nodes.values() {
            if let Some(p) = &n.parent_id {
                protected.insert(p.clone());
            }
        }
        while self.inner.order.len() > self.inner.ring_cap {
            if let Some(pos) = self.inner.order.iter().position(|id| !protected.contains(id)) {
                let evicted = self.inner.order.remove(pos);
                let depth = self.overlay_depth(&evicted);
                self.inner.nodes.remove(&evicted);
                if depth > 0 {
                    self.inner.evicted_overlay_depths.insert(evicted, depth);
                }
            } else {
                break;
            }
        }

        self.save()?;
        Ok(node)
    }

    /// Fork a checkpoint in $O(1)$ with `egress_blocked = true` and `vault_secret_ref*` metadata stripped.
    pub fn fork_cow(
        &mut self,
        source_id: &str,
        new_session_id: String,
        latest_fsync_epoch: u64,
        overlay_mode: Option<String>,
    ) -> FabricResult<CheckpointNode> {
        let src = self
            .inner
            .nodes
            .get(source_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("unknown checkpoint {source_id}")))?;
        let mut stripped_meta = src.metadata;
        stripped_meta.retain(|k, _| !k.starts_with(StackReleaseSpec::VAULT_SECRET_REF_KEY_PREFIX));

        let mut forked = self.record_checkpoint(
            Some(source_id.into()),
            new_session_id,
            src.cas_root,
            latest_fsync_epoch,
            Some(src.session_id),
            overlay_mode,
            stripped_meta,
        )?;
        forked.egress_blocked = true;
        if let Some(slot) = self.inner.nodes.get_mut(&forked.checkpoint_id) {
            slot.egress_blocked = true;
        }
        self.save()?;
        Ok(forked)
    }

    /// Build ordered chain `[good_id, ..., bad_id]` via `parent_id` links.
    pub fn chain_between(&self, good_id: &str, bad_id: &str) -> FabricResult<Vec<CheckpointNode>> {
        let mut rev = Vec::new();
        let mut cursor = Some(bad_id.to_owned());
        let mut seen = BTreeSet::new();

        while let Some(id) = cursor {
            if !seen.insert(id.clone()) {
                return Err(FabricError::InvalidState("cycle in checkpoint_dag".into()));
            }
            let node = self
                .inner
                .nodes
                .get(&id)
                .ok_or_else(|| FabricError::NotFound(format!("checkpoint {id} not found")))?
                .clone();
            let hit_good = node.checkpoint_id == good_id;
            let parent = node.parent_id.clone();
            rev.push(node);
            if hit_good {
                rev.reverse();
                return Ok(rev);
            }
            cursor = parent;
        }
        Err(FabricError::InvalidState(format!(
            "checkpoint {good_id} is not an ancestor of {bad_id}"
        )))
    }

    /// Binary search across isolated `checkpoint_cow` sandboxes (`reconcile=none`, `egress=blocked`,
    /// `cold_base_view_snapshot_tcp=true`) to pinpoint the first failing checkpoint (`!predicate`).
    pub fn bisect_chain<F>(
        &self,
        cas: &LocalCasStore,
        work_root: &Path,
        good_id: &str,
        bad_id: &str,
        mut predicate_passes: F,
    ) -> FabricResult<BisectResult>
    where
        F: FnMut(&Path, &CheckpointNode) -> FabricResult<bool>,
    {
        let chain = self.chain_between(good_id, bad_id)?;
        if chain.len() < 2 {
            return Err(FabricError::InvalidState(
                "bisect requires at least good and bad checkpoints".into(),
            ));
        }

        let mut lo = 0usize;
        let mut hi = chain.len() - 1;
        let mut checked = Vec::new();

        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            let mut isolated = chain[mid].clone();
            isolated.reconcile_mode = "none".into();
            isolated.egress_blocked = true;
            isolated.cold_base_view_snapshot_tcp = true;

            let mat_dir = work_root.join(format!("bisect-{}", isolated.checkpoint_id));
            cas.materialize_tree(isolated.cas_root, &mat_dir)?;
            let passes = predicate_passes(&mat_dir, &isolated)?;
            checked.push((isolated.checkpoint_id.clone(), isolated.cas_root, passes));
            let _ = fs::remove_dir_all(&mat_dir);

            if passes {
                lo = mid;
            } else {
                hi = mid;
            }
        }

        Ok(BisectResult {
            culprit_checkpoint_id: chain[hi].checkpoint_id.clone(),
            checked_steps: checked.len(),
            isolated_cow_roots: checked,
        })
    }

    fn save(&self) -> FabricResult<()> {
        let bytes = serde_json::to_vec_pretty(&self.inner)
            .map_err(|e| FabricError::Transport(format!("serialize dag: {e}")))?;
        write_atomic_sync(&self.dag_path, &bytes)
    }
}

fn sync_file_durable(file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        match rustix::fs::fcntl_fullfsync(file).map_err(std::io::Error::from) {
            Ok(()) => Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::Unsupported
                    || e.kind() == std::io::ErrorKind::InvalidInput =>
            {
                file.sync_all()
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all()
    }
}

fn write_atomic_sync(target: &Path, bytes: &[u8]) -> FabricResult<()> {
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = target.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| FabricError::Transport(format!("open tmp {}: {e}", tmp.display())))?;
        if let Err(e) = f.write_all(bytes).and_then(|()| sync_file_durable(&f)) {
            let _ = fs::remove_file(&tmp);
            return Err(FabricError::Transport(format!(
                "sync tmp {}: {e}",
                tmp.display()
            )));
        }
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(FabricError::Transport(format!(
            "rename {}: {e}",
            target.display()
        )));
    }
    #[cfg(unix)]
    if let Some(parent) = target.parent() {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn matches_path_globs(path: &str, includes: &[String], excludes: &[String]) -> bool {
    if excludes.iter().any(|g| simple_glob(g, path)) {
        return false;
    }
    if includes.is_empty() {
        return true;
    }
    includes.iter().any(|g| simple_glob(g, path))
}

fn simple_glob(pat: &str, path: &str) -> bool {
    if pat == "*" || pat == "**" {
        return true;
    }
    if let Some(p) = pat.strip_suffix("/**") {
        return path == p || path.starts_with(&format!("{p}/"));
    }
    if let Some(p) = pat.strip_suffix('*') {
        return path.starts_with(p);
    }
    if let Some(s) = pat.strip_prefix('*') {
        return path.ends_with(s);
    }
    pat == path
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_4kb_dedup_overlay_reconcile_diff_and_bisect_12_commits() {
        let dir = tempfile::tempdir().unwrap();
        let cas = LocalCasStore::open(dir.path(), LeaseTimingPolicy::default()).unwrap();

        // Check 4 KB chunk dedup across duplicate blobs.
        let dup = vec![0x7au8; CAS_CHUNK_BYTES];
        let d1 = cas.put_chunk(&dup).unwrap();
        let d2 = cas.put_chunk(&dup).unwrap();
        assert_eq!(d1, d2);
        assert_eq!(cas.stored_chunk_count().unwrap(), 1);

        // Build 12 sequential checkpoints introducing a bug cleanly at step #5 (1-indexed 5 => ckpt-000006).
        let mut dag = CheckpointDag::open(dir.path(), 64).unwrap();
        let work_dir = dir.path().join("workspace");
        let bisect_dir = dir.path().join("bisect_tmp");
        let mut parent: Option<String> = None;
        let mut ids = Vec::new();
        let mut fsync_epoch = 10u64;

        for idx in 0..12u32 {
            fs::create_dir_all(&work_dir).unwrap();
            let content = if idx >= 5 {
                format!("step={idx} BUG\n")
            } else {
                format!("step={idx} ok\n")
            };
            fs::write(work_dir.join("app.txt"), content.as_bytes()).unwrap();
            fs::write(work_dir.join("ignore.tmp"), b"temp-noise").unwrap();

            let root = cas.ingest_directory(&work_dir).unwrap();
            fsync_epoch += 1;
            let mut meta = BTreeMap::new();
            meta.insert("vault_secret_ref/api".into(), "secret://k/1".into());
            let node = dag
                .record_checkpoint(
                    parent.clone(),
                    "sess-main".into(),
                    root,
                    fsync_epoch,
                    None,
                    None,
                    meta,
                )
                .unwrap();
            parent = Some(node.checkpoint_id.clone());
            ids.push(node.checkpoint_id);
        }

        // Anti-rollback gate rejects fsync_epoch <= checkpoint_epoch.
        assert!(dag
            .record_checkpoint(
                parent.clone(),
                "sess-main".into(),
                Digest32([0u8; 32]),
                1,
                None,
                None,
                BTreeMap::new(),
            )
            .is_err());

        // Bisect must pinpoint exact index 5 (`ids[5]`) with only O(log N) steps!
        let res = dag
            .bisect_chain(
                &cas,
                &bisect_dir,
                &ids[0],
                &ids[11],
                |mat_path, ckpt| {
                    assert!(ckpt.egress_blocked);
                    assert_eq!(ckpt.reconcile_mode, "none");
                    assert!(ckpt.cold_base_view_snapshot_tcp);
                    let txt = fs::read_to_string(mat_path.join("app.txt")).unwrap();
                    Ok(!txt.contains("BUG"))
                },
            )
            .unwrap();
        assert_eq!(res.culprit_checkpoint_id, ids[5]);

        // Structural Merkle diff & overlay reconciliation excluding `*.tmp`.
        let c0 = dag.get(&ids[0]).unwrap();
        let c11 = dag.get(&ids[11]).unwrap();
        let diff = cas.diff_trees(c0.cas_root, c11.cas_root).unwrap();
        assert!(diff.modified.contains(&"app.txt".to_string()));

        let reconciled = cas
            .reconcile_directory_overlay(
                Digest32([0u8; 32]),
                c11.cas_root,
                &["app.txt".into()],
                &["*.tmp".into()],
            )
            .unwrap();
        let tree = cas.get_tree(reconciled.new_cas_root).unwrap();
        assert!(tree.files.contains_key("app.txt"));
        assert!(!tree.files.contains_key("ignore.tmp"));

        // Fork strips vault_secret_ref* and isolates egress.
        let forked = dag
            .fork_cow(&ids[5], "sess-fork".into(), fsync_epoch + 10, Some("snapshot".into()))
            .unwrap();
        assert!(forked.egress_blocked);
        assert!(!forked.metadata.contains_key("vault_secret_ref/api"));
    }

    /// A chain of `depth` live-lower overlays over one plain checkpoint; returns the last checkpoint id.
    fn stack_live_lowers(dag: &mut CheckpointDag, depth: u32) -> String {
        let mut head = record_plain(dag, None, "sess-base").unwrap();
        for level in 1..=depth {
            head = record_overlay(dag, &head, &format!("sess-{level}"), "live-lower").unwrap();
        }
        head
    }

    fn record_plain(
        dag: &mut CheckpointDag,
        parent: Option<&str>,
        session: &str,
    ) -> FabricResult<String> {
        dag.record_checkpoint(
            parent.map(Into::into),
            session.into(),
            Digest32([0u8; 32]),
            u64::MAX,
            None,
            None,
            BTreeMap::new(),
        )
        .map(|node| node.checkpoint_id)
    }

    fn record_overlay(
        dag: &mut CheckpointDag,
        parent: &str,
        session: &str,
        mode: &str,
    ) -> FabricResult<String> {
        dag.record_checkpoint(
            Some(parent.into()),
            session.into(),
            Digest32([0u8; 32]),
            u64::MAX,
            Some(parent.into()),
            Some(mode.into()),
            BTreeMap::new(),
        )
        .map(|node| node.checkpoint_id)
    }

    #[test]
    fn a_live_lower_stack_is_accepted_at_the_limit_and_refused_beyond_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut dag = CheckpointDag::open(dir.path(), 64).unwrap();
        let head = stack_live_lowers(&mut dag, 16);
        assert_eq!(dag.overlay_depth(&head), 16);

        let refused = record_overlay(&mut dag, &head, "sess-17", "live-lower");
        assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
        assert!(dag.latest_for_session("sess-17").is_none());
        let forked = dag.fork_cow(&head, "sess-fork".into(), u64::MAX, Some("live-lower".into()));
        assert!(matches!(forked, Err(FabricError::Denied(_))), "{forked:?}");
    }

    #[test]
    fn a_later_checkpoint_of_the_same_session_keeps_its_overlay_depth() {
        let dir = tempfile::tempdir().unwrap();
        let mut dag = CheckpointDag::open(dir.path(), 64).unwrap();
        let head = stack_live_lowers(&mut dag, 16);
        let after_exec = record_plain(&mut dag, Some(&head), "sess-16").unwrap();
        assert_eq!(dag.overlay_depth(&after_exec), 16);
        assert!(record_overlay(&mut dag, &after_exec, "sess-17", "live-lower").is_err());
    }

    #[test]
    fn a_snapshot_overlay_flattens_the_stack_below_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut dag = CheckpointDag::open(dir.path(), 64).unwrap();
        let head = stack_live_lowers(&mut dag, 16);
        let flat = record_overlay(&mut dag, &head, "sess-flat", "snapshot").unwrap();
        assert_eq!(dag.overlay_depth(&flat), 0);
        let next = record_overlay(&mut dag, &flat, "sess-next", "live-lower").unwrap();
        assert_eq!(dag.overlay_depth(&next), 1);
    }

    #[test]
    fn the_depth_of_a_checkpoint_that_left_the_ring_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut dag = CheckpointDag::open(dir.path(), 20).unwrap();
        let head = stack_live_lowers(&mut dag, 16);
        for other in 0..20 {
            record_plain(&mut dag, None, &format!("sess-other-{other}")).unwrap();
        }
        assert!(dag.get(&head).is_none(), "the ring must have evicted the head");

        let mut reopened = CheckpointDag::open(dir.path(), 20).unwrap();
        assert_eq!(reopened.overlay_depth(&head), 16);
        let after_exec = record_plain(&mut reopened, Some(&head), "sess-16").unwrap();
        assert!(record_overlay(&mut reopened, &after_exec, "sess-17", "live-lower").is_err());
    }
}
