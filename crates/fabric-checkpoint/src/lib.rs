#![forbid(unsafe_code)]
//! Tier A `checkpoint_dag` with `bisect`, and the rebalance and failover loops over a `CasLeaseStore`.
//!
//! Strictly free of `VmmDriver`, `fabric-oci`, FUSE/POSIX kernel types, and `std::time::Instant`.

pub mod loops;
pub mod vm_snapshot;

use fabric_schema::clock::BootTime;
use fabric_schema::lease::{Digest32, RootRefRecord, StackReleaseSpec};
use fabric_schema::runtime::CheckpointAbi;
use fabric_traits::{CasLeaseStore, FabricError, FabricResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vm_snapshot::Layout;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Whoever uses the store of the snapshots shares this lock, and its collector has it alone.
const SNAPSHOTS_LOCK: &str = "snapshots.lock";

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

impl CheckpointNode {
    /// Which VMM wrote the snapshot that this checkpoint is, or `None` if it is none of a VM.
    pub fn vm_abi(&self) -> Option<CheckpointAbi> {
        let named = self.metadata.get(CHECKPOINT_ABI)?;
        [CheckpointAbi::KvmDirtyRam, CheckpointAbi::UnifiedArm64Vmm].into_iter().find(|abi| format!("{abi:?}") == *named)
    }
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
    /// The checkpoint of each session that clones can start from, by the session. It stays in the ring. A file without this field was written before there were any.
    #[serde(default)]
    templates: BTreeMap<String, String>,
    /// Pins the trees of the snapshots of VMs that `nodes` has.
    #[serde(default = "no_snapshots")]
    snapshot_roots: RootRefRecord,
}

/// The `root_id` of the `RootRef` records that pin snapshots of VMs.
const SNAPSHOT_ROOT_ID: [u8; 16] = *b"vm-snapshots/001";

fn no_snapshots() -> RootRefRecord {
    RootRefRecord::new(SNAPSHOT_ROOT_ID)
}

/// Where the trees of the checkpoints are.
#[derive(Clone, Copy)]
pub struct Stores<'a> {
    /// The store of the host. Others put chunks into it too, and its epochs order the checkpoints.
    pub cas: &'a dyn CasLeaseStore,
    /// The store of the snapshots of VMs. Only the graph puts anything into it, so what no checkpoint names can go ([`CheckpointDag::collect`]).
    pub snapshots: &'a dyn CasLeaseStore,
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

/// The key of `CheckpointNode::metadata` that says what the tree of a checkpoint is, by the name of its [`CheckpointAbi`]. A checkpoint without it is of a directory.
pub const CHECKPOINT_ABI: &str = "checkpoint_abi";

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
        let inner = load(&dag_path)?.unwrap_or_else(|| PersistedDag {
            ring_cap: ring_cap.max(4),
            next_seq: 1,
            latest_checkpoint_epoch: 0,
            nodes: BTreeMap::new(),
            order: Vec::new(),
            evicted_overlay_depths: BTreeMap::new(),
            templates: BTreeMap::new(),
            snapshot_roots: no_snapshots(),
        });
        Ok(Self { dag_path, inner })
    }

    /// Apply `change` to the graph with the next fsync epoch of `cas`, and write the result. Other processes of this host write to the graph too, and wait meanwhile.
    ///
    /// The epoch is taken while they wait. If another checkpoint came between the epoch and the one that it is for, the graph would refuse that one as older than itself.
    async fn update<T>(
        &mut self,
        cas: &dyn CasLeaseStore,
        change: impl FnOnce(&mut Self, u64) -> FabricResult<T>,
    ) -> FabricResult<T> {
        let _lock = self.lock("dag.lock", File::lock).await?;
        let epoch = cas.advance_fsync_epoch().await?;
        self.change_on_disk(|dag| change(dag, epoch))
    }

    /// Wait until `take` has the lock `name` of the graph. It lasts until the file is closed.
    async fn lock(&self, name: &'static str, take: fn(&File) -> io::Result<()>) -> FabricResult<File> {
        let failed = |e: io::Error| FabricError::Transport(format!("lock {name}: {e}"));
        let path = self.dag_path.with_file_name(name);
        // Whoever has the lock may be a task that needs this thread to go on.
        let locked = tokio::task::spawn_blocking(move || {
            let lock = OpenOptions::new().create(true).truncate(false).write(true).open(path)?;
            take(&lock)?;
            Ok(lock)
        });
        locked.await.map_err(|e| failed(e.into()))?.map_err(failed)
    }

    /// Keep the collector away while a snapshot is read, or written and not in the graph yet. Whoever wants the lock of the graph as well takes this one first.
    async fn use_snapshots(&self) -> FabricResult<File> {
        self.lock(SNAPSHOTS_LOCK, File::lock_shared).await
    }

    /// Apply `change` to the graph as it is on disk now, and write the result. The caller has the lock.
    fn change_on_disk<T>(&mut self, change: impl FnOnce(&mut Self) -> FabricResult<T>) -> FabricResult<T> {
        if let Some(current) = load(&self.dag_path)? {
            self.inner = current;
        }
        let changed = change(self)?;
        self.pin_snapshots();
        self.save()?;
        Ok(changed)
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

    /// The template `id`, as long as it is not retired.
    ///
    /// # Errors
    ///
    /// `FabricError::Denied` for any other checkpoint: one that no guest agreed to can have connections and keys that a clone would share.
    pub fn template(&self, id: &str) -> FabricResult<&CheckpointNode> {
        let known = self.inner.templates.values().any(|template| template == id);
        self.get(id)
            .filter(|_| known)
            .ok_or_else(|| FabricError::Denied(format!("{id} is not a template that clones can start from")))
    }

    /// Every template that is not retired.
    pub fn templates(&self) -> impl Iterator<Item = &CheckpointNode> {
        self.inner.templates.values().filter_map(|id| self.get(id))
    }

    /// What pins the trees of the snapshots of VMs that the graph has.
    pub fn snapshot_roots(&self) -> &RootRefRecord {
        &self.inner.snapshot_roots
    }

    /// Make `node`, which is in the graph, the template of its session. The one before it goes.
    fn pin_template(&mut self, node: &CheckpointNode) {
        if let Some(earlier) = self.inner.templates.insert(node.session_id.clone(), node.checkpoint_id.clone()) {
            self.remove(&earlier);
        }
    }

    fn pin_snapshots(&mut self) {
        let snapshots = self.inner.nodes.values().filter(|node| node.vm_abi().is_some());
        if let Some(next) = self.inner.snapshot_roots.followed_by(snapshots.map(|node| node.cas_root).collect()) {
            self.inner.snapshot_roots = next;
        }
    }

    /// Take the checkpoint `id` out of the graph.
    fn remove(&mut self, id: &str) {
        let depth = self.overlay_depth(id);
        self.inner.order.retain(|other| other != id);
        self.inner.nodes.remove(id);
        if depth > 0 {
            self.inner.evicted_overlay_depths.insert(id.to_owned(), depth);
        }
    }

    /// Remove from the store `snapshots` what no snapshot of a VM in the graph has, and return how many files that were. `keep_only` removes every chunk and tree whose digest is not in its argument.
    ///
    /// It waits until nobody reads or writes a snapshot, and nobody begins to until it has ended.
    ///
    /// # Errors
    ///
    /// When a snapshot in the graph cannot be read. Nothing is removed then, because it is not known what to keep.
    pub async fn collect(
        &mut self,
        snapshots: &dyn CasLeaseStore,
        keep_only: impl FnOnce(&BTreeSet<Digest32>) -> FabricResult<u64>,
    ) -> FabricResult<u64> {
        // This is the barrier of the record too.
        let _alone = self.lock(SNAPSHOTS_LOCK, File::lock).await?;
        let pinned = {
            let _lock = self.lock("dag.lock", File::lock).await?;
            self.change_on_disk(|dag| {
                dag.pin_snapshots();
                dag.inner.snapshot_roots = dag.inner.snapshot_roots.clone().after_barrier();
                Ok(dag.inner.snapshot_roots.clone())
            })?
        };
        if !pinned.can_reclaim_unreferenced_chunks(BootTime::now()) {
            return Ok(0);
        }
        let tree = self.dag_path.with_file_name("collected");
        let mut keep: BTreeSet<Digest32> = pinned.folded_roots.iter().copied().collect();
        for root in &pinned.folded_roots {
            snapshots.materialise_tree(*root, &tree).await?;
            keep.extend(vm_snapshot::chunks_of(&tree)?);
            fs::remove_dir_all(&tree).map_err(|e| FabricError::Transport(format!("remove a tree: {e}")))?;
        }
        keep_only(&keep)
    }

    /// Let clones start from the template `id` no more, and take its checkpoint out of the graph.
    ///
    /// # Errors
    ///
    /// Those of [`Self::template`], and when the graph cannot be written.
    pub async fn retire_template(&mut self, cas: &dyn CasLeaseStore, id: &str) -> FabricResult<()> {
        self.update(cas, |dag, _| {
            dag.template(id)?;
            dag.inner.templates.retain(|_, template| template != id);
            dag.remove(id);
            Ok(())
        })
        .await
    }

    /// Commit the snapshot of a VM like [`Self::commit_vm_snapshot`], as the template that clones of the session start from, until another one takes its place or it is retired. The guest must have been made ready to be captured.
    ///
    /// # Errors
    ///
    /// Those of [`Self::commit_vm_snapshot`].
    pub async fn commit_template(
        &mut self,
        stores: Stores<'_>,
        (snapshot, abi): (&Path, CheckpointAbi),
        session_id: &str,
        metadata: BTreeMap<String, String>,
    ) -> FabricResult<CheckpointNode> {
        self.commit(stores, (snapshot, abi), session_id, metadata, Self::pin_template).await
    }

    /// Commit the snapshot of a VM in the directory `snapshot`, which has the files that the VMM of `abi` writes, as the next checkpoint of the session `session_id`. The disk of the VM is in it if the directory has it as [`vm_snapshot::DISK`].
    ///
    /// # Errors
    ///
    /// Those of [`Self::record_checkpoint`], when the snapshot cannot be read or the store does not take it, and `Unsupported` if no VMM writes snapshots of `abi`.
    pub async fn commit_vm_snapshot(
        &mut self,
        stores: Stores<'_>,
        (snapshot, abi): (&Path, CheckpointAbi),
        session_id: &str,
        metadata: BTreeMap<String, String>,
    ) -> FabricResult<CheckpointNode> {
        self.commit(stores, (snapshot, abi), session_id, metadata, |_, _| ()).await
    }

    /// Commit a snapshot, and do `then` with its checkpoint before anything else changes the graph.
    async fn commit(
        &mut self,
        stores: Stores<'_>,
        (snapshot, abi): (&Path, CheckpointAbi),
        session_id: &str,
        mut metadata: BTreeMap<String, String>,
        then: impl FnOnce(&mut Self, &CheckpointNode),
    ) -> FabricResult<CheckpointNode> {
        let layout = Layout::of(abi).ok_or_else(|| FabricError::Unsupported(format!("no VMM writes snapshots of {abi:?}")))?;
        let _in_use = self.use_snapshots().await?;
        let cas_root = vm_snapshot::ingest(stores.snapshots, snapshot, layout).await?;
        metadata.insert(CHECKPOINT_ABI.into(), format!("{abi:?}"));
        self.update(stores.cas, |dag, fsync_epoch| {
            let parent = dag.latest_for_session(session_id).map(|node| node.checkpoint_id.clone());
            let node = dag.append(parent, session_id.into(), cas_root, fsync_epoch, None, None, metadata)?;
            then(dag, &node);
            Ok(node)
        })
        .await
    }

    /// Write the tree of `checkpoint` to the directory `target`, in the form that it was committed in.
    ///
    /// # Errors
    ///
    /// When its store does not have it or it cannot be written.
    pub async fn materialise(&self, stores: Stores<'_>, checkpoint: &CheckpointNode, target: &Path) -> FabricResult<()> {
        let Some(layout) = checkpoint.vm_abi().and_then(Layout::of) else {
            return stores.cas.materialise_tree(checkpoint.cas_root, target).await;
        };
        let _in_use = self.use_snapshots().await?;
        stores.snapshots.materialise_tree(checkpoint.cas_root, target).await?;
        vm_snapshot::complete(stores.snapshots, target, layout).await
    }

    /// Append a checkpoint of the tree `cas_root` at the next fsync epoch of `cas`.
    ///
    /// # Errors
    ///
    /// `FabricError::InvalidState` when that epoch is not above the one of the checkpoint, so that `cas` is older than the graph, and `FabricError::Denied` for an overlay beyond `MAX_OVERLAY_DEPTH`.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_checkpoint(
        &mut self,
        cas: &dyn CasLeaseStore,
        parent_id: Option<String>,
        session_id: String,
        cas_root: Digest32,
        overlay_of: Option<String>,
        overlay_mode: Option<String>,
        metadata: BTreeMap<String, String>,
    ) -> FabricResult<CheckpointNode> {
        self.update(cas, |dag, fsync_epoch| {
            dag.append(parent_id, session_id, cas_root, fsync_epoch, overlay_of, overlay_mode, metadata)
        })
        .await
    }

    /// [`Self::record_checkpoint`] within an update.
    #[allow(clippy::too_many_arguments)]
    fn append(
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
        self.inner.nodes.insert(checkpoint_id.clone(), node.clone());

        // The oldest that is no parent of another goes first, and then the oldest. The new one and the templates stay.
        let mut protected: BTreeSet<String> = BTreeSet::new();
        for n in self.inner.nodes.values() {
            if let Some(p) = &n.parent_id {
                protected.insert(p.clone());
            }
        }
        while self.inner.order.len() > self.inner.ring_cap {
            let may_go = |id: &String| *id != checkpoint_id && !self.inner.templates.values().any(|template| template == id);
            let order = &self.inner.order;
            let oldest = order.iter().position(|id| may_go(id) && !protected.contains(id)).or_else(|| order.iter().position(may_go));
            if let Some(pos) = oldest {
                let evicted = self.inner.order[pos].clone();
                self.remove(&evicted);
            } else {
                break;
            }
        }
        Ok(node)
    }

    /// Fork a checkpoint in $O(1)$ with `egress_blocked = true` and `vault_secret_ref*` metadata stripped.
    pub async fn fork_cow(
        &mut self,
        cas: &dyn CasLeaseStore,
        source_id: &str,
        new_session_id: String,
        overlay_mode: Option<String>,
    ) -> FabricResult<CheckpointNode> {
        self.update(cas, |dag, fsync_epoch| dag.append_fork(source_id, new_session_id, fsync_epoch, overlay_mode)).await
    }

    /// [`Self::fork_cow`] within an update.
    fn append_fork(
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

        let mut forked = self.append(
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
    pub async fn bisect_chain<F>(
        &self,
        stores: Stores<'_>,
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
            self.materialise(stores, &isolated, &mat_dir).await?;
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

/// The graph in the file at `path`, if there is one.
fn load(path: &Path) -> FabricResult<Option<PersistedDag>> {
    if !path.exists() {
        return Ok(None);
    }
    let file = File::open(path).map_err(|e| FabricError::Transport(format!("read dag.json: {e}")))?;
    serde_json::from_reader(std::io::BufReader::new(file))
        .map(Some)
        .map_err(|e| FabricError::Transport(format!("parse dag.json: {e}")))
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

#[cfg(test)]
mod tests {
    use super::*;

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
        dag.change_on_disk(|dag| {
            dag.append(
                parent.map(Into::into),
                session.into(),
                Digest32([0u8; 32]),
                u64::MAX,
                None,
                None,
                BTreeMap::new(),
            )
        })
        .map(|node| node.checkpoint_id)
    }

    fn record_overlay(
        dag: &mut CheckpointDag,
        parent: &str,
        session: &str,
        mode: &str,
    ) -> FabricResult<String> {
        dag.change_on_disk(|dag| {
            dag.append(
                Some(parent.into()),
                session.into(),
                Digest32([0u8; 32]),
                u64::MAX,
                Some(parent.into()),
                Some(mode.into()),
                BTreeMap::new(),
            )
        })
        .map(|node| node.checkpoint_id)
    }

    #[test]
    fn two_writers_of_one_graph_keep_the_checkpoints_of_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = CheckpointDag::open(dir.path(), 64).unwrap();
        let mut command = CheckpointDag::open(dir.path(), 64).unwrap();
        let first = record_plain(&mut daemon, None, "sess-daemon").unwrap();
        let second = record_plain(&mut command, None, "sess-command").unwrap();
        let fork = daemon.change_on_disk(|dag| dag.append_fork(&second, "sess-fork".into(), u64::MAX, None)).unwrap().checkpoint_id;

        let reopened = CheckpointDag::open(dir.path(), 64).unwrap();
        for (session, id) in [("sess-daemon", first), ("sess-command", second), ("sess-fork", fork)] {
            assert_eq!(reopened.latest_for_session(session).unwrap().checkpoint_id, id);
        }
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
        let forked = dag.change_on_disk(|dag| dag.append_fork(&head, "sess-fork".into(), u64::MAX, Some("live-lower".into())));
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
    fn the_ring_keeps_the_newest_checkpoint_of_a_long_session() {
        const CAP: usize = 8;
        let dir = tempfile::tempdir().unwrap();
        let mut dag = CheckpointDag::open(dir.path(), CAP).unwrap();
        let mut head = record_plain(&mut dag, None, "sess").unwrap();
        for _ in 0..2 * CAP {
            head = record_plain(&mut dag, Some(&head), "sess").unwrap();
            assert_eq!(dag.latest_for_session("sess").unwrap().checkpoint_id, head);
        }
        assert_eq!(dag.inner.nodes.len(), CAP);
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
