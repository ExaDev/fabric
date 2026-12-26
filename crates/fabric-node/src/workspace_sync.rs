//! Keeps the `/workspace` directories of microVMs that share a workspace id alike, on this host and on its peers.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::daemon::{FabricDaemon, PeerFrameOp, WorkspaceSyncPushReq};
use crate::workspace::{
    FetchedWorkspace, WorkspaceBundleManifest, WorkspaceFileEntry, WorkspaceState, WorkspaceTree,
    owner_store,
};
use fabric_vmm::guest_owner::OwnerStore;

/// How often a watcher looks at its workspace.
const WATCH_INTERVAL: Duration = Duration::from_millis(400);

/// The longest wait between two attempts to push to the same peer. The first wait is [`WATCH_INTERVAL`], and each failure doubles it.
const LONGEST_RETRY_WAIT: Duration = Duration::from_secs(30);

/// What a peer may take to fetch and write the files of one push. A peer that disappears after it accepted the connection never answers.
const PUSH_LIMIT: Duration = Duration::from_secs(120);

impl FabricDaemon {
    /// Write the files of `manifest` into the workspace of the microVM `vm_id_hex` and return how many had other contents. Does nothing if that manifest is the last one that the workspace was synced to. Files that the manifest does not name stay.
    ///
    /// What it writes does not count as a local change, so the watcher does not send it back. A local change that the watcher has not seen yet still counts.
    pub(crate) async fn hydrate_local_workspace(
        &self,
        vm_id_hex: &str,
        manifest: &WorkspaceBundleManifest,
    ) -> FabricResult<u32> {
        let (ws_dir, owners, last_synced, last_local) = {
            let vms = self.vms.lock().await;
            let vm = vms
                .get(vm_id_hex)
                .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} missing")))?;
            (
                vm.workspace_dir.clone().ok_or_else(|| {
                    FabricError::NotFound(format!("vm {vm_id_hex} workspace missing"))
                })?,
                owner_store(vm.live_ch),
                Arc::clone(&vm.last_synced_ws_root),
                Arc::clone(&vm.last_local_ws_hash),
            )
        };
        // Held to the end, so the watcher of this workspace never packs a half-written one.
        let mut last_synced = last_synced.lock().await;
        if *last_synced == Some(manifest.root_digest) {
            return Ok(0);
        }
        let fetched = self.fetch_workspace(manifest).await?;

        let mut state = WorkspaceState::read(&ws_dir, owners)?;
        let mut last_local = last_local.lock().await;
        let all_sent = *last_local == Some(state.hash());
        let outcome = fetched.write(&ws_dir, owners, None, &mut state);
        // From what was there and what the manifest has, not from the directory: a change made in the meantime must not be taken for a sent one.
        if all_sent {
            *last_local = Some(state.hash());
        }
        let written = outcome?;
        *last_synced = Some(manifest.root_digest);
        Ok(written)
    }

    /// Fetch every file of `manifest`. Nothing is written before all are there: a workspace with only some of them would look like a local change that takes the others back.
    pub(crate) async fn fetch_workspace<'a>(
        &self,
        manifest: &'a WorkspaceBundleManifest,
    ) -> FabricResult<FetchedWorkspace<'a>> {
        let mut contents = Vec::with_capacity(manifest.files.len());
        for entry in &manifest.files {
            contents.push(self.cas_get(entry.digest).await?);
        }
        Ok(FetchedWorkspace { manifest, contents })
    }

    /// Store the files of `tree` in the replicated CAS and return the manifest of it.
    pub(crate) async fn pack_workspace(
        &self,
        workspace_id: Option<String>,
        tree: WorkspaceTree,
    ) -> FabricResult<WorkspaceBundleManifest> {
        let mut files = Vec::with_capacity(tree.files.len());
        for file in tree.files {
            let (digest, _, _) = self.cas_put(&file.data).await?;
            files.push(WorkspaceFileEntry {
                rel_path: file.rel_path,
                mode: file.mode,
                digest,
                size_bytes: file.data.len() as u64,
                owner: file.owner,
            });
        }
        Ok(WorkspaceBundleManifest::new(workspace_id, tree.owner, Some(tree.dirs), files))
    }

    /// The files and the id of the `/workspace` of the microVM `vm_id_hex` of this host, or `None` when it has no workspace.
    async fn read_local_workspace(
        &self,
        vm_id_hex: &str,
    ) -> FabricResult<Option<(Option<String>, WorkspaceTree)>> {
        let (dir, owners, id) = {
            let vms = self.vms.lock().await;
            let vm = vms
                .get(vm_id_hex)
                .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
            let Some(dir) = vm.workspace_dir.clone() else {
                return Ok(None);
            };
            (dir, owner_store(vm.live_ch), vm.info.workspace_id.clone())
        };
        Ok(Some((id, WorkspaceTree::read(&dir, owners)?)))
    }

    /// Pack the `/workspace` of the microVM `vm_id_hex` of this host, without what a manifest cannot hold.
    pub(crate) async fn pack_local_workspace(
        &self,
        vm_id_hex: &str,
    ) -> FabricResult<WorkspaceBundleManifest> {
        let (id, tree) = self.read_local_workspace(vm_id_hex).await?.ok_or_else(|| {
            FabricError::Unsupported(format!("vm {vm_id_hex} has no workspace_dir"))
        })?;
        self.pack_workspace(id, tree).await
    }

    /// Pack the `/workspace` that has to move with the microVM `vm_id_hex` of this host. `None` when it has none, and `Unsupported` when a manifest cannot hold all of it.
    pub(crate) async fn pack_workspace_to_move(
        &self,
        vm_id_hex: &str,
    ) -> FabricResult<Option<WorkspaceBundleManifest>> {
        let Some((id, tree)) = self.read_local_workspace(vm_id_hex).await? else {
            return Ok(None);
        };
        self.pack_workspace(id, tree.whole()?).await.map(Some)
    }

    /// The same for a microVM that another host boots again, which it can do only with a workspace.
    pub(crate) async fn pack_workspace_to_boot(
        &self,
        vm_id_hex: &str,
    ) -> FabricResult<WorkspaceBundleManifest> {
        self.pack_workspace_to_move(vm_id_hex).await?.ok_or_else(|| {
            FabricError::Unsupported(format!("vm {vm_id_hex} has no workspace_dir"))
        })
    }

    /// Watch the workspace of the microVM `vm_id_hex` of this host, and send each change to the microVMs of this host and to the peers that share its workspace id. The task ends when the microVM or the daemon stops. `None` if the microVM is gone or shares no workspace.
    pub(crate) async fn watch_workspace(&self, vm_id_hex: &str) -> Option<JoinHandle<()>> {
        let (mut watcher, stopped) = WorkspaceWatcher::of(self, vm_id_hex).await?;
        // Made once, before the task starts: `notify_waiters` wakes only those that already exist, so one made per look would miss a notification that comes during a look.
        let vm_stopped = stopped.notified_owned();
        let daemon_stopped = Arc::clone(&self.shutdown_notify).notified_owned();
        Some(tokio::spawn(async move {
            tokio::pin!(vm_stopped, daemon_stopped);
            loop {
                tokio::select! {
                    () = &mut vm_stopped => break,
                    () = &mut daemon_stopped => break,
                    () = tokio::time::sleep(WATCH_INTERVAL) => watcher.look().await,
                }
            }
        }))
    }
}

/// Sends the changes of one workspace.
struct WorkspaceWatcher {
    daemon: FabricDaemon,
    vm_id_hex: String,
    ws_dir: PathBuf,
    owners: OwnerStore,
    ws_id: String,
    last_synced: Arc<AsyncMutex<Option<Digest32>>>,
    last_local: Arc<AsyncMutex<Option<Digest32>>>,
    unsent: Option<Unsent>,
    /// The push that each peer is busy with, and the root it sends. A peer gets one at a time, so an older state never arrives after a newer one.
    pushes: BTreeMap<HostId, (Digest32, JoinHandle<bool>)>,
}

/// The state of a workspace after its last local change, and who does not have it yet.
struct Unsent {
    manifest: WorkspaceBundleManifest,
    payload: Vec<u8>,
    siblings: BTreeSet<String>,
    peers: BTreeMap<HostId, Attempt>,
}

/// When to try a peer next, and how long to wait after that attempt fails.
struct Attempt {
    due: Instant,
    wait: Duration,
}

impl WorkspaceWatcher {
    /// The watcher of the microVM `vm_id_hex` of `daemon`, and what notifies when that microVM stops.
    async fn of(daemon: &FabricDaemon, vm_id_hex: &str) -> Option<(Self, Arc<Notify>)> {
        let vms = daemon.vms.lock().await;
        let vm = vms.get(vm_id_hex)?;
        let watcher = Self {
            daemon: daemon.clone(),
            vm_id_hex: vm_id_hex.to_string(),
            ws_dir: vm.workspace_dir.clone()?,
            owners: owner_store(vm.live_ch),
            ws_id: vm.info.workspace_id.clone()?,
            last_synced: Arc::clone(&vm.last_synced_ws_root),
            last_local: Arc::clone(&vm.last_local_ws_hash),
            unsent: None,
            pushes: BTreeMap::new(),
        };
        Some((watcher, Arc::clone(vm.fleet_shutdown.as_ref()?)))
    }

    async fn look(&mut self) {
        self.take_finished_pushes().await;
        self.pack_change().await;
        self.send().await;
    }

    /// Note which pushes arrived. The others stay in `unsent`.
    async fn take_finished_pushes(&mut self) {
        let finished: Vec<HostId> = self
            .pushes
            .iter()
            .filter(|(_, (_, push))| push.is_finished())
            .map(|(host, _)| *host)
            .collect();
        for host in finished {
            let Some((root, push)) = self.pushes.remove(&host) else { continue };
            let arrived = push.await.unwrap_or(false);
            let Some(unsent) = self.unsent.as_mut().filter(|u| u.manifest.root_digest == root) else {
                continue;
            };
            if arrived {
                unsent.peers.remove(&host);
            } else if let Some(attempt) = unsent.peers.get_mut(&host) {
                attempt.due = Instant::now() + attempt.wait;
                attempt.wait = (attempt.wait * 2).min(LONGEST_RETRY_WAIT);
            }
        }
    }

    /// If the workspace changed, pack it as the state to send. A change that could not be packed is found again at the next look.
    async fn pack_change(&mut self) {
        let mut last_synced = self.last_synced.lock().await;
        // A peer sent a newer state, which this one would take back.
        if self.unsent.as_ref().is_some_and(|u| *last_synced != Some(u.manifest.root_digest)) {
            self.unsent = None;
        }
        let Ok(state) = WorkspaceState::read(&self.ws_dir, self.owners) else { return };
        if *self.last_local.lock().await == Some(state.hash()) {
            return;
        }
        let Ok(manifest) = self.daemon.pack_local_workspace(&self.vm_id_hex).await else {
            return;
        };
        let request = WorkspaceSyncPushReq {
            workspace_id: Some(self.ws_id.clone()),
            manifest: manifest.clone(),
        };
        let Ok(payload) = minicbor::to_vec(&request) else { return };
        let siblings = self
            .daemon
            .vms
            .lock()
            .await
            .iter()
            .filter(|(id, vm)| {
                **id != self.vm_id_hex
                    && vm.workspace_dir.is_some()
                    && vm.info.workspace_id.as_deref() == Some(self.ws_id.as_str())
            })
            .map(|(id, _)| id.clone())
            .collect();
        let now = Instant::now();
        let peers = self
            .daemon
            .peers
            .lock()
            .await
            .keys()
            .map(|host| (*host, Attempt { due: now, wait: WATCH_INTERVAL }))
            .collect();
        *self.last_local.lock().await = Some(state.hash());
        *last_synced = Some(manifest.root_digest);
        self.unsent = Some(Unsent { manifest, payload, siblings, peers });
    }

    /// Give the unsent state to every microVM and peer that is due for it.
    async fn send(&mut self) {
        let Some(unsent) = self.unsent.as_mut() else { return };
        for sibling in std::mem::take(&mut unsent.siblings) {
            let gone = !self.daemon.vms.lock().await.contains_key(&sibling);
            let synced = self.daemon.hydrate_local_workspace(&sibling, &unsent.manifest).await;
            if synced.is_err() && !gone {
                unsent.siblings.insert(sibling);
            }
        }
        let now = Instant::now();
        for (host, attempt) in &unsent.peers {
            if attempt.due > now || self.pushes.contains_key(host) {
                continue;
            }
            let Some(peer) = self.daemon.peers.lock().await.get(host).cloned() else {
                continue;
            };
            let (daemon, payload) = (self.daemon.clone(), unsent.payload.clone());
            let push = tokio::spawn(async move {
                let push = daemon.call_peer_entry(&peer, PeerFrameOp::WorkspaceSyncPush, payload);
                matches!(tokio::time::timeout(PUSH_LIMIT, push).await, Ok(Ok(_)))
            });
            self.pushes.insert(*host, (unsent.manifest.root_digest, push));
        }
        if unsent.siblings.is_empty() && unsent.peers.is_empty() {
            self.unsent = None;
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::daemon::compute_local_ws_hash;
    use crate::daemon::tests::{enrolled_pair, track_fake_vm};
    use std::path::Path;

    /// What a change may take to arrive. Each push syncs every chunk to the disk of both nodes, on a disk that the other tests use too, so this only ends a test whose change never arrives.
    const ARRIVAL_LIMIT: Duration = Duration::from_secs(120);

    const SHARED: &str = "shared-ws";

    /// A microVM of `daemon` whose workspace is the new directory `dir`.
    struct FakeVm {
        id: String,
        dir: PathBuf,
        last_synced: Arc<AsyncMutex<Option<Digest32>>>,
        last_local: Arc<AsyncMutex<Option<Digest32>>>,
        stop: Arc<Notify>,
    }

    impl FakeVm {
        async fn start(daemon: &FabricDaemon, vm_id: u8, dir: PathBuf) -> Self {
            fs::create_dir_all(&dir).unwrap();
            let id = track_fake_vm(daemon, [vm_id; 16], None, dir.join("unused.sock")).await;
            let mut vms = daemon.vms.lock().await;
            let vm = vms.get_mut(&id).unwrap();
            vm.workspace_dir = Some(dir.clone());
            vm.info.workspace_id = Some(SHARED.into());
            let stop = Arc::new(Notify::new());
            vm.fleet_shutdown = Some(Arc::clone(&stop));
            *vm.last_local_ws_hash.lock().await = Some(compute_local_ws_hash(&dir, OwnerStore::Recorded).unwrap());
            Self {
                last_synced: Arc::clone(&vm.last_synced_ws_root),
                last_local: Arc::clone(&vm.last_local_ws_hash),
                stop,
                id,
                dir,
            }
        }

        async fn watch(&self, daemon: &FabricDaemon) -> JoinHandle<()> {
            daemon.watch_workspace(&self.id).await.expect("the microVM shares its workspace")
        }

        fn write(&self, name: &str, text: &str) {
            fs::write(self.dir.join(name), text).unwrap();
        }

        /// Whether the watcher would find something to send.
        async fn has_unsent_change(&self) -> bool {
            *self.last_local.lock().await != Some(compute_local_ws_hash(&self.dir, OwnerStore::Recorded).unwrap())
        }
    }

    async fn arrives(dir: &Path, name: &str, text: &str) {
        let arrival = async {
            while !fs::read_to_string(dir.join(name)).is_ok_and(|found| found == text) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(ARRIVAL_LIMIT, arrival)
            .await
            .unwrap_or_else(|_| panic!("{name} did not arrive in {}", dir.display()));
    }

    #[tokio::test]
    async fn auto_workspace_watcher_replicates_without_manual_sync() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let vm_a = FakeVm::start(a, 0x11, tmp.path().join("ws-a")).await;
        let sibling = FakeVm::start(a, 0x12, tmp.path().join("ws-sibling")).await;
        let vm_b = FakeVm::start(b, 0x22, tmp.path().join("ws-b")).await;
        vm_a.watch(a).await;

        vm_a.write("live-auto.txt", "zero-cli-replication");
        arrives(&vm_b.dir, "live-auto.txt", "zero-cli-replication").await;
        arrives(&sibling.dir, "live-auto.txt", "zero-cli-replication").await;
    }

    #[tokio::test]
    async fn a_change_that_a_peer_refused_is_sent_again() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let vm_a = FakeVm::start(a, 0x11, tmp.path().join("ws-a")).await;
        let vm_b = FakeVm::start(b, 0x22, tmp.path().join("ws-b")).await;
        b.authorized_peers.lock().await.remove(&a.identity().host_id);
        vm_a.watch(a).await;

        vm_a.write("file", "one");
        let packed = async {
            while vm_a.last_synced.lock().await.is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(ARRIVAL_LIMIT, packed).await.expect("the change is packed");
        // Long enough for the refused push. If it is not, this test passes without a second push, but it never fails for that.
        tokio::time::sleep(WATCH_INTERVAL * 3).await;
        assert!(!vm_b.dir.join("file").exists());

        b.enroll_peer(a.identity().host_id).await.unwrap();
        arrives(&vm_b.dir, "file", "one").await;
    }

    #[tokio::test]
    async fn a_change_that_could_not_be_packed_is_sent_later() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let vm_a = FakeVm::start(a, 0x11, tmp.path().join("ws-a")).await;
        let vm_b = FakeVm::start(b, 0x22, tmp.path().join("ws-b")).await;
        let chunks = a.config.state_dir.join("cas/chunks");
        assert!(chunks.is_dir());
        let aside = tmp.path().join("chunks");
        fs::rename(&chunks, &aside).unwrap();
        vm_a.watch(a).await;

        vm_a.write("file", "one");
        // Long enough for the look that fails, as above.
        tokio::time::sleep(WATCH_INTERVAL * 3).await;
        fs::rename(&aside, &chunks).unwrap();
        arrives(&vm_b.dir, "file", "one").await;
    }

    #[tokio::test]
    async fn a_state_that_a_peer_replaced_is_not_sent_again() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let vm_a = FakeVm::start(a, 0x11, tmp.path().join("ws-a")).await;
        let vm_b = FakeVm::start(b, 0x22, tmp.path().join("ws-b")).await;
        let (mut watcher, _) = WorkspaceWatcher::of(a, &vm_a.id).await.unwrap();
        vm_a.write("file", "old");
        watcher.pack_change().await;
        assert!(watcher.unsent.is_some());

        vm_b.write("file", "new");
        let newer = b.pack_local_workspace(&vm_b.id).await.unwrap();
        assert_eq!(a.hydrate_local_workspace(&vm_a.id, &newer).await.unwrap(), 1);
        watcher.pack_change().await;
        assert!(watcher.unsent.is_none());
    }

    #[tokio::test]
    async fn files_from_a_peer_are_no_local_change_but_hide_none_either() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let vm_a = FakeVm::start(a, 0x11, tmp.path().join("ws-a")).await;
        let vm_b = FakeVm::start(b, 0x22, tmp.path().join("ws-b")).await;

        vm_a.write("from-a", "one");
        let manifest = a.pack_local_workspace(&vm_a.id).await.unwrap();
        assert_eq!(b.hydrate_local_workspace(&vm_b.id, &manifest).await.unwrap(), 1);
        assert!(!vm_b.has_unsent_change().await);

        vm_b.write("from-b", "two");
        vm_a.write("from-a", "three");
        let manifest = a.pack_local_workspace(&vm_a.id).await.unwrap();
        assert_eq!(b.hydrate_local_workspace(&vm_b.id, &manifest).await.unwrap(), 1);
        assert!(vm_b.has_unsent_change().await);
    }

    #[tokio::test]
    async fn a_manifest_with_a_file_that_is_nowhere_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let vm_a = FakeVm::start(a, 0x11, tmp.path().join("ws-a")).await;
        let vm_b = FakeVm::start(b, 0x22, tmp.path().join("ws-b")).await;
        vm_a.write("1", "one");
        vm_a.write("2", "two");
        let mut manifest = a.pack_local_workspace(&vm_a.id).await.unwrap();
        manifest.files[1].digest = Digest32([9; 32]);

        assert!(b.hydrate_local_workspace(&vm_b.id, &manifest).await.is_err());
        assert!(!vm_b.dir.join("1").exists());
        assert!(!vm_b.has_unsent_change().await);
    }

    #[tokio::test]
    async fn a_watcher_ends_even_if_its_microvm_stopped_before_it_looked() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _b] = &enrolled_pair(tmp.path()).await;
        let vm_a = FakeVm::start(a, 0x11, tmp.path().join("ws-a")).await;
        let watcher = vm_a.watch(a).await;
        vm_a.stop.notify_waiters();
        tokio::time::timeout(ARRIVAL_LIMIT, watcher).await.expect("the watcher ends").unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_workspace_moves_whole_or_not_at_all() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _] = &enrolled_pair(tmp.path()).await;
        let bare = track_fake_vm(a, [9; 16], None, tmp.path().join("bare.sock")).await;
        assert_eq!(a.pack_workspace_to_move(&bare).await.unwrap(), None);
        a.pack_workspace_to_boot(&bare).await.unwrap_err();

        let vm = FakeVm::start(a, 1, tmp.path().join("ws")).await;
        fs::write(vm.dir.join("file"), b"data").unwrap();
        let moved = a.pack_workspace_to_move(&vm.id).await.unwrap().unwrap();
        assert_eq!(moved, a.pack_local_workspace(&vm.id).await.unwrap());
        assert_eq!(moved.files.len(), 1);

        std::os::unix::fs::symlink("file", vm.dir.join("link")).unwrap();
        for refused in [a.pack_workspace_to_move(&vm.id).await.map(drop), a.pack_workspace_to_boot(&vm.id).await.map(drop)] {
            let says_what = matches!(&refused, Err(FabricError::Unsupported(why)) if why.contains("ws/link"));
            assert!(says_what, "{refused:?}");
        }
    }
}
