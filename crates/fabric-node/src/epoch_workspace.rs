//! The workspace of a VM under `shadow_live`, as it was when the memory of the same epoch was.
//!
//! Whoever serves the workspace to the guest notes which paths it changes, and so does this host for what it writes there itself. An epoch reads only those paths, while the VM is stopped, so a guest that goes on at the shadow finds the files that its memory knows. [`fabric_vmm::workspace_steps`] has the form in which they go there.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::core_vmm::driver::call_worker;
use fabric_vmm::core_vmm::{CoreVmmWorkerReq, CoreVmmWorkerResp};
use fabric_vmm::guest_owner::OwnerStore;
use fabric_vmm::workspace_changes::{WorkspaceLog, WorkspaceMarks};
use fabric_vmm::workspace_steps::{WorkspaceReader, WorkspaceScan, WorkspaceStep, WorkspaceWriter};
use minicbor::{Decode, Encode};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::{JoinError, spawn_blocking};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp};
use crate::shadow_epoch::Unacknowledged;
use crate::shadow_lease::VmStopped;
use crate::workspace::owner_store;

/// The most that the steps in one frame to a shadow take, which leaves room for the memory, the disk and the swap in the same frame.
pub(crate) const STEP_BYTES_PER_BATCH: usize = 4 * 1024 * 1024;

/// The shortest pause between two looks for changes that nobody noted.
const LOOK_PAUSE: Duration = Duration::from_secs(2);
/// The pause after a look is at least this many times as long as the look took, so that a large workspace does not keep a processor busy.
const PAUSE_PER_LOOK: u32 = 20;

/// A part of the whole workspace of a VM, for a shadow that has no epoch yet. Payload of [`PeerFrameOp::ShadowWorkspace`].
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct ShadowWorkspaceReq {
    #[n(0)]
    pub(crate) vm_name: String,
    #[n(1)]
    pub(crate) mig_id: String,
    #[n(2)]
    pub(crate) steps: Vec<WorkspaceStep>,
}

/// Steps for one frame.
#[derive(Default)]
struct Batch {
    steps: Vec<WorkspaceStep>,
    bytes: usize,
}

impl Batch {
    fn has_room_for(&self, step: &WorkspaceStep) -> bool {
        self.steps.is_empty() || self.bytes + step.size() <= STEP_BYTES_PER_BATCH
    }

    fn push(&mut self, step: WorkspaceStep) {
        self.bytes += step.size();
        self.steps.push(step);
    }
}

/// Take as many of `steps` as go into one frame.
pub(crate) fn next_batch(steps: &mut std::slice::Iter<'_, WorkspaceStep>) -> Vec<WorkspaceStep> {
    let mut batch = Batch::default();
    while let Some(step) = steps.as_slice().first().filter(|step| batch.has_room_for(step)) {
        batch.push(step.clone());
        steps.next();
    }
    batch.steps
}

fn failed(what: &str, e: impl std::fmt::Display) -> FabricError {
    FabricError::Transport(format!("{what} the workspace of an epoch: {e}"))
}

/// What a blocking task of this module returned.
fn joined<T>(what: &str, done: Result<io::Result<T>, JoinError>) -> FabricResult<T> {
    done.map_err(|e| failed(what, e))?.map_err(|e| failed(what, e))
}

pub(crate) struct EpochWorkspace {
    dir: PathBuf,
    reader: Arc<Mutex<WorkspaceReader>>,
    /// Held by whoever on this host writes to the workspace, so that no epoch has only a part of that.
    writers: Arc<AsyncMutex<Option<Digest32>>>,
    /// What this host changes there itself, and what the guest does if this process serves the workspace to it.
    log: Arc<WorkspaceLog>,
    /// The socket of the worker that serves the workspace to the guest otherwise, and has the log of that.
    worker: Option<PathBuf>,
    /// What changed and is in no step yet.
    unread: WorkspaceMarks,
}

impl EpochWorkspace {
    /// What the guest and this host changed since the last call.
    fn take_marks(&self) -> FabricResult<WorkspaceMarks> {
        let mut marks = self.log.take();
        if let Some(worker) = &self.worker {
            match call_worker(worker, &CoreVmmWorkerReq::TakeWorkspaceChanges)? {
                CoreVmmWorkerResp::WorkspaceChanges(paths) => marks.merge(WorkspaceMarks::from(paths)),
                CoreVmmWorkerResp::Error(e) => return Err(failed("ask what changed in", e)),
                other => return Err(failed("ask what changed in", format!("{other:?}"))),
            }
        }
        Ok(marks)
    }

    /// Read what changed since the last epoch and add it to `changes`. The VM is stopped, so none of it is from after its state.
    ///
    /// # Errors
    ///
    /// If that is unknown, cannot be read, or cannot be made at another host. The next epoch then carries the whole workspace.
    pub(crate) async fn read(&mut self, _: &VmStopped, changes: &mut Unacknowledged) -> FabricResult<()> {
        // The logs forget it with the next line.
        let mut marks = std::mem::replace(&mut self.unread, WorkspaceMarks::everything());
        let _no_writer = self.writers.lock().await;
        marks.merge(self.take_marks()?);
        let reader = Arc::clone(&self.reader);
        let reading = spawn_blocking(move || reader.lock().unwrap_or_else(PoisonError::into_inner).read(marks));
        changes.add_workspace_steps(joined("read", reading.await)?);
        self.unread = WorkspaceMarks::default();
        Ok(())
    }

    /// From now on, look for what is changed by others than the guest and this process, such as the owner of the host in an editor. The next epoch has it. Ends with `self`.
    ///
    /// # Errors
    ///
    /// If the workspace cannot be opened.
    fn watch_for_edits(&self) -> io::Result<()> {
        let scan = Arc::new(WorkspaceScan::open(&self.dir)?);
        let reader = Arc::downgrade(&self.reader);
        tokio::spawn(async move {
            let mut pause = LOOK_PAUSE;
            loop {
                tokio::time::sleep(pause).await;
                let (scan, reader) = (Arc::clone(&scan), Weak::clone(&reader));
                let began = Instant::now();
                match spawn_blocking(move || look_for_edits(&scan, &reader)).await {
                    Ok(Ok(true)) => {}
                    Ok(Ok(false)) => break,
                    Ok(Err(e)) => eprintln!("fabricd: look for changes in a workspace: {e}"),
                    Err(e) => eprintln!("fabricd: look for changes in a workspace: {e}"),
                }
                pause = LOOK_PAUSE.max(began.elapsed() * PAUSE_PER_LOOK);
            }
        });
        Ok(())
    }

    /// Note nothing more of what this host changes in the workspace.
    pub(crate) fn stop(&self) {
        self.log.stop();
    }
}

/// Look once for what nobody noted. Returns whether anybody still reads the workspace.
fn look_for_edits(scan: &WorkspaceScan, reader: &Weak<Mutex<WorkspaceReader>>) -> io::Result<bool> {
    // An epoch waits for the reader, so nobody has that during the scan.
    let seen = scan.look()?;
    let Some(reader) = reader.upgrade() else { return Ok(false) };
    reader.lock().unwrap_or_else(PoisonError::into_inner).compare(&seen)?;
    Ok(true)
}

/// Do `steps` in the workspace at `dir`, whose owners `owners` has.
///
/// # Errors
///
/// If one of them cannot be done. The workspace then waits for an epoch that has all of them again.
pub(crate) async fn apply_steps(dir: PathBuf, owners: OwnerStore, steps: Vec<WorkspaceStep>) -> FabricResult<()> {
    if steps.is_empty() {
        return Ok(());
    }
    let applying = spawn_blocking(move || {
        let writer = WorkspaceWriter::open(&dir, owners)?;
        steps.iter().try_for_each(|step| writer.apply(step))
    });
    joined("write", applying.await)
}

impl FabricDaemon {
    /// Begin to note what changes in the workspace of the microVM `vm_id_hex`. If `core.vmm` runs it, its worker at `worker` does so already.
    ///
    /// # Errors
    ///
    /// If the microVM is gone, or its workspace cannot be read.
    pub(crate) async fn epoch_workspace(&self, vm_id_hex: &str, worker: Option<&Path>) -> FabricResult<EpochWorkspace> {
        let vms = self.vms.lock().await;
        let vm = vms.get(vm_id_hex).ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        let dir = vm.workspace_dir.as_deref();
        let dir = dir.ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} has no workspace_dir")))?;
        let reader = WorkspaceReader::open(dir, owner_store(vm.live_ch)).map_err(|e| failed("open", e))?;
        vm.workspace_log.start();
        Ok(EpochWorkspace {
            dir: dir.to_path_buf(),
            reader: Arc::new(Mutex::new(reader)),
            writers: Arc::clone(&vm.last_local_ws_hash),
            log: Arc::clone(&vm.workspace_log),
            worker: worker.map(Path::to_path_buf),
            unread: WorkspaceMarks::everything(),
        })
    }

    /// Give the shadow of session `mig_id` at `peer` all that `workspace` has, while the VM `vm_name` runs. What changes meanwhile is right there only once the first epoch is, which nobody takes the VM over without.
    ///
    /// # Errors
    ///
    /// If something cannot be read, sent or made there.
    pub(crate) async fn send_whole_workspace(
        &self,
        peer: &PeerEntry,
        (vm_name, mig_id): (&str, &str),
        workspace: &mut EpochWorkspace,
    ) -> FabricResult<()> {
        // All of it is read below, so only what comes later is left to note.
        drop(workspace.take_marks()?);
        let (sender, mut batches) = tokio::sync::mpsc::channel(1);
        let reader = Arc::clone(&workspace.reader);
        let reading = spawn_blocking(move || {
            let send = |batch: Batch| {
                let gone = |_| io::Error::new(io::ErrorKind::BrokenPipe, "the shadow takes no more");
                sender.blocking_send(batch.steps).map_err(gone)
            };
            let mut batch = Batch::default();
            let mut reader = reader.lock().unwrap_or_else(PoisonError::into_inner);
            reader.read_into(WorkspaceMarks::everything(), &mut |step| {
                if !batch.has_room_for(&step) {
                    send(std::mem::take(&mut batch))?;
                }
                batch.push(step);
                Ok(())
            })?;
            send(batch)
        });
        while let Some(steps) = batches.recv().await {
            let part = ShadowWorkspaceReq { vm_name: vm_name.to_owned(), mig_id: mig_id.to_owned(), steps };
            let part = minicbor::to_vec(&part).map_err(|e| failed("encode", e))?;
            self.call_peer_entry(peer, PeerFrameOp::ShadowWorkspace, part).await?;
        }
        joined("read", reading.await)?;
        workspace.unread = WorkspaceMarks::default();
        workspace.watch_for_edits().map_err(|e| failed("watch", e))
    }

    /// Do what `sender` sends of the workspace of its VM in the shadow of that here.
    pub(crate) async fn receive_shadow_workspace(&self, sender: HostId, payload: &[u8]) -> FabricResult<()> {
        let ShadowWorkspaceReq { vm_name, mig_id, steps } =
            minicbor::decode(payload).map_err(|e| FabricError::InvalidState(format!("decode ShadowWorkspace: {e}")))?;
        let in_flight = self.epoch_in_flight(&vm_name).await?;
        let _in_flight = in_flight.lock().await;
        {
            let sessions = self.shadow_sessions.lock().await;
            let session = sessions.get(&vm_name).filter(|session| session.mig_id == mig_id);
            let session = session.ok_or_else(|| FabricError::NotFound(format!("no such shadow session for '{vm_name}'")))?;
            session.check_primary(sender)?;
            if session.committed_epoch > 0 || session.is_torn || session.promoted {
                return Err(FabricError::Denied(format!("the shadow of '{vm_name}' changes only by a whole epoch")));
            }
        }
        let core_vmm = self.core_vmm_mig_staging.lock().await.get(&mig_id).map(|staged| (staged.workspace_dir.clone(), false));
        let kvm = self.live_mig_staging.lock().await.get(&mig_id).map(|staged| (staged.workspace_dir.clone(), true));
        let staged = core_vmm.or(kvm);
        let (dir, live_ch) = staged.ok_or_else(|| FabricError::NotFound(format!("no VM is staged for the shadow of '{vm_name}'")))?;
        apply_steps(dir, owner_store(live_ch), steps).await
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::sync::atomic::{AtomicBool, Ordering};

    use fabric_vmm::workspace_changes::WorkspaceChange;

    use super::*;
    use crate::daemon::tests::{enrolled_pair, track_fake_vm};
    use crate::daemon_m20::{ShadowEpochAckResp, ShadowEpochPushReq, ShadowSessionState};
    use crate::daemon_m21::CoreVmmShadowEpochPushReq;
    use crate::node_bound::tests::{short_dir, staged_app, staged_core_vmm_app};
    use crate::vm_resources::tests::serve_fake_worker_with;
    use crate::workspace::WorkspaceTree;

    /// What is at each path below `root`: the content of a file and how many names it has, the target of a link, or nothing for a directory.
    fn seen(root: &Path) -> BTreeMap<PathBuf, (Vec<u8>, u64)> {
        let mut all = BTreeMap::new();
        let mut left = vec![root.to_path_buf()];
        while let Some(dir) = left.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = fs::symlink_metadata(&path).unwrap();
                let found = if meta.is_dir() {
                    left.push(path.clone());
                    (Vec::new(), 0)
                } else if meta.is_symlink() {
                    (fs::read_link(&path).unwrap().into_os_string().into_encoded_bytes(), 0)
                } else {
                    (fs::read(&path).unwrap(), meta.nlink())
                };
                all.insert(path.strip_prefix(root).unwrap().to_path_buf(), found);
            }
        }
        all
    }

    /// Epoch `epoch` of the session `m` of the VM `app`, in one frame with nothing but `steps`.
    fn epoch_with(epoch: u64, steps: &[WorkspaceStep], is_final: bool) -> Vec<u8> {
        let frame = CoreVmmShadowEpochPushReq {
            vm_name: "app".into(),
            mig_id: "m".into(),
            epoch,
            ram_pages: Vec::new(),
            disk_blocks: Vec::new(),
            state_cbor: None,
            is_final,
            writable_layer2: false,
            lan_storage_domains: 3,
            t_max_shadow_ms: 800,
            rtt_us: 100,
            primary_node: "a".into(),
            fencing_token: epoch,
            witness_nodes: Vec::new(),
            swap_extents: Vec::new(),
            workspace_steps: steps.to_vec(),
        };
        minicbor::to_vec(&frame).unwrap()
    }

    #[tokio::test]
    async fn the_workspace_of_a_shadow_is_the_one_of_its_epoch() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let (here, socket) = (tmp.path().join("ws"), tmp.path().join("w.sock"));
        fs::create_dir(&here).unwrap();
        let id = track_fake_vm(a, [5; 16], Some("app"), tmp.path().join("v.sock")).await;
        a.vms.lock().await.get_mut(&id).unwrap().workspace_dir = Some(here.clone());

        // Stands for the server of the workspace, whose answers get lost while `is_lost` says so.
        let (of_guest, is_lost) = (Arc::new(WorkspaceLog::default()), Arc::new(AtomicBool::new(false)));
        let (log, lost) = (Arc::clone(&of_guest), Arc::clone(&is_lost));
        log.start();
        let _worker = serve_fake_worker_with(&socket, move |_| {
            let paths = log.take().into_paths();
            if lost.load(Ordering::Relaxed) { CoreVmmWorkerResp::Error("lost".into()) } else { CoreVmmWorkerResp::WorkspaceChanges(paths) }
        });

        let primary = a.identity().host_id;
        let staged = staged_core_vmm_app(b, primary, true).await;
        let there = staged.workspace_dir.clone();
        fs::create_dir_all(there.join("of-an-earlier-shadow")).unwrap();
        b.core_vmm_mig_staging.lock().await.insert("m".into(), staged);
        let session = ShadowSessionState::new("app", "m", "shadow", ("a", primary), "b");
        b.shadow_sessions.lock().await.insert("app".into(), session);
        let peer = a.resolve_target_peer("b").await.unwrap();

        fs::create_dir(here.join("dir")).unwrap();
        fs::write(here.join("dir/large"), vec![7; 2 * STEP_BYTES_PER_BATCH + 1]).unwrap();
        fs::write(here.join("old"), "old").unwrap();
        fs::hard_link(here.join("old"), here.join("name")).unwrap();
        symlink("nowhere", here.join("link")).unwrap();
        let mut workspace = a.epoch_workspace(&id, Some(&socket)).await.unwrap();
        a.send_whole_workspace(&peer, ("app", "m"), &mut workspace).await.unwrap();
        assert_eq!(seen(&there), seen(&here));

        // The guest renames a file and writes another, and this host gets a change of a third from a peer.
        let before = seen(&here);
        fs::rename(here.join("dir"), here.join("moved")).unwrap();
        of_guest.note(Path::new("dir"), WorkspaceChange::Name);
        of_guest.note(Path::new("moved"), WorkspaceChange::Name);
        fs::write(here.join("old"), "written again").unwrap();
        of_guest.note(Path::new("old"), WorkspaceChange::Content { offset: 0, length: u64::MAX });
        let from_peer = tmp.path().join("p");
        fs::create_dir_all(from_peer.join("sub")).unwrap();
        fs::write(from_peer.join("sub/file"), "of a peer").unwrap();
        let tree = WorkspaceTree::read(&from_peer, OwnerStore::Recorded).unwrap();
        let manifest = a.pack_workspace(None, tree).await.unwrap();
        a.hydrate_local_workspace(&id, &manifest).await.unwrap();
        let mut changes = Unacknowledged::default();
        workspace.read(&VmStopped::for_test(), &mut changes).await.unwrap();

        // Nothing of it is there before all of it is.
        let steps: Vec<_> = changes.frames(1).flat_map(|part| part.workspace_steps).collect();
        let (first, last) = steps.split_at(1);
        let send = async |frame| {
            let answer = a.call_peer_entry(&peer, PeerFrameOp::CoreVmmShadowEpochPush, frame).await?;
            FabricResult::Ok(minicbor::decode::<ShadowEpochAckResp>(&answer.payload).unwrap())
        };
        assert!(!send(epoch_with(1, first, false)).await.unwrap().committed);
        assert_eq!(seen(&there), before);
        let ack = send(epoch_with(1, last, true)).await.unwrap();
        assert!(ack.committed);
        assert_eq!(ack.workspace_steps, changes.workspace_step_count());
        assert_eq!(seen(&there), seen(&here));
        changes.acknowledge();

        // From now on it changes with its epochs only.
        a.send_whole_workspace(&peer, ("app", "m"), &mut workspace).await.unwrap_err();
        workspace.read(&VmStopped::for_test(), &mut changes).await.unwrap();
        assert_eq!(changes.workspace_step_count(), 0, "nothing has changed");

        // What a lost answer told of is not known, so the next epoch has everything.
        fs::remove_file(here.join("link")).unwrap();
        of_guest.note(Path::new("link"), WorkspaceChange::Name);
        is_lost.store(true, Ordering::Relaxed);
        workspace.read(&VmStopped::for_test(), &mut changes).await.unwrap_err();
        is_lost.store(false, Ordering::Relaxed);
        workspace.read(&VmStopped::for_test(), &mut changes).await.unwrap();
        // An epoch that fails half way is no epoch, and the next one makes up for it.
        let nowhere = WorkspaceStep::Data { path: b"nowhere".to_vec(), offset: 0, data: vec![1] };
        send(epoch_with(2, &[nowhere], true)).await.unwrap_err();
        b.check_shadow_is_whole("app").await.unwrap_err();
        let mut frames = changes.frames(1).peekable();
        while let Some(part) = frames.next() {
            send(epoch_with(3, &part.workspace_steps, frames.peek().is_none())).await.unwrap();
        }
        assert_eq!(seen(&there), seen(&here));
        b.check_shadow_is_whole("app").await.unwrap();
    }

    #[tokio::test]
    async fn a_shadow_of_core_kvm_has_what_the_mount_of_its_workspace_noted() {
        let tmp = short_dir();
        let [a, b] = &enrolled_pair(tmp.path()).await;
        let here = tmp.path().join("ws");
        fs::create_dir(&here).unwrap();
        fs::write(here.join("file"), "before").unwrap();
        let id = track_fake_vm(a, [5; 16], Some("app"), tmp.path().join("v.sock")).await;
        // Stands for the log of the mount, which is the one of this host.
        let of_guest = Arc::<WorkspaceLog>::default();
        {
            let mut vms = a.vms.lock().await;
            let vm = vms.get_mut(&id).unwrap();
            vm.workspace_dir = Some(here.clone());
            vm.workspace_log = Arc::clone(&of_guest);
            vm.live_ch = true;
        }
        let primary = a.identity().host_id;
        let staged = staged_app(b, primary, true).await;
        let there = staged.workspace_dir.clone();
        fs::create_dir_all(&there).unwrap();
        b.live_mig_staging.lock().await.insert("m".into(), staged);
        let session = ShadowSessionState::new("app", "m", "shadow", ("a", primary), "b");
        b.shadow_sessions.lock().await.insert("app".into(), session);
        let peer = a.resolve_target_peer("b").await.unwrap();

        let mut workspace = a.epoch_workspace(&id, None).await.unwrap();
        a.send_whole_workspace(&peer, ("app", "m"), &mut workspace).await.unwrap();
        assert_eq!(seen(&there), seen(&here));

        fs::write(here.join("file"), "after!").unwrap();
        of_guest.note(Path::new("file"), WorkspaceChange::Content { offset: 0, length: 6 });
        fs::write(here.join("new"), "new").unwrap();
        of_guest.note(Path::new("new"), WorkspaceChange::Name);
        let mut changes = Unacknowledged::default();
        workspace.read(&VmStopped::for_test(), &mut changes).await.unwrap();
        let frame = ShadowEpochPushReq {
            vm_name: "app".into(),
            mig_id: "m".into(),
            epoch: 1,
            ram_pages: Vec::new(),
            disk_blocks: Vec::new(),
            config_json: None,
            state_json: None,
            is_final: true,
            writable_layer2: false,
            lan_storage_domains: 3,
            t_max_shadow_ms: 800,
            rtt_us: 100,
            primary_node: "a".into(),
            fencing_token: 1,
            witness_nodes: Vec::new(),
            swap_extents: Vec::new(),
            workspace_steps: changes.frames(1).flat_map(|part| part.workspace_steps).collect(),
        };
        let answer = a.call_peer_entry(&peer, PeerFrameOp::ShadowEpochPush, minicbor::to_vec(&frame).unwrap()).await.unwrap();
        let ack: ShadowEpochAckResp = minicbor::decode(&answer.payload).unwrap();
        assert!(ack.committed);
        assert_eq!(ack.workspace_steps, changes.workspace_step_count());
        assert_eq!(seen(&there), seen(&here));
        changes.acknowledge();

        // Nobody notes what the owner of the host does.
        fs::write(here.join("file"), "edited on the host").unwrap();
        fs::remove_file(here.join("new")).unwrap();
        let (scan, reader) = (WorkspaceScan::open(&here).unwrap(), Arc::downgrade(&workspace.reader));
        assert!(look_for_edits(&scan, &reader).unwrap());
        workspace.read(&VmStopped::for_test(), &mut changes).await.unwrap();
        let steps = changes.frames(1).flat_map(|part| part.workspace_steps).collect();
        apply_steps(there.clone(), OwnerStore::Fixed, steps).await.unwrap();
        assert_eq!(seen(&there), seen(&here));
        drop(workspace);
        assert!(!look_for_edits(&scan, &reader).unwrap(), "nobody needs it any more");
    }
}
