//! The microVMs of this fleet as members of a stack: what a rollout asks of them, and the snapshots of their volumes.
//!
//! The volumes of a microVM are its `/workspace` directory and, if it is persistent, its disk. A snapshot of them stays on the host that took it, under its digest, so a request to restore one names no path.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, VmLocation, hex_encode};
use crate::durable_disk::{DiskRootManifest, write_atomic};
use crate::workspace::{WorkspaceBundleManifest, WorkspaceState, WorkspaceTree, owner_store};

/// The port of the sessions that the SSH proxy opens. They are operators at work, not frontend traffic.
const SSH_PORT: u16 = 22;

/// What a host says of a microVM that gets no new connections, to clients and to peers.
pub(crate) const IS_DRAINED: &str = "is drained for a rollout";

/// How long a drain waits for the connections of a member to end.
const DRAIN_LIMIT: Duration = Duration::from_secs(30);

/// How long a member stays drained if nothing opens it again, which is so if the process that rolls out ended.
const DRAIN_HOLD: Duration = Duration::from_secs(600);

/// What a guest may take to write its page cache to its volumes.
const FLUSH_LIMIT: Duration = Duration::from_secs(60);

/// How often the volumes are read to find them the same twice.
const SNAPSHOT_READS: usize = 5;

/// One step of a rollout for one member, which is the name of a microVM.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum StackMemberReq {
    /// Whether the microVM runs on any host of the fleet or is dormant. Answered with `Running`.
    #[n(0)]
    IsRunning(#[n(0)] String),
    /// Refuse new connections to the microVM and wait for those there are to end. Answered with `Drained`.
    #[n(1)]
    DrainIngress(#[n(0)] String),
    #[n(2)]
    OpenIngress(#[n(0)] String),
    /// Flush the guest and keep its volumes as they are then. Answered with `Snapshot`.
    #[n(3)]
    SnapshotVolumes(#[n(0)] String),
    /// Put the volumes in a snapshot back to what they were. Nothing may use them.
    #[n(4)]
    RestoreVolumes {
        #[n(0)]
        host: HostId,
        #[n(1)]
        root: Digest32,
    },
    #[n(5)]
    ForgetSnapshot {
        #[n(0)]
        host: HostId,
        #[n(1)]
        root: Digest32,
    },
    /// Stop the microVM for good and revoke its lease.
    #[n(6)]
    Stop(#[n(0)] String),
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum StackMemberResp {
    #[n(0)]
    Done,
    #[n(1)]
    Running(#[n(0)] bool),
    /// Whether every connection ended in time.
    #[n(2)]
    Drained(#[n(0)] bool),
    #[n(3)]
    Snapshot {
        #[n(0)]
        host: HostId,
        #[n(1)]
        root: Digest32,
    },
}

/// The volumes of a microVM at one moment. Its digest is the root of the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct StoredVolumes {
    #[n(0)]
    vm_name: String,
    #[n(1)]
    workspace: Option<StoredWorkspace>,
    #[n(2)]
    disk: Option<DiskRootManifest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct StoredWorkspace {
    #[n(0)]
    dir: String,
    /// Whether the owners of the files are where `virtiofsd` keeps them.
    #[n(1)]
    shared_by_virtiofsd: bool,
    #[n(2)]
    manifest: WorkspaceBundleManifest,
}

/// Counts the connections to each microVM, and refuses new ones to those that are drained.
#[derive(Debug, Clone)]
pub(crate) struct IngressGate(Arc<watch::Sender<BTreeMap<String, Ingress>>>);

#[derive(Debug, Clone, Copy, Default)]
struct Ingress {
    connections: usize,
    drained_until: Option<Instant>,
}

/// A connection that a microVM was given. Its end is the drop of this.
#[derive(Debug)]
pub(crate) struct AdmittedConnection {
    gate: IngressGate,
    vm_id_hex: String,
}

impl Default for IngressGate {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(BTreeMap::new())))
    }
}

impl IngressGate {
    fn admit(&self, vm_id_hex: &str) -> FabricResult<AdmittedConnection> {
        let mut admitted = false;
        self.0.send_modify(|gates| {
            let gate = gates.entry(vm_id_hex.to_string()).or_default();
            admitted = gate.drained_until.is_none_or(|until| until <= Instant::now());
            if admitted {
                gate.drained_until = None;
                gate.connections += 1;
            }
        });
        if !admitted {
            return Err(FabricError::Denied(format!("vm {vm_id_hex} {IS_DRAINED}")));
        }
        Ok(AdmittedConnection { gate: self.clone(), vm_id_hex: vm_id_hex.to_string() })
    }

    /// Refuse new connections from now until [`Self::open`], or until `hold` has passed.
    fn close(&self, vm_id_hex: &str, hold: Duration) {
        self.0.send_modify(|gates| {
            gates.entry(vm_id_hex.to_string()).or_default().drained_until =
                Some(Instant::now() + hold);
        });
    }

    pub(crate) fn is_drained(&self, vm_id_hex: &str) -> bool {
        let gates = self.0.borrow();
        gates.get(vm_id_hex).and_then(|gate| gate.drained_until).is_some_and(|until| until > Instant::now())
    }

    /// Wait until no connection is left, and return whether that was so within `limit`.
    async fn emptied(&self, vm_id_hex: &str, limit: Duration) -> bool {
        let mut gates = self.0.subscribe();
        let ended = gates.wait_for(|gates| gates.get(vm_id_hex).is_none_or(|g| g.connections == 0));
        // The gate holds the sender, so waiting ends only with the connections or the limit.
        let in_time = tokio::time::timeout(limit, ended).await.is_ok();
        in_time
    }

    fn open(&self, vm_id_hex: &str) {
        self.0.send_modify(|gates| {
            if let Some(gate) = gates.get_mut(vm_id_hex) {
                gate.drained_until = None;
                if gate.connections == 0 {
                    gates.remove(vm_id_hex);
                }
            }
        });
    }
}

impl Drop for AdmittedConnection {
    fn drop(&mut self) {
        self.gate.0.send_modify(|gates| {
            if let Some(gate) = gates.get_mut(&self.vm_id_hex) {
                gate.connections -= 1;
                if gate.connections == 0 && gate.drained_until.is_none() {
                    gates.remove(&self.vm_id_hex);
                }
            }
        });
    }
}

impl FabricDaemon {
    /// Admit a connection to `port` of a microVM. `None` if the microVM is not on this host, whose own daemon counts its connections, or if the port is that of the SSH proxy.
    pub(crate) async fn admit_ingress(
        &self,
        vm_name_or_id: &str,
        port: Option<u16>,
    ) -> FabricResult<Option<AdmittedConnection>> {
        if port == Some(SSH_PORT) {
            return Ok(None);
        }
        match self.resolve_local_vm_id(vm_name_or_id).await {
            Some(id) => self.ingress.admit(&id).map(Some),
            None => Ok(None),
        }
    }

    /// Do what `req` asks on the host that has the microVM or the snapshot.
    pub(crate) async fn stack_member(&self, req: &StackMemberReq) -> FabricResult<StackMemberResp> {
        let encode = || {
            minicbor::to_vec(req)
                .map_err(|e| FabricError::InvalidState(format!("encode StackMember: {e}")))
        };
        if let StackMemberReq::DrainIngress(member)
        | StackMemberReq::OpenIngress(member)
        | StackMemberReq::SnapshotVolumes(member)
        | StackMemberReq::Stop(member) = req
        {
            self.await_session(member).await?;
        }
        let reply = match req {
            StackMemberReq::IsRunning(member) => {
                return self.runs_on_the_fleet(member).await.map(StackMemberResp::Running);
            }
            StackMemberReq::DrainIngress(member)
            | StackMemberReq::OpenIngress(member)
            | StackMemberReq::SnapshotVolumes(member)
            | StackMemberReq::Stop(member) => match self.resolve_vm_owner(member).await? {
                VmLocation::Local(_) => return self.stack_member_local(req).await,
                VmLocation::Remote(route) => {
                    self.call_peer_addr(&route.connect_addr, PeerFrameOp::StackMember, encode()?)
                        .await?
                }
            },
            StackMemberReq::RestoreVolumes { host, .. }
            | StackMemberReq::ForgetSnapshot { host, .. } => {
                if *host == self.identity.host_id {
                    return self.stack_member_local(req).await;
                }
                let peer = self.peers.lock().await.get(host).cloned().ok_or_else(|| {
                    FabricError::NotFound(format!("host {} is no peer", hex_encode(&host.0)))
                })?;
                self.call_peer_entry(&peer, PeerFrameOp::StackMember, encode()?).await?
            }
        };
        minicbor::decode(&reply.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode StackMember: {e}")))
    }

    /// Do what the host `sender` asks with a microVM or a snapshot of this host.
    pub(crate) async fn stack_member_for(&self, sender: HostId, req: &StackMemberReq) -> FabricResult<StackMemberResp> {
        match req {
            StackMemberReq::IsRunning(member)
            | StackMemberReq::DrainIngress(member)
            | StackMemberReq::OpenIngress(member)
            | StackMemberReq::SnapshotVolumes(member)
            | StackMemberReq::Stop(member) => self.check_tenant(sender, member).await?,
            // Only a host that was allowed to take a snapshot was told its digest.
            StackMemberReq::RestoreVolumes { .. } | StackMemberReq::ForgetSnapshot { .. } => {}
        }
        self.stack_member_local(req).await
    }

    /// Do what `req` asks with a microVM or a snapshot of this host.
    pub(crate) async fn stack_member_local(
        &self,
        req: &StackMemberReq,
    ) -> FabricResult<StackMemberResp> {
        let local = async |member: &str| {
            self.resolve_local_vm_id(member).await.ok_or_else(|| {
                FabricError::NotFound(format!("vm '{member}' does not run on this host"))
            })
        };
        match req {
            StackMemberReq::IsRunning(member) => {
                Ok(StackMemberResp::Running(self.resolve_local_vm_id(member).await.is_some()))
            }
            StackMemberReq::DrainIngress(member) => {
                let id = local(member).await?;
                self.ingress.close(&id, DRAIN_HOLD);
                self.announce_endpoints().await;
                Ok(StackMemberResp::Drained(self.ingress.emptied(&id, DRAIN_LIMIT).await))
            }
            StackMemberReq::OpenIngress(member) => {
                self.ingress.open(&local(member).await?);
                self.announce_endpoints().await;
                Ok(StackMemberResp::Done)
            }
            StackMemberReq::SnapshotVolumes(member) => {
                let root = self.snapshot_volumes(&local(member).await?).await?;
                Ok(StackMemberResp::Snapshot { host: self.identity.host_id, root })
            }
            StackMemberReq::RestoreVolumes { root, .. } => {
                self.restore_volumes(*root).await?;
                Ok(StackMemberResp::Done)
            }
            StackMemberReq::ForgetSnapshot { root, .. } => {
                let path = self.snapshot_path(*root);
                match fs::remove_file(&path) {
                    Ok(()) => Ok(StackMemberResp::Done),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StackMemberResp::Done),
                    Err(e) => Err(failed("remove", &path, &e)),
                }
            }
            StackMemberReq::Stop(member) => {
                let id = local(member).await?;
                self.stop_local_vm_internal(&id, true).await?;
                self.ingress.open(&id);
                Ok(StackMemberResp::Done)
            }
        }
    }

    /// An error if a host that may run the microVM does not answer.
    async fn runs_on_the_fleet(&self, vm_name: &str) -> FabricResult<bool> {
        if self.dormant_lease(vm_name).await.is_some() {
            return Ok(true);
        }
        match self.resolve_vm_owner(vm_name).await {
            Ok(_) => return Ok(true),
            Err(FabricError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        let owner = match self.cluster_leases.lock().await.get(vm_name) {
            Some((lease, _))
                if !lease.is_revoked() && lease.owner_host_id != self.identity.host_id =>
            {
                lease.owner_host_id
            }
            _ => return Ok(false),
        };
        let unknown = |why: String| {
            FabricError::Transport(format!(
                "host {} has the lease of '{vm_name}' and does not say whether it runs: {why}",
                hex_encode(&owner.0)
            ))
        };
        let peer: PeerEntry = self
            .peers
            .lock()
            .await
            .get(&owner)
            .cloned()
            .ok_or_else(|| unknown("it is no peer".into()))?;
        let ask = minicbor::to_vec(StackMemberReq::IsRunning(vm_name.to_string()))
            .map_err(|e| FabricError::InvalidState(format!("encode StackMember: {e}")))?;
        let reply = self
            .call_peer_entry(&peer, PeerFrameOp::StackMember, ask)
            .await
            .map_err(|e| unknown(e.to_string()))?;
        match minicbor::decode(&reply.payload) {
            Ok(StackMemberResp::Running(runs)) => Ok(runs),
            Ok(other) => Err(unknown(format!("it answered {other:?}"))),
            Err(e) => Err(unknown(e.to_string())),
        }
    }

    fn snapshot_path(&self, root: Digest32) -> PathBuf {
        let name = format!("{}.cbor", hex_encode(&root.0));
        self.config.state_dir.join("volume-snapshots").join(name)
    }

    /// Take a snapshot of the volumes of a microVM of this host while it runs. It has no frontend connections by then, but programs of its own may still write. So the guest is flushed and its volumes are read until two reads with a flush in between find the same.
    async fn snapshot_volumes(&self, vm_id_hex: &str) -> FabricResult<Digest32> {
        let mut last = None;
        for _ in 0..SNAPSHOT_READS {
            self.flush_guest(vm_id_hex).await?;
            let volumes = self.read_volumes(vm_id_hex).await?;
            let bytes = minicbor::to_vec(&volumes)
                .map_err(|e| FabricError::InvalidState(format!("encode a snapshot: {e}")))?;
            if last.as_ref() == Some(&bytes) {
                let root = Digest32(*blake3::hash(&bytes).as_bytes());
                let path = self.snapshot_path(root);
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir).map_err(|e| failed("mkdir", dir, &e))?;
                }
                write_atomic(&path, &bytes)?;
                return Ok(root);
            }
            last = Some(bytes);
        }
        Err(FabricError::InvalidState(format!(
            "vm {vm_id_hex} still writes to its volumes after its ingress was drained"
        )))
    }

    #[cfg(not(unix))]
    async fn flush_guest(&self, _: &str) -> FabricResult<()> {
        Err(FabricError::Unsupported("guests have an agent only on Unix hosts".into()))
    }

    #[cfg(unix)]
    async fn flush_guest(&self, vm_id_hex: &str) -> FabricResult<()> {
        let flush = self.send_guest_agent_rpc(vm_id_hex, &GuestAgentReq::FsQuiesce);
        match tokio::time::timeout(FLUSH_LIMIT, flush).await {
            Ok(Ok(GuestAgentResp::Ack)) => Ok(()),
            Ok(Ok(other)) => Err(FabricError::InvalidState(format!(
                "vm {vm_id_hex} did not flush its volumes: {other:?}"
            ))),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(FabricError::Transport(format!(
                "vm {vm_id_hex} did not flush its volumes in time"
            ))),
        }
    }

    async fn read_volumes(&self, vm_id_hex: &str) -> FabricResult<StoredVolumes> {
        let (vm_name, dir, shared_by_virtiofsd, persistent) = {
            let vms = self.vms.lock().await;
            let vm = vms
                .get(vm_id_hex)
                .ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} stopped")))?;
            let name = vm.info.vm_name.clone().ok_or_else(|| {
                FabricError::Unsupported(format!("vm {vm_id_hex} has no name"))
            })?;
            (name, vm.workspace_dir.clone(), vm.live_ch, vm.info.persistent == Some(true))
        };
        let workspace = match dir {
            Some(dir) => {
                let manifest = self.pack_whole_workspace(&dir, shared_by_virtiofsd).await?;
                let dir = dir.into_os_string().into_string().map_err(|dir| {
                    FabricError::Unsupported(format!("workspace path {dir:?} is not UTF-8"))
                })?;
                Some(StoredWorkspace { dir, shared_by_virtiofsd, manifest })
            }
            None => None,
        };
        let disk = if persistent {
            self.sync_durable_disk_once(&vm_name).await?;
            self.disk_store.get_root(&vm_name)?
        } else {
            None
        };
        if workspace.is_none() && disk.is_none() {
            return Err(FabricError::Unsupported(format!(
                "vm '{vm_name}' has no volume: neither a workspace nor a persistent disk"
            )));
        }
        Ok(StoredVolumes { vm_name, workspace, disk })
    }

    /// Store the files of the workspace at `dir` in the CAS. Refuses one with a link, a special file or a file that fabricd may not read, because a manifest does not hold those and a restore would lose them.
    async fn pack_whole_workspace(
        &self,
        dir: &Path,
        shared_by_virtiofsd: bool,
    ) -> FabricResult<WorkspaceBundleManifest> {
        let tree = WorkspaceTree::read(dir, owner_store(shared_by_virtiofsd))?.whole()?;
        self.pack_workspace(None, tree).await
    }

    async fn restore_volumes(&self, root: Digest32) -> FabricResult<()> {
        let path = self.snapshot_path(root);
        let bytes = fs::read(&path).map_err(|e| failed("read", &path, &e))?;
        let volumes: StoredVolumes = minicbor::decode(&bytes)
            .map_err(|e| FabricError::InvalidState(format!("decode {}: {e}", path.display())))?;
        let dir = volumes.workspace.as_ref().map(|workspace| PathBuf::from(&workspace.dir));
        let used = self.vms.lock().await.values().any(|vm| {
            vm.info.vm_name.as_deref() == Some(volumes.vm_name.as_str())
                || (dir.is_some() && vm.workspace_dir == dir)
        });
        if used {
            return Err(FabricError::InvalidState(format!(
                "the volumes of '{}' are in use",
                volumes.vm_name
            )));
        }
        if let Some(workspace) = &volumes.workspace {
            self.restore_workspace(workspace).await?;
        }
        if let Some(disk) = &volumes.disk {
            self.restore_durable_disk(disk).await?;
        }
        Ok(())
    }

    async fn restore_workspace(&self, workspace: &StoredWorkspace) -> FabricResult<()> {
        let StoredWorkspace { dir, shared_by_virtiofsd, manifest } = workspace;
        let (dir, owners) = (Path::new(dir), owner_store(*shared_by_virtiofsd));
        // All that is to be written is here before anything is removed.
        let fetched = self.fetch_workspace(manifest).await?;
        let mut kept = BTreeMap::new();
        kept.extend(manifest.dirs.iter().flatten().map(|d| (dir.join(&d.rel_path), true)));
        kept.extend(manifest.files.iter().map(|f| (dir.join(&f.rel_path), false)));
        if dir.exists() {
            remove_all_but(dir, &kept)?;
        }
        let mut state = WorkspaceState::read(dir, owners)?;
        fetched.write(dir, owners, None, &mut state)?;
        let restored = self.pack_whole_workspace(dir, *shared_by_virtiofsd).await?;
        if restored.root_digest != manifest.root_digest {
            return Err(FabricError::InvalidState(format!(
                "{} is not what the snapshot holds after it was restored",
                dir.display()
            )));
        }
        Ok(())
    }
}

/// Remove what is below `dir` and not in `kept`, which says of each path whether it is a directory. Follows no link.
fn remove_all_but(dir: &Path, kept: &BTreeMap<PathBuf, bool>) -> FabricResult<()> {
    for entry in fs::read_dir(dir).map_err(|e| failed("read", dir, &e))? {
        let entry = entry.map_err(|e| failed("read", dir, &e))?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| failed("stat", &path, &e))?;
        let removed = match kept.get(&path) {
            Some(true) if kind.is_dir() => {
                remove_all_but(&path, kept)?;
                Ok(())
            }
            Some(false) if kind.is_file() => Ok(()),
            _ if kind.is_dir() => fs::remove_dir_all(&path),
            _ => fs::remove_file(&path),
        };
        removed.map_err(|e| failed("remove", &path, &e))?;
    }
    Ok(())
}

fn failed(what: &str, path: &Path, e: &std::io::Error) -> FabricError {
    FabricError::Transport(format!("{what} {}: {e}", path.display()))
}

#[cfg(all(test, unix))]
mod tests {
    use fabric_schema::guest_rpc::StreamRelayFrame;
    use tokio::net::UnixListener;

    use super::*;
    use crate::daemon::tests::{enrolled_pair, enrolled_pair_without_rootfs, track_fake_vm};
    use crate::daemon::{read_framed_bytes, write_framed_bytes};

    const LIMIT: Duration = Duration::from_secs(1);
    const HOLD: Duration = Duration::from_secs(60);

    #[tokio::test]
    async fn a_drained_vm_gets_no_new_connection_until_it_is_opened() {
        let gate = IngressGate::default();
        let first = gate.admit("a").unwrap();
        gate.close("a", HOLD);
        assert!(gate.is_drained("a") && !gate.is_drained("b"));
        assert!(!gate.emptied("a", Duration::from_millis(10)).await);
        gate.admit("a").unwrap_err();
        drop(gate.admit("b").unwrap());

        let (draining, vm) = (gate.clone(), "a");
        let drain = tokio::spawn(async move { draining.emptied(vm, HOLD).await });
        drop(first);
        assert!(drain.await.unwrap());
        gate.admit("a").unwrap_err();
        gate.open("a");
        assert!(!gate.is_drained("a"));
        drop(gate.admit("a").unwrap());

        // Nothing opened it, so it opens by itself.
        gate.close("a", Duration::ZERO);
        assert!(!gate.is_drained("a"));
        assert!(gate.emptied("a", LIMIT).await);
        drop(gate.admit("a").unwrap());
        assert!(gate.0.borrow().is_empty());
    }

    /// Run a guest agent on `sock` that acknowledges a flush after `on_flush` and opens every stream it is asked for, which it closes once the client has.
    fn serve_guest(sock: &Path, on_flush: impl Fn(usize) + Send + 'static) {
        let listener = UnixListener::bind(sock).unwrap();
        tokio::spawn(async move {
            let mut flushes = 0;
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut handshake = [0; b"CONNECT 5000\n".len()];
                tokio::io::AsyncReadExt::read_exact(&mut stream, &mut handshake).await.unwrap();
                tokio::io::AsyncWriteExt::write_all(&mut stream, b"OK 5000\n").await.unwrap();
                let raw = read_framed_bytes(&mut stream).await.unwrap();
                let answer = match minicbor::decode(&raw).unwrap() {
                    GuestAgentReq::FsQuiesce => {
                        on_flush(flushes);
                        flushes += 1;
                        GuestAgentResp::Ack
                    }
                    GuestAgentReq::TcpDialResumable { .. } => GuestAgentResp::StreamReady,
                    other => panic!("{other:?}"),
                };
                write_framed_bytes(&mut stream, &minicbor::to_vec(&answer).unwrap()).await.unwrap();
                tokio::spawn(async move {
                    while let Ok(raw) = read_framed_bytes(&mut stream).await {
                        if matches!(minicbor::decode(&raw), Ok(StreamRelayFrame::Fin)) {
                            write_framed_bytes(&mut stream, &raw).await.unwrap();
                        }
                    }
                });
            }
        });
    }

    /// Run a persistent microVM with a workspace, whose guest agent is on `sock`.
    async fn run_member(daemon: &FabricDaemon, name: &str, sock: PathBuf, workspace: &Path) -> String {
        let id = track_fake_vm(daemon, [0xaa; 16], Some(name), sock).await;
        let mut vms = daemon.vms.lock().await;
        let vm = vms.get_mut(&id).unwrap();
        vm.workspace_dir = Some(workspace.to_path_buf());
        vm.info.persistent = Some(true);
        id
    }

    fn write(path: impl AsRef<Path>, data: &[u8]) {
        fs::create_dir_all(path.as_ref().parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    #[tokio::test]
    async fn volumes_go_back_to_what_the_guest_had_flushed() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, peer] = &enrolled_pair_without_rootfs(tmp.path()).await;
        let (workspace, sock) = (tmp.path().join("ws"), tmp.path().join("guest.sock"));
        let disk = owner.config.state_dir.join("disks").join("shop-db-0.ext4");
        write(workspace.join("base/1"), b"one");
        write(workspace.join("wal"), b"old");
        write(&disk, &[1; 5000]);
        let (at_flush, disk_at_flush) = (workspace.join("wal"), disk.clone());
        serve_guest(&sock, move |flushes| {
            if flushes == 0 {
                write(&at_flush, b"flushed");
                write(&disk_at_flush, &[2; 5000]);
            }
        });
        let id = run_member(owner, "shop-db-0", sock, &workspace).await;

        // The rollout runs on another host than the member.
        let member = || "shop-db-0".to_string();
        let running = peer.stack_member(&StackMemberReq::IsRunning(member())).await.unwrap();
        assert_eq!(running, StackMemberResp::Running(true));
        let taken = peer.stack_member(&StackMemberReq::SnapshotVolumes(member())).await.unwrap();
        let StackMemberResp::Snapshot { host, root } = taken else {
            panic!("{taken:?}");
        };
        assert_eq!(host, owner.identity.host_id);
        let restore = StackMemberReq::RestoreVolumes { host, root };
        // The member still runs.
        peer.stack_member(&restore).await.unwrap_err();

        owner.vms.lock().await.remove(&id);
        write(workspace.join("wal"), b"the new release");
        write(workspace.join("base/2"), b"two");
        write(workspace.join("extra/deep/file"), b"three");
        fs::remove_file(workspace.join("base/1")).unwrap();
        std::os::unix::fs::symlink(tmp.path(), workspace.join("base/1")).unwrap();
        write(&disk, &[3; 7000]);
        owner.sync_durable_disk_once("shop-db-0").await.unwrap();

        peer.stack_member(&restore).await.unwrap();
        let tree = WorkspaceTree::read(&workspace, owner_store(false)).unwrap();
        let files: Vec<_> =
            tree.files.iter().map(|f| (f.rel_path.as_str(), f.data.as_slice())).collect();
        assert_eq!(files, [("base/1", &b"one"[..]), ("wal", b"flushed")]);
        assert_eq!(tree.dirs.len(), 1);
        assert!(tree.left_out.is_empty());
        assert_eq!(fs::read(&disk).unwrap(), [2; 5000]);
        // A host that takes the disk over takes what was restored.
        fs::remove_file(&disk).unwrap();
        owner.reconstruct_durable_disk("shop-db-0").await.unwrap();
        assert_eq!(fs::read(&disk).unwrap(), [2; 5000]);

        peer.stack_member(&StackMemberReq::ForgetSnapshot { host, root }).await.unwrap();
        peer.stack_member(&StackMemberReq::ForgetSnapshot { host, root }).await.unwrap();
        peer.stack_member(&restore).await.unwrap_err();
    }

    #[tokio::test]
    async fn volumes_that_a_snapshot_cannot_hold_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let [daemon, _] = &enrolled_pair(tmp.path()).await;
        let (workspace, sock) = (tmp.path().join("ws"), tmp.path().join("guest.sock"));
        write(workspace.join("log"), b"0");
        let log = workspace.join("log");
        // For as many flushes as one snapshot has, the guest writes on.
        serve_guest(&sock, move |flushes| {
            if flushes < SNAPSHOT_READS {
                write(&log, flushes.to_string().as_bytes());
            }
        });
        let id = run_member(daemon, "shop-db-0", sock, &workspace).await;
        daemon.vms.lock().await.get_mut(&id).unwrap().info.persistent = Some(false);
        let error = daemon.snapshot_volumes(&id).await.unwrap_err();
        assert!(error.to_string().contains("still writes"), "{error}");
        daemon.snapshot_volumes(&id).await.unwrap();

        std::os::unix::fs::symlink("log", workspace.join("link")).unwrap();
        let error = daemon.snapshot_volumes(&id).await.unwrap_err();
        assert!(error.to_string().contains("link"), "{error}");

        daemon.vms.lock().await.get_mut(&id).unwrap().workspace_dir = None;
        let error = daemon.snapshot_volumes(&id).await.unwrap_err();
        assert!(error.to_string().contains("no volume"), "{error}");
    }

    #[tokio::test]
    async fn a_guest_that_does_not_flush_gets_no_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let [daemon, _] = &enrolled_pair(tmp.path()).await;
        let workspace = tmp.path().join("ws");
        write(workspace.join("log"), b"0");
        let sock = tmp.path().join("guest.sock");
        let id = run_member(daemon, "shop-db-0", sock.clone(), &workspace).await;
        daemon.vms.lock().await.get_mut(&id).unwrap().info.persistent = Some(false);
        daemon.snapshot_volumes(&id).await.unwrap_err();
        // Nothing but the flush was missing.
        serve_guest(&sock, |_| {});
        daemon.snapshot_volumes(&id).await.unwrap();
    }

    #[tokio::test]
    async fn a_drain_covers_the_connections_that_fabricd_carries() {
        let tmp = tempfile::tempdir().unwrap();
        let [owner, peer] = &enrolled_pair(tmp.path()).await;
        let sock = tmp.path().join("guest.sock");
        serve_guest(&sock, |_| ());
        let id = run_member(owner, "shop-web-0", sock, &tmp.path().join("ws")).await;
        for (number, daemon) in (1..).zip([owner, peer]) {
            let connect = |port: u16| {
                let (client, served) = tokio::io::duplex(1024);
                let daemon = daemon.clone();
                let bridge = tokio::spawn(async move {
                    daemon.bridge_resumable_client(served, "shop-web-0", port, [number; 16]).await;
                });
                (client, bridge)
            };
            let connections = || owner.ingress.0.borrow().get(&id).map_or(0, |gate| gate.connections);
            let (client, bridge) = connect(80);
            let (ssh, _ssh_bridge) = connect(SSH_PORT);
            owner.ingress.0.subscribe().wait_for(|gates| !gates.is_empty()).await.unwrap();
            assert_eq!(connections(), 1);
            owner.ingress.close(&id, HOLD);
            assert!(!owner.ingress.emptied(&id, Duration::from_millis(50)).await);

            drop(client);
            bridge.await.unwrap();
            // Only the session of the operator is left.
            assert!(owner.ingress.emptied(&id, LIMIT).await);
            // A connection that is refused ends after a few tries, and one that is given lasts as long as its client.
            let (_refused, bridge) = connect(80);
            tokio::time::timeout(HOLD / 2, bridge).await.expect("a drained microVM gets no connection").unwrap();
            assert_eq!(connections(), 0);
            owner.ingress.open(&id);
            drop(ssh);
        }
    }
}
