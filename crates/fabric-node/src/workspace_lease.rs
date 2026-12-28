//! Which host sends its state of a shared workspace to the others.
//!
//! The guests of several hosts write to their own copy of a workspace whenever they want. What a host needs the lease of the workspace for is to publish: to give its state to the other hosts. It does that with the token of the lease, and a host takes only a state whose token is above that of the last one it took. All of them so end with the same state, and a host that has no majority on its side keeps its changes to itself until it is back.
//!
//! Before a host publishes, it takes the newest state that another host published in the meantime. It keeps the files that only it has changed.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{FencingToken, TargetKind};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, WorkspaceSyncPushReq};
use crate::failover::DEFAULT_VM_LEASE_TTL_MS;
use crate::lease_grant::{Authorities, LeaseKey, Renewed, release_lease, renew_lease, take_lease};
use crate::vm_lease::{Decided, next_token};
use crate::workspace::WorkspaceBundleManifest;

/// The age from which a holder renews the lease. Two renewals can fail before it runs out.
const RENEW_AFTER_MS: u64 = 2_000;

/// How long a peer has to say what state it has.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);

fn workspace_key(id: &str) -> LeaseKey {
    LeaseKey { kind: TargetKind::Volume, name: format!("workspace/{id}") }
}

/// Where a state of a workspace stands among those that the hosts published.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct Publication {
    /// That of the lease that the host had. A later state has a higher one.
    #[n(0)]
    pub(crate) token: FencingToken,
    /// The last state of each host that is part of this one. A host that was cut off right after it published finds here that the others went on without its state.
    #[n(1)]
    pub(crate) includes: BTreeMap<HostId, FencingToken>,
}

impl Publication {
    fn has_all_of(&self, other: &Self) -> bool {
        other.includes.iter().all(|(host, token)| self.includes.get(host).is_some_and(|included| included >= token))
    }
}

/// A state of a workspace that a host sent to the others.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct PublishedWorkspace {
    #[n(0)]
    pub(crate) publication: Publication,
    #[n(1)]
    pub(crate) manifest: WorkspaceBundleManifest,
}

/// How many states of a workspace a host remembers.
const STATES_KEPT: usize = 16;

#[derive(Debug, Default)]
struct Known {
    /// The states that this host published or took, oldest first.
    states: Vec<PublishedWorkspace>,
}

impl Known {
    fn latest(&self) -> Option<&PublishedWorkspace> {
        self.states.last()
    }

    fn token(&self) -> Option<FencingToken> {
        self.latest().map(|latest| latest.publication.token)
    }

    /// The newest state that this host has in common with the one that published `publication`.
    fn common_with(&self, publication: &Publication) -> Option<&PublishedWorkspace> {
        self.states.iter().rev().find(|state| publication.has_all_of(&state.publication))
    }

    fn add(&mut self, state: PublishedWorkspace) {
        self.states.push(state);
        if self.states.len() > STATES_KEPT {
            // The oldest one stays, because a host that was cut off for long has nothing newer in common with this one.
            self.states.remove(1);
        }
    }
}

#[derive(Debug, Default)]
struct SharedWorkspace {
    /// Held while this host publishes, because the lease does not keep two microVMs of one host apart.
    turn: Arc<AsyncMutex<()>>,
    /// Held while this host takes a state.
    known: AsyncMutex<Known>,
}

/// The workspaces that this host shares with others, by their id.
#[derive(Debug, Default)]
pub(crate) struct SharedWorkspaces(Mutex<BTreeMap<String, Arc<SharedWorkspace>>>);

impl SharedWorkspaces {
    fn of(&self, id: &str) -> Arc<SharedWorkspace> {
        let mut shared = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(shared.entry(id.to_owned()).or_default())
    }
}

/// The lease of a workspace while this host publishes. One that is dropped without [`Self::give_back`] runs out.
pub(crate) struct WorkspaceTurn {
    daemon: FabricDaemon,
    id: String,
    key: LeaseKey,
    authorities: Authorities,
    token: FencingToken,
    asked_at: BootTime,
    _turn: OwnedMutexGuard<()>,
}

impl WorkspaceTurn {
    /// Record `manifest` as the newest state of the workspace. Returns the request that gives it to a peer.
    ///
    /// # Errors
    ///
    /// `InvalidState` when it cannot be encoded.
    pub(crate) async fn publish(&self, manifest: &WorkspaceBundleManifest) -> FabricResult<Vec<u8>> {
        let (me, shared) = (self.daemon.identity.host_id, self.daemon.workspaces.of(&self.id));
        let mut known = shared.known.lock().await;
        let mut includes = known.latest().map_or_else(BTreeMap::new, |latest| latest.publication.includes.clone());
        includes.insert(me, self.token);
        let publication = Publication { token: self.token, includes };
        let request = WorkspaceSyncPushReq {
            workspace_id: Some(self.id.clone()),
            manifest: manifest.clone(),
            publication: Some(publication.clone()),
        };
        let request = minicbor::to_vec(&request)
            .map_err(|e| FabricError::InvalidState(format!("encode WorkspaceSyncPush: {e}")))?;
        known.add(PublishedWorkspace { publication, manifest: manifest.clone() });
        Ok(request)
    }

    /// Renew the lease if it is due. Returns whether this host still has it.
    pub(crate) async fn keep(&mut self) -> bool {
        let age_ms = BootTime::now().saturating_sub_ms(self.asked_at);
        age_ms < RENEW_AFTER_MS || self.renew().await.is_ok() || age_ms < DEFAULT_VM_LEASE_TTL_MS
    }

    pub(crate) async fn give_back(self) {
        release_lease(&self.daemon.lease_asker(), &self.key, &self.authorities, self.token).await;
    }

    async fn renew(&mut self) -> FabricResult<Renewed> {
        let asker = self.daemon.lease_asker();
        let renewed = renew_lease(&asker, &self.key, &self.authorities, self.token, DEFAULT_VM_LEASE_TTL_MS, None, None)
            .await
            .map_err(|_| FabricError::Denied(format!("no majority lets this host publish the workspace '{}'", self.id)))?;
        self.asked_at = renewed.asked_at;
        Ok(renewed)
    }

    /// Move the lease to the authorities that the members of the fabric call for, as far as those answer.
    async fn move_on(&mut self) -> FabricResult<()> {
        let mut renewed = if self.authorities.next.is_some() {
            self.renew().await?
        } else {
            Renewed { asked_at: self.asked_at, may_finish_move: false, highest: self.token }
        };
        while let Some(step) = self.daemon.next_step(&self.key, &self.authorities, self.token, &renewed).await? {
            (self.authorities, self.token) = (step, next_token(&self.key.name, renewed.highest)?);
            renewed = self.renew().await?;
        }
        let decided = Decided { authorities: self.authorities.clone(), token: self.token };
        self.daemon.vm_leases.learn(vec![(self.key.clone(), decided)]).await;
        Ok(())
    }
}

impl FabricDaemon {
    /// Take the lease of the workspace `id`, and what another host published since this one last did. Returns the lease, and whether there was such a state, after which the workspaces of this host are others than before.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities grants the lease, and those of taking the state.
    pub(crate) async fn delegate_workspace(&self, id: &str) -> FabricResult<(WorkspaceTurn, bool)> {
        let shared = self.workspaces.of(id);
        let turn = Arc::clone(&shared.turn).lock_owned().await;
        let nothing = FencingToken::new(0, 0);
        let latest = shared.known.lock().await.token().unwrap_or(nothing);
        let key = workspace_key(id);
        let (authorities, known) = match self.vm_leases.decided(&key) {
            Some(decided) => (decided.authorities, decided.token.max(latest)),
            None => (self.wanted_authorities(&key)?.into(), latest),
        };
        let taken = take_lease(&self.lease_asker(), &key, &authorities, known, DEFAULT_VM_LEASE_TTL_MS).await?;
        // Every host that publishes takes a token, so there is nothing in between two that follow each other.
        let may_be_behind = taken.token != next_token(&key.name, latest)?;
        let mut turn = WorkspaceTurn {
            daemon: self.clone(),
            id: id.to_owned(),
            key,
            authorities: taken.authorities,
            token: taken.token,
            asked_at: taken.asked_at,
            _turn: turn,
        };
        let ready = async {
            turn.move_on().await?;
            if may_be_behind { self.catch_up_workspace(id).await } else { Ok(false) }
        };
        match ready.await {
            Ok(was_behind) => Ok((turn, was_behind)),
            Err(e) => {
                turn.give_back().await;
                Err(e)
            }
        }
    }

    /// Publish the workspace of the microVM `vm_id_hex` as the state of the workspace `id`. It was packed as `manifest`, and is packed again if another host published in the meantime. Returns the lease, and the request that gives the state to a peer.
    ///
    /// # Errors
    ///
    /// Those of [`Self::delegate_workspace`] and of packing the workspace.
    #[cfg(unix)]
    pub(crate) async fn publish_workspace(
        &self,
        vm_id_hex: &str,
        id: &str,
        manifest: &WorkspaceBundleManifest,
    ) -> FabricResult<(WorkspaceTurn, Vec<u8>)> {
        let (turn, was_behind) = self.delegate_workspace(id).await?;
        let published = async {
            if was_behind {
                turn.publish(&self.pack_local_workspace(vm_id_hex).await?).await
            } else {
                turn.publish(manifest).await
            }
        };
        match published.await {
            Ok(request) => Ok((turn, request)),
            Err(e) => {
                turn.give_back().await;
                Err(e)
            }
        }
    }

    /// Take the newest state of the workspace `id` that a peer has. Returns whether it is newer than that of this host.
    async fn catch_up_workspace(&self, id: &str) -> FabricResult<bool> {
        let op = PeerFrameOp::WorkspaceLatest;
        let request = minicbor::to_vec(id)
            .map_err(|e| FabricError::InvalidState(format!("encode WorkspaceLatest: {e}")))?;
        let peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        let mut asked = JoinSet::new();
        for peer in peers.into_iter().filter(|peer| peer.check_understands(op).is_ok()) {
            let (daemon, request) = (self.clone(), request.clone());
            asked.spawn(async move { timeout(ANSWER_LIMIT, daemon.call_peer_entry(&peer, op, request)).await });
        }
        let mut newest: Option<PublishedWorkspace> = None;
        while let Some(answer) = asked.join_next().await {
            // One that does not answer gets the state of this host later, or has it already.
            let Ok(Ok(Ok(answer))) = answer else { continue };
            let found: Option<PublishedWorkspace> = minicbor::decode(&answer.payload)
                .map_err(|e| FabricError::InvalidState(format!("decode PublishedWorkspace: {e}")))?;
            if let Some(found) = found.filter(|found| newest.as_ref().is_none_or(|newest| newest.publication.token < found.publication.token)) {
                newest = Some(found);
            }
        }
        match newest {
            Some(published) => Ok(self.accept_workspace(id, published).await?.is_some()),
            None => Ok(false),
        }
    }

    /// The newest state of the workspace `id` that this host published or took.
    pub(crate) async fn latest_workspace(&self, id: &str) -> Option<PublishedWorkspace> {
        self.workspaces.of(id).known.lock().await.latest().cloned()
    }

    /// Take a state that another host published into every microVM here that shares the workspace `id`. Returns how many files had other contents, or `None` if this host has that state or a newer one.
    ///
    /// # Errors
    ///
    /// Those of fetching and writing the files. The state then still counts as new.
    pub(crate) async fn accept_workspace(&self, id: &str, published: PublishedWorkspace) -> FabricResult<Option<u64>> {
        let shared = self.workspaces.of(id);
        let mut known = shared.known.lock().await;
        if known.token() >= Some(published.publication.token) {
            return Ok(None);
        }
        // Then the changes of this host since the state in common are not in the new one, and it has to publish them again.
        let lacks_some = known.latest().is_some_and(|latest| !published.publication.has_all_of(&latest.publication));
        let common = known.common_with(&published.publication).map(|common| &common.manifest);
        let mut written = 0u64;
        for vm_id_hex in self.vms_sharing(Some(id)).await {
            let count = self.hydrate_workspace_since(&vm_id_hex, &published.manifest, common, lacks_some).await?;
            written = written.saturating_add(u64::from(count));
        }
        known.add(published);
        Ok(Some(written))
    }

    /// The microVMs of this host that share the workspace `id`, or all that have a workspace.
    pub(crate) async fn vms_sharing(&self, id: Option<&str>) -> Vec<String> {
        let vms = self.vms.lock().await;
        let shares = |workspace_id: Option<&str>| id.is_none() || workspace_id == id;
        vms.iter()
            .filter(|(_, vm)| vm.workspace_dir.is_some() && shares(vm.info.workspace_id.as_deref()))
            .map(|(vm_id_hex, _)| vm_id_hex.clone())
            .collect()
    }

    /// Take what a peer sent of its workspace. Returns how many files had other contents.
    ///
    /// # Errors
    ///
    /// `Denied` for a state without a token of a workspace that others published with one, because nothing says which is newer.
    pub(crate) async fn take_workspace_push(&self, request: WorkspaceSyncPushReq) -> FabricResult<u64> {
        let WorkspaceSyncPushReq { workspace_id, manifest, publication } = request;
        if let (Some(id), Some(publication)) = (&workspace_id, publication) {
            let written = self.accept_workspace(id, PublishedWorkspace { publication, manifest }).await?;
            // An older state has nothing for this host.
            return Ok(written.unwrap_or(0));
        }
        if let Some(id) = &workspace_id {
            if self.latest_workspace(id).await.is_some() {
                return Err(FabricError::Denied(format!("the workspace '{id}' takes no state without a token")));
            }
        }
        let mut written = 0u64;
        for vm_id_hex in self.vms_sharing(workspace_id.as_deref()).await {
            let count = self.hydrate_local_workspace(&vm_id_hex, &manifest).await?;
            written = written.saturating_add(u64::from(count));
        }
        Ok(written)
    }
}
