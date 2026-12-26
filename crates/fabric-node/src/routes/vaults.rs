//! The vaults of the routes that were put on this host, and a new sharing of each one that a revoked machine holds a share of (Architecture Section 6.6).
//!
//! The host that a route was put on is the keeper of its vault: it records who holds a share, and only it starts a new sharing. It knew the secret when the route was put on it, so when the keeper itself is stolen, no new sharing helps, and the secret has to be replaced at the server and the route put again on another host.
//!
//! A new sharing takes these steps, each of which the keeper asks one host for with a [`ReshareStep`]. It starts again from the first one, with a new epoch, when it is not finished.
//!
//! 1. `threshold` holders deal, and the keeper records what they commit to.
//! 2. Each of them sends every recipient its sub-share, encrypted to that recipient. It does this only for the keeper, and only to hosts that hold a share already.
//! 3. The recipients combine the sub-shares, store the new share next to the old one and state that.
//! 4. The keeper puts the new sharing in force and tells every host of the route, which deletes its shares of the earlier ones.
//! 5. The holders state that they have none of those, until too few can be left to open the secret.

use std::collections::BTreeMap;
use std::time::Duration;

use fabric_control::ControlQuorum;
use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_control::vault::{VaultRegistry, VaultReshare, VaultReshareChange, VaultStatement, VaultSubShare};
use fabric_schema::cose::CoseSign1Envelope;

use super::*;

/// The file of [`KeptVaults`] in the directory of the routes.
const VAULTS_FILE: &str = "vaults";

/// Pause before what could not be finished, such as for a host that was not reached, is tried again.
const RETRY: Duration = Duration::from_secs(15);

/// How the secret of a route is shared, as its keeper records it.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct VaultState {
    #[n(0)]
    pub key: RouteKey,
    /// 1 for the first sharing, and greater after each new one.
    #[n(1)]
    pub epoch: u64,
    /// How many holders open the secret together.
    #[n(2)]
    pub threshold: u16,
    /// Hosts that a share was meant for.
    #[n(3)]
    pub holders: BTreeSet<HostId>,
    /// Those of `holders` that have not stated that they have it.
    #[n(4)]
    pub without_share: BTreeSet<HostId>,
    /// What stands in the way of a new sharing, or of the end of the old one.
    #[n(5)]
    pub problem: Option<String>,
}

/// A route whose vault this host keeps.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct KeptRoute {
    /// The sharing in force.
    #[n(0)]
    sharing: VaultSharing,
    #[n(1)]
    holders: BTreeSet<HostId>,
    #[n(2)]
    servers: BTreeSet<HostId>,
    /// Hosts of the route that know the sharing in force.
    #[n(3)]
    told: BTreeSet<HostId>,
}

impl KeptRoute {
    /// The hosts that have the route, without those of `revoked`.
    fn hosts(&self, revoked: &BTreeSet<HostId>) -> BTreeSet<HostId> {
        self.holders.union(&self.servers).filter(|host| !revoked.contains(host)).copied().collect()
    }
}

/// The vaults of all routes that were put on this host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct KeptVaults {
    #[n(0)]
    registry: VaultRegistry,
    #[n(1)]
    routes: BTreeMap<RouteKey, KeptRoute>,
}

/// What the keeper of a vault asks a host of the route for. None of it is secret.
#[derive(Debug, Encode, Decode)]
pub(crate) enum ReshareStep {
    /// Whether the host has the route. Answered with nothing.
    #[n(0)]
    Ready {
        #[n(0)]
        key: RouteKey,
        #[n(1)]
        vault_id: VaultId,
    },
    /// Deal the share out. Answered with the statement for the keeper to record.
    #[n(1)]
    Deal {
        #[n(0)]
        key: RouteKey,
        #[n(1)]
        reshare: VaultReshare,
    },
    /// Send the sub-shares of the last dealing. Answered with nothing.
    #[n(2)]
    Deliver {
        #[n(0)]
        key: RouteKey,
        #[n(1)]
        vault_id: VaultId,
        #[n(2)]
        epoch: u64,
    },
    /// Combine the sub-shares that came, and store the new share. Answered with a receipt.
    #[n(3)]
    Combine {
        #[n(0)]
        key: RouteKey,
        #[n(1)]
        reshare: VaultReshare,
    },
    /// The sharing that is in force now. The host deletes its shares of the earlier ones. Answered with nothing.
    #[n(4)]
    Commit {
        #[n(0)]
        key: RouteKey,
        #[n(1)]
        sharing: VaultSharing,
        #[n(2)]
        holders: BTreeSet<HostId>,
    },
    /// Delete the share of a sharing that is not in force, if there is one. Answered with the statement that it is gone.
    #[n(5)]
    Purge {
        #[n(0)]
        key: RouteKey,
        #[n(1)]
        vault_id: VaultId,
        #[n(2)]
        epoch: u64,
    },
}

impl ReshareStep {
    /// The route that the step is about, and its vault.
    fn subject(&self) -> (&RouteKey, VaultId) {
        match self {
            Self::Ready { key, vault_id }
            | Self::Deliver { key, vault_id, .. }
            | Self::Purge { key, vault_id, .. } => (key, *vault_id),
            Self::Deal { key, reshare } | Self::Combine { key, reshare } => (key, reshare.vault_id()),
            Self::Commit { key, sharing, .. } => (key, sharing.vault_id),
        }
    }
}

/// The part of the route store that shares secrets anew.
pub(super) struct Resharing {
    kept: Mutex<KeptVaults>,
    /// Why the last attempt for a route is not finished.
    problems: Mutex<BTreeMap<RouteKey, String>>,
    /// The sub-shares of the last dealing of this host for each route, until they are sent.
    dealt: Mutex<BTreeMap<RouteKey, Vec<VaultSubShare>>>,
    /// Sub-shares that came for this host, until they are combined.
    received: Mutex<Vec<VaultSubShare>>,
    /// Ends the pause of the watch.
    due: tokio::sync::Notify,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Resharing {
    /// Read what the directory `dir` of the routes has.
    pub(super) fn open(dir: &Path) -> FabricResult<Self> {
        let kept = match fs::read(dir.join(VAULTS_FILE)) {
            Ok(bytes) => decode(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => KeptVaults::default(),
            Err(e) => return Err(FabricError::Transport(format!("read the vaults: {e}"))),
        };
        Ok(Self {
            kept: Mutex::new(kept),
            problems: Mutex::default(),
            dealt: Mutex::default(),
            received: Mutex::default(),
            due: tokio::sync::Notify::new(),
        })
    }

    /// Keep a sub-share for this host in the place of an earlier one of the same dealer.
    pub(super) fn receive(&self, sub_share: VaultSubShare) {
        let mut received = locked(&self.received);
        received.retain(|other| {
            (other.vault_id(), other.dealer()) != (sub_share.vault_id(), sub_share.dealer())
        });
        received.push(sub_share);
    }
}

impl RouteStore {
    /// Change the record of the vaults that this host keeps, and store it. Nothing changes when `change` fails or the record cannot be stored.
    fn change_vaults<T>(&self, change: impl FnOnce(&mut KeptVaults) -> FabricResult<T>) -> FabricResult<T> {
        let mut kept = locked(&self.resharing.kept);
        let mut changed = kept.clone();
        let result = change(&mut changed)?;
        if changed != *kept {
            write_state_file(&self.dir, VAULTS_FILE, &encode(&changed)?)?;
            *kept = changed;
        }
        Ok(result)
    }

    /// Become the keeper of the vault of a route that was put on this host. Every host of the route has it already.
    ///
    /// The vault is recorded under `owners`, those of before its shares were given out, so a holder that is revoked since then is noticed. If one has no owner, [`FabricDaemon::settle_vaults`] says so and records the vault once it has.
    pub(super) fn keep_vault(
        &self,
        control: &ControlQuorum,
        owners: &MachineOwnershipRegistry,
        record: &RouteRecord,
    ) -> FabricResult<()> {
        let key = record.route.key();
        self.forget_vault(control, &key)?;
        if let Some(secret) = &record.secret {
            let route = KeptRoute {
                sharing: secret.sharing.clone(),
                holders: secret.holders.clone(),
                servers: record.route.servers(),
                told: record.hosts(),
            };
            self.change_vaults(|vaults| {
                let (sharing, holders) = (route.sharing.clone(), route.holders.clone());
                let _ = control.register_vault(&mut vaults.registry, owners, sharing, holders);
                vaults.routes.insert(key, route);
                Ok(())
            })?;
            self.resharing.due.notify_one();
        }
        Ok(())
    }

    /// Stop keeping the vault of the route `key`, which was removed or put on another host.
    pub(super) fn forget_vault(&self, control: &ControlQuorum, key: &RouteKey) -> FabricResult<()> {
        locked(&self.resharing.problems).remove(key);
        self.change_vaults(|vaults| {
            let Some(route) = vaults.routes.remove(key) else { return Ok(()) };
            match control.remove_vault(&mut vaults.registry, route.sharing.vault_id) {
                // One that was never recorded, because a holder has no owner.
                Err(FabricError::NotFound(_)) => Ok(()),
                outcome => outcome,
            }
        })
    }

    /// Look again at which vaults need a new sharing.
    pub(crate) fn recheck_vaults(&self) {
        self.resharing.due.notify_one();
    }

    /// How the secrets of the routes that were put on this host are shared.
    pub(crate) fn vault_states(&self) -> FabricResult<Vec<VaultState>> {
        let kept = locked(&self.resharing.kept);
        let problems = locked(&self.resharing.problems);
        let state = |(key, route): (&RouteKey, &KeptRoute)| {
            let threshold = u16::try_from(route.sharing.threshold())
                .map_err(|e| FabricError::InvalidState(format!("threshold of '{}': {e}", key.name)))?;
            Ok(VaultState {
                key: key.clone(),
                epoch: route.sharing.epoch,
                threshold,
                holders: route.holders.clone(),
                without_share: kept.registry.without_share(&route.sharing.vault_id),
                problem: problems.get(key).cloned(),
            })
        };
        kept.routes.iter().map(state).collect()
    }
}

/// What an attempt to bring a vault up to date still lacks.
struct Unfinished {
    reason: String,
    /// Whether trying again can help without a change of the owners or of the route.
    retry: bool,
}

impl Unfinished {
    fn later(reason: impl fmt::Display) -> Self {
        Self { reason: reason.to_string(), retry: true }
    }
}

impl FabricDaemon {
    /// Share the vaults that this host keeps anew after each revocation, and go on after a restart with what was not finished.
    pub(crate) fn spawn_vault_watch(&self) {
        let daemon = self.clone();
        tokio::spawn(async move {
            loop {
                let retry = daemon.settle_vaults().await.unwrap_or_else(|e| {
                    eprintln!("fabricd: the vaults of the routes: {e}");
                    true
                });
                tokio::select! {
                    () = daemon.shutdown_notify.notified() => break,
                    () = daemon.routes.resharing.due.notified() => {}
                    () = tokio::time::sleep(RETRY), if retry => {}
                }
            }
        });
    }

    /// Bring every vault that this host keeps up to date with the owners. Returns whether to try again later. What stands in the way is in [`RouteStore::vault_states`].
    pub(crate) async fn settle_vaults(&self) -> FabricResult<bool> {
        let _changing = self.routes.changing.lock().await;
        let owners = self.machine_owners.lock().await.clone();
        let mut problems = BTreeMap::new();
        let mut begun: BTreeMap<VaultId, FabricResult<VaultReshare>> = self.routes.change_vaults(|vaults| {
            for (key, route) in &vaults.routes {
                if vaults.registry.sharing(&route.sharing.vault_id).is_some() {
                    continue;
                }
                let (sharing, holders) = (route.sharing.clone(), route.holders.clone());
                if let Err(e) = self.control.register_vault(&mut vaults.registry, &owners, sharing, holders) {
                    let reason = format!("a holder that is revoked keeps its share: {e}");
                    problems.insert(key.clone(), Unfinished { reason, retry: false });
                }
            }
            Ok(self.control.reshare_after_revocation(&mut vaults.registry, &owners).into_iter().collect())
        })?;

        let kept = locked(&self.routes.resharing.kept).routes.clone();
        for (key, route) in kept {
            if problems.contains_key(&key) {
                continue;
            }
            let begun = begun.remove(&route.sharing.vault_id);
            if let Err(unfinished) = self.settle_vault(&key, route.sharing.vault_id, begun, &owners).await {
                problems.insert(key, unfinished);
            }
        }
        let retry = problems.values().any(|unfinished| unfinished.retry);
        let mut reported = locked(&self.routes.resharing.problems);
        for (key, Unfinished { reason, .. }) in &problems {
            if reported.get(key) != Some(reason) {
                eprintln!("fabricd: the vault of route '{}': {reason}", key.name);
            }
        }
        *reported = problems.into_iter().map(|(key, unfinished)| (key, unfinished.reason)).collect();
        Ok(retry)
    }

    async fn settle_vault(
        &self,
        key: &RouteKey,
        vault_id: VaultId,
        begun: Option<FabricResult<VaultReshare>>,
        owners: &MachineOwnershipRegistry,
    ) -> Result<(), Unfinished> {
        let reshare = match begun {
            Some(begun) => Some(begun.map_err(|e| Unfinished { reason: e.to_string(), retry: false })?),
            None if self.lacks_shares(key, vault_id).await => {
                let begun = self.routes.change_vaults(|vaults| {
                    self.control.begin_reshare(&mut vaults.registry, owners, vault_id, &VaultReshareChange::default())
                });
                Some(begun.map_err(Unfinished::later)?)
            }
            None => None,
        };
        let shared = match reshare {
            Some(reshare) => self.share_anew(key, reshare, owners).await.map_err(Unfinished::later),
            None => Ok(()),
        };
        // The sharing before this one may have an end that is still due.
        let ended = self.end_earlier_sharings(key, vault_id, owners).await;
        shared.and(ended)
    }

    /// Whether a new sharing is to start although the revocations need none: one was not finished, or holders that were not reached for the last one can be now.
    async fn lacks_shares(&self, key: &RouteKey, vault_id: VaultId) -> bool {
        let (under_way, without_share) = {
            let kept = locked(&self.routes.resharing.kept);
            (kept.registry.reshare(&vault_id).is_some(), kept.registry.without_share(&vault_id))
        };
        if under_way {
            return true;
        }
        for host in &without_share {
            let ready = ReshareStep::Ready { key: key.clone(), vault_id };
            if self.ask_reshare_step(*host, ready).await.is_err() {
                return false;
            }
        }
        !without_share.is_empty()
    }

    /// Carry out `reshare`, and put the sharing that it makes in force once enough recipients hold a share.
    async fn share_anew(
        &self,
        key: &RouteKey,
        reshare: VaultReshare,
        owners: &MachineOwnershipRegistry,
    ) -> FabricResult<()> {
        let (vault_id, epoch) = (reshare.vault_id(), reshare.epoch());
        let threshold = usize::from(reshare.threshold());
        let mut dealers = Vec::new();
        let mut failures = Vec::new();
        for dealer in reshare.dealers() {
            if dealers.len() == threshold {
                break;
            }
            let deal = ReshareStep::Deal { key: key.clone(), reshare: reshare.clone() };
            match self.ask_and_record(*dealer, deal, owners).await {
                Ok(()) => dealers.push(*dealer),
                Err(e) => failures.push(format!("{}: {e}", hex_encode(&dealer.0))),
            }
        }
        if dealers.len() < threshold {
            return Err(FabricError::InvalidState(format!(
                "{} of {threshold} holders have dealt; {failures:?}",
                dealers.len()
            )));
        }
        for dealer in dealers {
            let deliver = ReshareStep::Deliver { key: key.clone(), vault_id, epoch };
            self.ask_reshare_step(dealer, deliver).await?;
        }
        let reshare = locked(&self.routes.resharing.kept)
            .registry
            .reshare(&vault_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound("the route was removed".into()))?;
        for recipient in reshare.recipients() {
            let combine = ReshareStep::Combine { key: key.clone(), reshare: reshare.clone() };
            if let Err(e) = self.ask_and_record(*recipient, combine, owners).await {
                failures.push(format!("{}: {e}", hex_encode(&recipient.0)));
            }
        }
        self.routes.change_vaults(|vaults| {
            let sharing = self
                .control
                .finish_reshare(&mut vaults.registry, owners, vault_id)
                .map_err(|e| FabricError::InvalidState(format!("{e}; {failures:?}")))?;
            if let Some(route) = vaults.routes.get_mut(key) {
                route.sharing = sharing;
                route.holders = reshare.recipients().clone();
                route.told = BTreeSet::new();
            }
            Ok(())
        })
    }

    /// Tell the hosts of a route which sharing is in force, and have those that know it state that they have no share of the earlier ones.
    async fn end_earlier_sharings(
        &self,
        key: &RouteKey,
        vault_id: VaultId,
        owners: &MachineOwnershipRegistry,
    ) -> Result<(), Unfinished> {
        let revoked = owners.revoked_hosts().copied().collect();
        let Some(route) = locked(&self.routes.resharing.kept).routes.get(key).cloned() else {
            return Ok(());
        };
        let mut failures = Vec::new();
        for host in route.hosts(&revoked) {
            if let Err(e) = self.end_earlier_sharings_on(host, key, &route, owners).await {
                failures.push(format!("{}: {e}", hex_encode(&host.0)));
            }
        }
        if !failures.is_empty() {
            return Err(Unfinished::later(format!("earlier shares may still exist: {failures:?}")));
        }
        let without_share = locked(&self.routes.resharing.kept).registry.without_share(&vault_id);
        if without_share.is_empty() {
            return Ok(());
        }
        Err(Unfinished::later(format!("{} holders have no share yet", without_share.len())))
    }

    async fn end_earlier_sharings_on(
        &self,
        host: HostId,
        key: &RouteKey,
        route: &KeptRoute,
        owners: &MachineOwnershipRegistry,
    ) -> FabricResult<()> {
        if !route.told.contains(&host) {
            let (sharing, holders) = (route.sharing.clone(), route.holders.clone());
            self.ask_reshare_step(host, ReshareStep::Commit { key: key.clone(), sharing, holders }).await?;
            self.routes.change_vaults(|vaults| {
                if let Some(route) = vaults.routes.get_mut(key) {
                    route.told.insert(host);
                }
                Ok(())
            })?;
        }
        let due = locked(&self.routes.resharing.kept).registry.due_purges(&host);
        for (vault_id, epoch) in due {
            if vault_id == route.sharing.vault_id {
                let purge = ReshareStep::Purge { key: key.clone(), vault_id, epoch };
                self.ask_and_record(host, purge, owners).await?;
            }
        }
        Ok(())
    }

    /// Ask `host` for `step`, and record the statement that it answers with.
    async fn ask_and_record(
        &self,
        host: HostId,
        step: ReshareStep,
        owners: &MachineOwnershipRegistry,
    ) -> FabricResult<()> {
        let statement: CoseSign1Envelope = decode(&self.ask_reshare_step(host, step).await?)?;
        self.routes.change_vaults(|vaults| {
            self.control.record_vault_statement(&mut vaults.registry, owners, &statement)
        })
    }

    /// Have `host`, which may be this one, take `step`.
    async fn ask_reshare_step(&self, host: HostId, step: ReshareStep) -> FabricResult<Vec<u8>> {
        if host == self.identity.host_id {
            return self.take_reshare_step(host, step).await;
        }
        let peer = self
            .peers
            .lock()
            .await
            .get(&host)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("host {} is not joined", hex_encode(&host.0))))?;
        Ok(self.call_peer_entry(&peer, PeerFrameOp::VaultReshare, encode(&step)?).await?.payload)
    }

    /// Answer `VaultReshare` of the peer `from`.
    pub(crate) async fn answer_reshare_step(&self, from: HostId, payload: &[u8]) -> FabricResult<Vec<u8>> {
        self.take_reshare_step(from, decode(payload)?).await
    }

    /// Take a step that `keeper` asks this host for. Fails with `Denied` unless it keeps the vault of the route in the version that this host has.
    async fn take_reshare_step(&self, keeper: HostId, step: ReshareStep) -> FabricResult<Vec<u8>> {
        let denied = |reason: &str| Err(FabricError::Denied(format!("new sharing: {reason}")));
        let own = self.identity.host_id;
        let host_key = self.identity.signing_key();
        let (key, vault_id) = step.subject();
        let (mut stored, secret) = match self.routes.load(key)? {
            Some(stored) if stored.keeper == keeper => match stored.record.secret.clone() {
                Some(secret) if secret.sharing.vault_id == vault_id => (stored, secret),
                _ => return denied("the route has another vault"),
            },
            _ => return denied("the host does not keep the vault of this route"),
        };
        match step {
            ReshareStep::Ready { .. } => Ok(Vec::new()),
            ReshareStep::Deal { key, reshare } => {
                // Otherwise the keeper, which may be stolen and not revoked yet, could collect enough sub-shares to open the secret.
                if !reshare.recipients().is_subset(&secret.holders) {
                    return denied("a recipient holds no share yet");
                }
                if usize::from(reshare.threshold()) != secret.sharing.threshold() {
                    return denied("it has another threshold");
                }
                let Some(share) = stored.shares.iter().find(|share| share.epoch() == reshare.from_epoch()) else {
                    return denied("this host has no share to deal out");
                };
                let (statement, sub_shares) = share.deal(&reshare, &host_key)?;
                locked(&self.routes.resharing.dealt).insert(key, sub_shares);
                encode(&statement)
            }
            ReshareStep::Deliver { key, epoch, .. } => {
                let sub_shares = locked(&self.routes.resharing.dealt).remove(&key);
                let of_dealing = |sub_share: &VaultSubShare| (sub_share.vault_id(), sub_share.epoch()) == (vault_id, epoch);
                let Some(sub_shares) = sub_shares.filter(|all| all.iter().all(of_dealing)) else {
                    return denied("this host has not dealt");
                };
                for sub_share in sub_shares {
                    self.deliver(&key, sub_share).await?;
                }
                Ok(Vec::new())
            }
            ReshareStep::Combine { reshare, .. } => {
                if let Some(share) = stored.shares.iter().find(|share| share.epoch() == reshare.epoch()) {
                    return encode(&share.receipt(&host_key)?);
                }
                let share = reshare.receive(own, &locked(&self.routes.resharing.received))?;
                let receipt = share.receipt(&host_key)?;
                stored.shares.push(share);
                self.routes.write(&stored)?;
                locked(&self.routes.resharing.received).retain(|sub_share| sub_share.vault_id() != vault_id);
                encode(&receipt)
            }
            ReshareStep::Commit { sharing, holders, .. } => {
                if sharing.commitments.first() != secret.sharing.commitments.first() {
                    return denied("it is of another secret");
                }
                if sharing.epoch < secret.sharing.epoch {
                    return denied("a later one is in force");
                }
                // The keeper does not ask every host for a purge, because it needs no more statements once too few shares are left to open the secret.
                stored.shares.retain(|share| share.epoch() >= sharing.epoch);
                stored.record.secret = Some(StoredSecret { sharing, holders, ..secret });
                self.routes.write(&stored)?;
                Ok(Vec::new())
            }
            ReshareStep::Purge { epoch, .. } => {
                if epoch == secret.sharing.epoch {
                    return denied("the sharing is in force");
                }
                let (gone, left) = stored.shares.into_iter().partition(|share| share.epoch() == epoch);
                stored.shares = left;
                self.routes.write(&stored)?;
                // Overwritten in memory before the host states that it has none.
                drop::<Vec<VaultShare>>(gone);
                encode(&VaultStatement::purged(vault_id, epoch, &host_key)?)
            }
        }
    }

    /// Give a recipient, which may be this host, its sub-share of a dealing of this host.
    ///
    /// One that is not reached gets none, and the keeper learns that from the recipient.
    async fn deliver(&self, key: &RouteKey, sub_share: VaultSubShare) -> FabricResult<()> {
        let recipient = sub_share.recipient();
        if recipient == self.identity.host_id {
            self.routes.resharing.receive(sub_share);
            return Ok(());
        }
        let Some(peer) = self.peers.lock().await.get(&recipient).cloned() else {
            return Ok(());
        };
        let change = VaultChange::SubShare { key: key.clone(), sub_share };
        if let Err(e) = self.change_route_of(&peer, &change).await {
            eprintln!("fabricd: a new share of route '{}' did not reach {}: {e}", key.name, peer.meta.node_name);
        }
        Ok(())
    }

    /// Keep a sub-share that the peer `from` dealt for this host. Fails with `Denied` unless it holds a share of the route.
    pub(super) fn take_sub_share(&self, from: HostId, key: &RouteKey, sub_share: VaultSubShare) -> FabricResult<()> {
        let secret = self.routes.load(key)?.and_then(|stored| stored.record.secret);
        let expected = secret.is_some_and(|secret| {
            secret.sharing.vault_id == sub_share.vault_id() && secret.holders.contains(&from)
        });
        if !expected || (sub_share.dealer(), sub_share.recipient()) != (from, self.identity.host_id) {
            return Err(FabricError::Denied("a sub-share that this host does not expect".into()));
        }
        self.routes.resharing.receive(sub_share);
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests;
