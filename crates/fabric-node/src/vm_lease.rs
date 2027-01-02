//! The lease without which no persistent microVM runs on a host.
//!
//! A host takes the lease from a majority of its authorities before it reads the disk of the microVM, and renews it for as long as anything of the microVM runs. Without a majority it stops the processors before any authority would let another host take over, so a split of the network never has the microVM run on both sides.
//!
//! A holder renews with the token that it has, and never asks for a higher one by itself: another host could have had the microVM in between, and what is left of it here would be old.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{FencingToken, TargetKind};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::time::{sleep, timeout};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, write_state_file};
use crate::failover::DEFAULT_VM_LEASE_TTL_MS;
use crate::lease_grant::{
    AUTHORITIES, AskAuthority, Authorities, GrantLedger, LeaseAsk, LeaseKey, LeaseVote, Renewed, Verdict, authorities_of, read_lease, release_lease, renew_lease, take_lease,
};

/// The file in the state directory that has who decides on each lease, and which of them this host has.
const KNOWN_FILE: &str = "vm-leases";

/// How long an authority has to answer.
const ASK_LIMIT: Duration = Duration::from_secs(2);

/// The time between two renewals. Two of them can fail before the lease is lost.
const RENEWAL_INTERVAL: Duration = Duration::from_secs(2);

/// The time between two looks at which leases have run out.
const WATCH_INTERVAL: Duration = Duration::from_millis(250);

/// How long before the lease runs out its holder begins to stop the microVM.
const STOP_BEFORE_MS: u64 = 2_000;

/// How long the processors have to stop before the microVM ends instead. The rest of [`STOP_BEFORE_MS`] is for that.
const PAUSE_LIMIT: Duration = Duration::from_millis(750);

/// How often a source asks for the lease of a microVM whose move failed, before the microVM waits for the next renewal.
const RETURN_ROUNDS: u32 = 3;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn vm_key(vm_name: &str) -> LeaseKey {
    LeaseKey { kind: TargetKind::ComputeSession, name: vm_name.to_owned() }
}

pub(crate) fn next_token(name: &str, token: FencingToken) -> FabricResult<FencingToken> {
    token.next_seq().map_err(|e| FabricError::InvalidState(format!("the token of the lease '{name}': {e}")))
}

/// Who decides on a lease, as hosts tell each other.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct Decided {
    #[n(0)]
    pub(crate) authorities: Authorities,
    #[n(1)]
    pub(crate) token: FencingToken,
}

/// What a host remembers of a lease over a restart.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct Known {
    #[n(0)]
    authorities: Authorities,
    /// The highest token that this host heard of the lease with.
    #[n(1)]
    token: FencingToken,
    /// This host has neither given the lease back nor let another host take it.
    #[n(2)]
    is_held: bool,
}

impl Known {
    fn decided(&self) -> Decided {
        Decided { authorities: self.authorities.clone(), token: self.token }
    }
}

/// A lease that this host has or had until it ran out.
#[derive(Debug, Clone)]
struct Held {
    token: FencingToken,
    authorities: Authorities,
    /// When this host asked for the newest renewal that a majority granted. `None` until there is one with this token.
    granted_at: Option<BootTime>,
    /// Another host may take the lease, because the microVM moves there.
    is_leaving: bool,
    /// The microVM is to run again when the lease is back.
    is_stopped: bool,
    /// The host that keeps the disk of the microVM warm.
    standby: Option<HostId>,
}

impl Held {
    fn is_valid(&self, now: BootTime) -> bool {
        let Some(granted_at) = self.granted_at else { return false };
        // Two hosts never take a lease from each other, so it does not run out.
        let lasts = self.authorities.current.len() < AUTHORITIES
            || now.saturating_sub_ms(granted_at) < DEFAULT_VM_LEASE_TTL_MS - STOP_BEFORE_MS;
        lasts && !self.is_leaving
    }
}

/// While one of these exists for a microVM, its lease is renewed although the microVM is not in the table of this host.
pub(crate) struct Busy {
    leases: Arc<VmLeases>,
    vm_name: String,
}

impl Drop for Busy {
    fn drop(&mut self) {
        let mut busy = lock(&self.leases.busy);
        if let Some(count) = busy.get_mut(&self.vm_name) {
            *count -= 1;
            if *count == 0 {
                busy.remove(&self.vm_name);
            }
        }
    }
}

pub(crate) struct VmLeases {
    state_dir: PathBuf,
    /// What this host granted as an authority.
    ledger: Mutex<GrantLedger>,
    /// Held while the ledger is written.
    ledger_file: tokio::sync::Mutex<()>,
    known: Mutex<BTreeMap<LeaseKey, Known>>,
    /// Held while `known` is written.
    known_file: tokio::sync::Mutex<()>,
    held: Mutex<BTreeMap<String, Held>>,
    busy: Mutex<BTreeMap<String, usize>>,
    /// Held while this host takes a lease or gives one back.
    changing: tokio::sync::Mutex<()>,
    /// A persistent microVM of this host does not run for want of its lease.
    waits: AtomicBool,
}

impl VmLeases {
    /// # Errors
    ///
    /// When there is a file in `state_dir` that cannot be read.
    pub(crate) fn load(state_dir: &Path, now: BootTime) -> FabricResult<Self> {
        let known = match std::fs::read(state_dir.join(KNOWN_FILE)) {
            Ok(bytes) => {
                minicbor::decode(&bytes).map_err(|e| FabricError::InvalidState(format!("decode {KNOWN_FILE}: {e}")))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(FabricError::Transport(format!("read {KNOWN_FILE}: {e}"))),
        };
        Ok(Self {
            state_dir: state_dir.to_owned(),
            ledger: Mutex::new(GrantLedger::load(state_dir, now)?),
            ledger_file: tokio::sync::Mutex::default(),
            known: Mutex::new(known),
            known_file: tokio::sync::Mutex::default(),
            held: Mutex::default(),
            busy: Mutex::default(),
            changing: tokio::sync::Mutex::default(),
            waits: AtomicBool::new(false),
        })
    }

    pub(crate) fn busy(self: &Arc<Self>, vm_name: &str) -> Busy {
        *lock(&self.busy).entry(vm_name.to_owned()).or_default() += 1;
        Busy { leases: Arc::clone(self), vm_name: vm_name.to_owned() }
    }

    fn is_busy(&self, vm_name: &str) -> bool {
        lock(&self.busy).contains_key(vm_name)
    }

    /// Who decides on the lease `key`, if this host knows.
    pub(crate) fn decided(&self, key: &LeaseKey) -> Option<Decided> {
        lock(&self.known).get(key).map(Known::decided)
    }

    /// Who decides on every lease that this host knows of.
    pub(crate) fn all_decided(&self) -> Vec<(LeaseKey, Decided)> {
        lock(&self.known).iter().map(|(key, known)| (key.clone(), known.decided())).collect()
    }

    /// Whether this host had the lease of `vm_name` and has lost it. A microVM without a lease is not lost.
    pub(crate) fn is_lost(&self, vm_name: &str) -> bool {
        lock(&self.held).get(vm_name).is_some_and(|held| !held.is_valid(BootTime::now()))
    }

    /// Whether nobody but this host has `vm_name` now. This is not so for a microVM without a lease, of which nobody can tell.
    pub(crate) fn has(&self, vm_name: &str) -> bool {
        lock(&self.held).get(vm_name).is_some_and(|held| held.is_valid(BootTime::now()))
    }

    /// # Errors
    ///
    /// `Denied` when this host has lost the lease of `vm_name`.
    pub(crate) fn check(&self, vm_name: &str) -> FabricResult<()> {
        if self.is_lost(vm_name) {
            return Err(FabricError::Denied(format!("no majority of the authorities says that this host has '{vm_name}'")));
        }
        Ok(())
    }

    /// [`Self::check`] for a microVM that is to run. One that is refused runs once the lease is back.
    pub(crate) fn check_start(&self, vm_name: &str) -> FabricResult<()> {
        let refused = self.check(vm_name);
        if refused.is_err() {
            self.change(vm_name, |held| held.is_stopped = true);
        }
        refused
    }

    /// The processors of `vm_name` were started.
    pub(crate) fn runs(&self, vm_name: &str) {
        self.change(vm_name, |held| held.is_stopped = false);
    }

    /// Have the next renewal of the lease of `vm_name` record `standby`.
    pub(crate) fn set_standby(&self, vm_name: &str, standby: Option<HostId>) {
        self.change(vm_name, |held| held.standby = standby);
    }

    fn change(&self, vm_name: &str, change: impl FnOnce(&mut Held)) {
        if let Some(held) = lock(&self.held).get_mut(vm_name) {
            change(held);
        }
    }

    fn held(&self, vm_name: &str) -> Option<Held> {
        lock(&self.held).get(vm_name).cloned()
    }

    /// Whether a microVM has waited for its lease since this was last asked.
    pub(crate) fn has_waited(&self) -> bool {
        self.waits.swap(false, Ordering::AcqRel)
    }

    pub(crate) fn waits(&self) -> bool {
        self.waits.load(Ordering::Acquire)
    }

    /// Remember who decides on leases that this host hears of. What was granted with a higher token is newer.
    pub(crate) async fn learn(&self, heard: Vec<(LeaseKey, Decided)>) {
        let mut is_new = false;
        {
            let mut known = lock(&self.known);
            for (key, Decided { authorities, token }) in heard {
                match known.get_mut(&key) {
                    Some(before) if before.token >= token || before.is_held => {}
                    Some(before) => {
                        is_new |= before.authorities != authorities;
                        (before.authorities, before.token) = (authorities, token);
                    }
                    None => {
                        known.insert(key, Known { authorities, token, is_held: false });
                        is_new = true;
                    }
                }
            }
        }
        if is_new {
            self.save_known_or_warn().await;
        }
    }

    async fn save_known(&self) -> FabricResult<()> {
        let _file = self.known_file.lock().await;
        let bytes = minicbor::to_vec(&*lock(&self.known))
            .map_err(|e| FabricError::InvalidState(format!("encode {KNOWN_FILE}: {e}")))?;
        let state_dir = self.state_dir.clone();
        tokio::task::spawn_blocking(move || write_state_file(&state_dir, KNOWN_FILE, &bytes))
            .await
            .map_err(|e| FabricError::Transport(format!("join the write of {KNOWN_FILE}: {e}")))?
    }

    async fn save_known_or_warn(&self) {
        if let Err(e) = self.save_known().await {
            eprintln!("fabricd: record the leases of this host: {e}");
        }
    }

    /// Record whether this host still has the lease of `vm_name`, which it has to know after a restart.
    async fn set_held(&self, vm_name: &str, is_held: bool) -> FabricResult<()> {
        let is_changed = match lock(&self.known).get_mut(&vm_key(vm_name)) {
            Some(known) if known.is_held != is_held => {
                known.is_held = is_held;
                true
            }
            _ => false,
        };
        if is_changed { self.save_known().await } else { Ok(()) }
    }

    /// Let the lease of a microVM that has stopped here run out, or, if `starts_again`, keep it for the next start on this host.
    pub(crate) async fn stop_renewing(&self, vm_name: &str, starts_again: bool) {
        let _changing = self.changing.lock().await;
        lock(&self.held).remove(vm_name);
        if !starts_again {
            if let Err(e) = self.set_held(vm_name, false).await {
                eprintln!("fabricd: record that '{vm_name}' has left this host: {e}");
            }
        }
    }

    async fn save_grants(&self) -> FabricResult<()> {
        let _file = self.ledger_file.lock().await;
        let (revision, bytes) = {
            let ledger = lock(&self.ledger);
            if !ledger.has_unsaved() {
                return Ok(());
            }
            ledger.snapshot()?
        };
        let state_dir = self.state_dir.clone();
        tokio::task::spawn_blocking(move || GrantLedger::write(&state_dir, &bytes))
            .await
            .map_err(|e| FabricError::Transport(format!("join the write of the grants: {e}")))??;
        lock(&self.ledger).saved(revision);
        Ok(())
    }
}

/// Asks the authorities as the host of a daemon.
struct AsHost(FabricDaemon);

#[async_trait]
impl AskAuthority for AsHost {
    async fn ask(&self, authority: HostId, ask: LeaseAsk) -> FabricResult<LeaseVote> {
        let Self(daemon) = self;
        let me = daemon.identity.host_id;
        if authority == me {
            return daemon.vote_on_lease(me, &ask).await;
        }
        let peer = daemon.peers.lock().await.get(&authority).cloned();
        let peer = peer.ok_or_else(|| FabricError::NotFound("an authority is not connected".into()))?;
        let payload = minicbor::to_vec(&ask).map_err(|e| FabricError::InvalidState(format!("encode LeaseAsk: {e}")))?;
        let answer = timeout(ASK_LIMIT, daemon.call_peer_entry(&peer, PeerFrameOp::LeaseAsk, payload))
            .await
            .map_err(|_| FabricError::Transport(format!("{} did not answer in time", peer.meta.node_name)))??;
        minicbor::decode(&answer.payload).map_err(|e| FabricError::InvalidState(format!("decode LeaseVote: {e}")))
    }
}

impl FabricDaemon {
    /// Vote, as an authority, on what `sender` asks. The answer leaves only once the decision is on the disk.
    ///
    /// # Errors
    ///
    /// Those of recording the decision.
    pub(crate) async fn vote_on_lease(&self, sender: HostId, ask: &LeaseAsk) -> FabricResult<LeaseVote> {
        let known = match ask {
            LeaseAsk::Take { key, .. } => self.vm_leases.decided(key),
            LeaseAsk::Release { .. } | LeaseAsk::Read { .. } => None,
        };
        let vote = {
            let mut ledger = lock(&self.vm_leases.ledger);
            // This host goes on to decide on a lease that it has on record, so that a microVM keeps running when one of its authorities turns out to be of another fabric. It begins with none, because it may have a lease of that name itself.
            if self.authorized_peers.is_foreign(&sender) && ledger.recorded(ask.key()).is_none() {
                return Ok(LeaseVote { verdict: Verdict::OtherAuthorities, recorded: None });
            }
            if ledger.contradicts(ask, known.as_ref().map(|known| &known.authorities)) {
                return Ok(LeaseVote { verdict: Verdict::OtherAuthorities, recorded: None });
            }
            ledger.vote(self.identity.host_id, sender, ask, BootTime::now())
        };
        self.vm_leases.save_grants().await?;
        if let (LeaseAsk::Take { key, .. }, Verdict::Granted) = (ask, vote.verdict) {
            lock(&self.vm_leases.ledger).answered(key, BootTime::now());
        }
        Ok(vote)
    }

    /// Whether the address of `vm_name` may go to `host`: that one has the lease of the microVM, or nobody has it, as with a microVM that is not persistent.
    pub(crate) async fn is_home_of(&self, vm_name: &str, host: HostId) -> bool {
        let key = vm_key(vm_name);
        let Some(decided) = self.vm_leases.decided(&key) else { return true };
        match read_lease(&self.lease_asker(), &key, &decided.authorities).await {
            Ok(lease) => lease.is_none_or(|lease| lease.holder == host),
            // The host claims the address again with its next gossip.
            Err(_) => false,
        }
    }

    pub(crate) fn lease_asker(&self) -> Arc<dyn AskAuthority> {
        Arc::new(AsHost(self.clone()))
    }

    async fn vm_named(&self, vm_name: &str) -> Option<(String, [u8; 16])> {
        let vms = self.vms.lock().await;
        vms.iter().find(|(_, vm)| vm.info.vm_name.as_deref() == Some(vm_name)).map(|(id, vm)| (id.clone(), vm.vm_id))
    }

    /// Take the lease of the persistent microVM `vm_name`, unless this host has it. Unless the microVM is in the table of this host by the time that what this returns is dropped, the lease is given back.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities grants it, and those of recording it.
    pub(crate) async fn take_vm_lease(&self, vm_name: &str) -> FabricResult<Busy> {
        let leases = &self.vm_leases;
        let busy = leases.busy(vm_name);
        let _changing = leases.changing.lock().await;
        if leases.held(vm_name).is_some_and(|held| held.is_valid(BootTime::now())) {
            return Ok(busy);
        }
        let key = vm_key(vm_name);
        let known = lock(&leases.known).get(&key).cloned();
        // Nobody can have taken it from this host, and the other authority may be off.
        if let Some(Known { authorities, token, .. }) =
            known.filter(|known| known.is_held && known.authorities.current.len() < AUTHORITIES)
        {
            let granted_at = Some(BootTime::now());
            let held = Held { token, authorities, granted_at, is_leaving: false, is_stopped: false, standby: None };
            lock(&leases.held).insert(vm_name.to_owned(), held);
            return Ok(busy);
        }
        let (authorities, token) = self.authorities_for(&key)?;
        let asker = self.lease_asker();
        let taken = take_lease(&asker, &key, &authorities, token, DEFAULT_VM_LEASE_TTL_MS).await;
        let taken = taken.inspect_err(|_| leases.waits.store(true, Ordering::Release))?;
        let known = Known { authorities: taken.authorities.clone(), token: taken.token, is_held: true };
        lock(&leases.known).insert(key.clone(), known);
        if let Err(e) = leases.save_known().await {
            release_lease(&asker, &key, &taken.authorities, taken.token).await;
            return Err(e);
        }
        let held = Held {
            token: taken.token,
            authorities: taken.authorities,
            granted_at: Some(taken.asked_at),
            is_leaving: false,
            is_stopped: false,
            standby: None,
        };
        lock(&leases.held).insert(vm_name.to_owned(), held);
        Ok(busy)
    }

    /// Give the lease of `vm_name` back, of which nothing runs here any more.
    pub(crate) async fn give_up_vm_lease(&self, vm_name: &str) {
        let _changing = self.vm_leases.changing.lock().await;
        self.release_vm_lease(vm_name).await;
    }

    /// Let go of the lease of the session `vm_name`, which has just gone dormant, so that whoever wakes it gets the lease at once. One of two hosts keeps it, because it could not wake the session while the other is off.
    pub(crate) async fn rest_vm_lease(&self, vm_name: &str) {
        if self.vm_leases.decided(&vm_key(vm_name)).is_some_and(|decided| decided.authorities.current.len() < AUTHORITIES) {
            self.vm_leases.stop_renewing(vm_name, true).await;
        } else {
            self.give_up_vm_lease(vm_name).await;
        }
    }

    /// The caller holds `changing`.
    async fn release_vm_lease(&self, vm_name: &str) {
        let held = lock(&self.vm_leases.held).remove(vm_name).map(|held| (held.authorities, held.token));
        let kept = || {
            let known = lock(&self.vm_leases.known);
            known.get(&vm_key(vm_name)).filter(|known| known.is_held).map(|known| (known.authorities.clone(), known.token))
        };
        let Some((authorities, token)) = held.or_else(kept) else { return };
        // Before anybody else can have it, so that this host does not count on it after a restart.
        if let Err(e) = self.vm_leases.set_held(vm_name, false).await {
            eprintln!("fabricd: the lease of '{vm_name}' runs out instead of being given back: {e}");
            return;
        }
        release_lease(&self.lease_asker(), &vm_key(vm_name), &authorities, token).await;
    }

    /// Let `target` take the lease of `vm_name`, whose processors stand still until the microVM runs there or [`Self::regain_vm_lease`] returns. Nothing happens for a microVM without a lease.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities agrees. The caller then regains the lease too, because some of them may have.
    pub(crate) async fn pass_vm_lease_on(&self, vm_name: &str, target: HostId) -> FabricResult<()> {
        let leases = &self.vm_leases;
        let _changing = leases.changing.lock().await;
        let Some(held) = leases.held(vm_name) else { return Ok(()) };
        leases.check(vm_name)?;
        // A renewal that is still on its way has the token before this one, so it cannot withdraw the offer.
        let token = next_token(vm_name, held.token)?;
        leases.set_held(vm_name, false).await?;
        leases.change(vm_name, |held| (held.token, held.is_leaving) = (token, true));
        let (asker, key) = (self.lease_asker(), vm_key(vm_name));
        renew_lease(&asker, &key, &held.authorities, token, DEFAULT_VM_LEASE_TTL_MS, Some(target), held.standby)
            .await
            .map(drop)
            .map_err(|_| FabricError::Denied(format!("no majority of the authorities lets '{vm_name}' move")))
    }

    /// Have the lease of `vm_name` again after its move failed. Returns whether the microVM may run on here.
    ///
    /// If not, the answer of the target may have been lost while the microVM runs there, so what is left of it here has to stand still. It runs again or ends as soon as a majority of the authorities says which of the two it is.
    pub(crate) async fn regain_vm_lease(&self, vm_name: &str) -> bool {
        let leases = &self.vm_leases;
        let _changing = leases.changing.lock().await;
        let Some(held) = leases.held(vm_name) else { return true };
        if !held.is_leaving {
            return held.is_valid(BootTime::now());
        }
        let Ok(token) = next_token(vm_name, held.token) else { return false };
        // Above the token that the target was let in with, so that no authority acts on that request later.
        leases.change(vm_name, |held| {
            (held.token, held.granted_at, held.is_leaving, held.is_stopped) = (token, None, false, true);
        });
        for round in 0..RETURN_ROUNDS {
            if round > 0 {
                sleep(WATCH_INTERVAL).await;
            }
            self.renew_vm_lease(vm_name).await;
            if leases.check(vm_name).is_ok() {
                return true;
            }
        }
        false
    }

    /// Let `source` have the lease of `vm_name` back, which this host took and never ran the microVM with. Nothing happens if it runs here.
    pub(crate) async fn hand_vm_lease_back(&self, vm_name: &str, source: HostId) {
        let leases = &self.vm_leases;
        let _changing = leases.changing.lock().await;
        if self.vm_named(vm_name).await.is_some() {
            return;
        }
        let Some(held) = lock(&leases.held).remove(vm_name) else { return };
        if let Err(e) = leases.set_held(vm_name, false).await {
            eprintln!("fabricd: the lease of '{vm_name}' runs out instead of going back: {e}");
            return;
        }
        let Ok(token) = next_token(vm_name, held.token) else { return };
        let (asker, key) = (self.lease_asker(), vm_key(vm_name));
        if renew_lease(&asker, &key, &held.authorities, token, DEFAULT_VM_LEASE_TTL_MS, Some(source), None).await.is_err() {
            eprintln!("fabricd: no majority of the authorities lets '{vm_name}' go back to its source");
        }
    }

    /// Have the lease of `vm_name` again if it ran out while this host slept, asking every `again` for no longer than `limit`.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities renews it by then.
    #[cfg(unix)]
    pub(crate) async fn confirm_vm_lease(&self, vm_name: &str, limit: Duration, again: Duration) -> FabricResult<()> {
        let renewed = async {
            while self.vm_leases.is_lost(vm_name) {
                self.renew_vm_lease(vm_name).await;
                if self.vm_leases.is_lost(vm_name) {
                    sleep(again).await;
                }
            }
        };
        // What comes out of the limit is what the lease says.
        let _ = timeout(limit, renewed).await;
        self.vm_leases.check(vm_name)
    }

    /// Renew the lease of `vm_name` once. Returns whether another host has taken it, or had it since.
    async fn renew_vm_lease(&self, vm_name: &str) -> bool {
        let leases = &self.vm_leases;
        let Some(held) = leases.held(vm_name).filter(|held| !held.is_leaving) else { return false };
        // The voters of a session decide when the shadow takes over, and it must not wait for this lease to run out as well.
        let shadow = {
            let sessions = self.shadow_sessions.lock().await;
            sessions.get(vm_name).filter(|session| session.role == "active").and_then(|session| session.lease.as_ref()).map(|lease| lease.shadow_host)
        };
        let (asker, key) = (self.lease_asker(), vm_key(vm_name));
        let renewed = renew_lease(&asker, &key, &held.authorities, held.token, DEFAULT_VM_LEASE_TTL_MS, shadow, held.standby).await;
        match renewed {
            Ok(renewed) => {
                leases.change(vm_name, |now| {
                    if now.token == held.token && !now.is_leaving {
                        now.granted_at = now.granted_at.max(Some(renewed.asked_at));
                    }
                });
                if held.granted_at.is_none() {
                    self.record_vm_token(vm_name, held.token).await;
                } else if let Err(e) = self.move_vm_lease_on(vm_name, &held, &renewed).await {
                    eprintln!("fabricd: move the lease of '{vm_name}' to other authorities: {e}");
                }
                false
            }
            Err(refused) => {
                // Whoever took it never ran the microVM, and says so by letting this host have it back.
                let returned = refused.recorded.filter(|lease| lease.successor == Some(self.identity.host_id) && lease.token >= held.token);
                let above = returned.and_then(|lease| lease.token.next_seq().ok());
                if let (Some(above), None) = (above, held.granted_at) {
                    leases.change(vm_name, |now| {
                        if now.token == held.token {
                            now.token = above;
                        }
                    });
                    return false;
                }
                refused.is_lost
            }
        }
    }

    /// The next step of a move of the lease `key` to the authorities that the members of the fabric call for by now, if there is one to take. This host has the lease with `token` from `authorities`, which `renewed` it last.
    ///
    /// # Errors
    ///
    /// `InvalidState` when the key cannot be encoded.
    pub(crate) async fn next_step(
        &self,
        key: &LeaseKey,
        authorities: &Authorities,
        token: FencingToken,
        renewed: &Renewed,
    ) -> FabricResult<Option<Authorities>> {
        let Authorities { current, next, .. } = authorities;
        let wanted = self.wanted_authorities(key)?;
        if self.authorized_peers.members().is_empty() {
            // Nobody else in this fabric can take the lease, so it does not have to wait for hosts of others.
            let alone = Authorities::from(wanted).or_after(authorities);
            return Ok((alone != *authorities).then_some(alone));
        }
        // A lease that runs out does not go back to authorities that never let it.
        let stays = wanted.len() < AUTHORITIES || wanted == *current;
        Ok(match next {
            Some(_) if renewed.may_finish_move => authorities.finish_move(),
            // One of them has a higher token from a host that failed to take the lease, and grants no lower one.
            Some(next) if *next == wanted => (renewed.highest > token).then(|| authorities.clone()),
            // One of the next ones has left the fabric, and would never answer.
            Some(_) if stays => Some(authorities.cancel_move()),
            None if stays => None,
            _ => self.can_all_vote(&wanted).await.then(|| authorities.begin_move(wanted)),
        })
    }

    /// Take the next step of a move of the lease of `vm_name`. The renewal after this asks the authorities of that step.
    ///
    /// # Errors
    ///
    /// Those of recording the step, which is then not taken.
    async fn move_vm_lease_on(&self, vm_name: &str, held: &Held, renewed: &Renewed) -> FabricResult<()> {
        let (leases, key) = (&self.vm_leases, vm_key(vm_name));
        let authorities = self.next_step(&key, &held.authorities, held.token, renewed).await?;
        let Some(authorities) = authorities else { return Ok(()) };
        // Neither a move of the microVM nor another take is under way, and none begins before this is recorded.
        let Ok(_changing) = leases.changing.try_lock() else { return Ok(()) };
        let is_same = leases.held(vm_name).is_some_and(|now| now.token == held.token && !now.is_leaving);
        if !is_same {
            return Ok(());
        }
        let token = next_token(vm_name, renewed.highest)?;
        let before = lock(&leases.known).insert(key.clone(), Known { authorities: authorities.clone(), token, is_held: true });
        // Before any authority hears of it, because after a restart this host has to ask those that may have it alone by then.
        if let Err(e) = leases.save_known().await {
            if let Some(before) = before {
                lock(&leases.known).insert(key, before);
            }
            return Err(e);
        }
        // The last renewal had a majority of the next ones too when they get the lease alone, so it lasts from that.
        leases.change(vm_name, |now| (now.token, now.authorities, now.granted_at) = (token, authorities, Some(renewed.asked_at)));
        Ok(())
    }

    /// The authorities of `key` that the members of the fabric call for by now.
    pub(crate) fn wanted_authorities(&self, key: &LeaseKey) -> FabricResult<Vec<HostId>> {
        let mut members = self.authorized_peers.members();
        members.insert(self.identity.host_id);
        authorities_of(key, &members)
    }

    /// Whom to ask for the lease `key`, which this host does not have, and the highest token that it knows of.
    ///
    /// # Errors
    ///
    /// `InvalidState` when the key cannot be encoded.
    pub(crate) fn authorities_for(&self, key: &LeaseKey) -> FabricResult<(Authorities, FencingToken)> {
        let decided = self.vm_leases.decided(key);
        let wanted = Authorities::from(self.wanted_authorities(key)?);
        if self.authorized_peers.members().is_empty() {
            // Nobody else in this fabric can have the lease, so what hosts of other fabrics decided on under this name does not count, whether this host only heard of it or has it on record.
            let recorded = lock(&self.vm_leases.ledger).recorded(key).map(|lease| Decided { authorities: lease.authorities.clone(), token: lease.token });
            let known = decided.into_iter().chain(recorded);
            return Ok(known.fold((wanted, FencingToken::new(0, 0)), |(alone, token), known| {
                (alone.or_after(&known.authorities), token.max(known.token))
            }));
        }
        Ok(decided.map_or((wanted, FencingToken::new(0, 0)), |decided| (decided.authorities, decided.token)))
    }

    /// Whether each of `hosts` is connected and knows of leases.
    async fn can_all_vote(&self, hosts: &[HostId]) -> bool {
        let peers = self.peers.lock().await;
        hosts.iter().all(|host| {
            let understands = |peer: &PeerEntry| peer.check_understands(PeerFrameOp::LeaseAsk).is_ok();
            *host == self.identity.host_id || peers.get(host).is_some_and(understands)
        })
    }

    /// This host has the lease of `vm_name` again, with another token than before.
    async fn record_vm_token(&self, vm_name: &str, token: FencingToken) {
        if let Some(known) = lock(&self.vm_leases.known).get_mut(&vm_key(vm_name)) {
            (known.token, known.is_held) = (token, true);
        }
        self.vm_leases.save_known_or_warn().await;
    }

    /// Renew the leases of the microVMs of this host, and stop and start their processors as the leases say, until the daemon shuts down.
    pub(crate) fn spawn_vm_lease_keeper(&self) {
        let daemon = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = daemon.shutdown_notify.notified() => break,
                    () = sleep(RENEWAL_INTERVAL) => daemon.renew_vm_leases_once().await,
                }
            }
        });
        // Apart from the above, which waits for hosts that do not answer.
        let daemon = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = daemon.shutdown_notify.notified() => break,
                    () = sleep(WATCH_INTERVAL) => daemon.apply_vm_leases_once().await,
                }
            }
        });
    }

    async fn renew_vm_leases_once(&self) {
        let names: Vec<String> = lock(&self.vm_leases.held).keys().cloned().collect();
        let mut renewing = tokio::task::JoinSet::new();
        for vm_name in names {
            let daemon = self.clone();
            renewing.spawn(async move {
                let is_taken = daemon.renew_vm_lease(&vm_name).await;
                // Until its time has run out nobody else can have it, whatever some authorities say.
                if is_taken && daemon.vm_leases.is_lost(&vm_name) && !daemon.is_vm_migrating(&vm_name) {
                    daemon.end_vm_without_lease(&vm_name, "another host has or had its lease").await;
                }
            });
        }
        while let Some(renewed) = renewing.join_next().await {
            if let Err(e) = renewed {
                eprintln!("fabricd: renew the lease of a microVM: {e}");
            }
        }
    }

    async fn apply_vm_leases_once(&self) {
        let names: Vec<String> = lock(&self.vm_leases.held).keys().cloned().collect();
        let mut applying = tokio::task::JoinSet::new();
        for vm_name in names {
            let daemon = self.clone();
            applying.spawn(async move { daemon.apply_vm_lease(&vm_name).await });
        }
        while let Some(applied) = applying.join_next().await {
            if let Err(e) = applied {
                eprintln!("fabricd: apply the lease of a microVM: {e}");
            }
        }
    }

    async fn apply_vm_lease(&self, vm_name: &str) {
        let leases = &self.vm_leases;
        let Some((vm_id_hex, vm_id)) = self.vm_named(vm_name).await else {
            if leases.is_busy(vm_name) {
                return;
            }
            let _changing = leases.changing.lock().await;
            // It may have started since.
            if !leases.is_busy(vm_name) && self.vm_named(vm_name).await.is_none() {
                self.release_vm_lease(vm_name).await;
            }
            return;
        };
        let Some(held) = leases.held(vm_name).filter(|held| !held.is_leaving) else { return };
        let is_valid = held.is_valid(BootTime::now());
        // Its processors stand still already, and whoever starts them asks for the lease first.
        if is_valid != held.is_stopped || self.sleep.is_fenced(&vm_id_hex) {
            return;
        }
        if is_valid {
            // Whoever holds the processors starts them, or has let go of them the next time.
            let Ok(_processors) = self.guard_processors(vm_id).await else { return };
            if self.usage.is_throttled(vm_id) {
                return;
            }
            match self.order_processors(vm_id, true).await {
                Ok(()) => eprintln!("fabricd: '{vm_name}' runs again, because this host has its lease again"),
                Err(e) => eprintln!("fabricd: start '{vm_name}' with its lease: {e}"),
            }
            return;
        }
        if self.usage.is_throttled(vm_id) {
            return;
        }
        let stopped = timeout(PAUSE_LIMIT, async {
            let session = {
                let sessions = self.shadow_sessions.lock().await;
                sessions.get(vm_name).filter(|session| session.role == "active").map(|session| session.mig_id.clone())
            };
            // Without asking its voters, which are as far away as the authorities. The shadow cannot start without the lease either.
            if let Some(mig_id) = session {
                self.drop_active_shadow_session(vm_name, &mig_id).await;
            }
            self.set_processors(vm_id, false).await
        })
        .await
        .unwrap_or_else(|_| Err(FabricError::Transport("its processors did not stop in time".into())));
        match stopped {
            Ok(()) => {
                leases.change(vm_name, |held| held.is_stopped = true);
                eprintln!("fabricd: '{vm_name}' is stopped, because no majority of the authorities renews its lease");
            }
            Err(e) => self.end_vm_without_lease(vm_name, &e.to_string()).await,
        }
    }

    /// End the microVM `vm_name`, which must not run here any more. It starts from its disk if this host gets the lease again.
    pub(crate) async fn end_vm_without_lease(&self, vm_name: &str, why: &str) {
        let Some((vm_id_hex, _)) = self.vm_named(vm_name).await else { return };
        eprintln!("fabricd: '{vm_name}' ends here: {why}");
        match self.stop_local_vm_internal_mode(&vm_id_hex, false, false).await {
            // Something else stopped it.
            Ok(()) | Err(FabricError::NotFound(_)) => {}
            Err(e) => eprintln!("fabricd: end '{vm_name}': {e}"),
        }
        self.vm_leases.waits.store(true, Ordering::Release);
        self.owners_changed.notify_one();
    }
}

#[cfg(all(test, unix))]
#[path = "vm_lease/tests.rs"]
pub(crate) mod tests;
