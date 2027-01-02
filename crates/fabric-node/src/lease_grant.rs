//! Leases that a host takes only with the votes of a majority of their authorities.
//!
//! The authorities of a lease are three enrolled hosts that rendezvous hashing picks from its key. They are picked from the members of the fabric, never from those that answer, and are recorded with the lease: two sides of a network split that each picked from the hosts they see would each find a majority.
//!
//! Only the holder gives a lease other authorities, in two steps. First the old and the next ones both have it, and whoever takes it needs a majority of each. Once all of the next ones have that recorded, they have it alone. In each step everybody who could take the lease needs a majority of a set that the holder has a majority of too: the old one in the first step and the next one in the second.
//!
//! One request to an authority is a read and a write. The authority compares what it has recorded with what is asked, records the new lease if nothing speaks against it, and answers with what it has. Any two majorities share an authority, so a majority of grants has read every earlier lease and replaced it. A host that was refused because its fencing token is not above the recorded one reads the highest token from the answers and asks once more.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::identity::HostId;
use fabric_schema::lease::{FencingToken, TargetKind};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::sync::mpsc::unbounded_channel;

use crate::daemon::write_state_file;
use crate::shadow_votes::majority;

/// How many hosts decide on one lease.
pub const AUTHORITIES: usize = 3;

/// The file in the state directory that has what this host granted as an authority.
const GRANTS_FILE: &str = "lease-grants";

/// The least number of answers of `authorities` that includes one from every majority.
#[must_use]
pub const fn read_quorum(authorities: usize) -> usize {
    authorities - majority(authorities) + 1
}

/// What a lease is of.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
#[cbor(map)]
pub struct LeaseKey {
    #[n(0)]
    pub kind: TargetKind,
    #[n(1)]
    pub name: String,
}

/// The authorities of `key` among `members`, which are all hosts of the fabric, whether they answer or not. All of them if there are no more than [`AUTHORITIES`].
///
/// # Errors
///
/// `InvalidState` when the key cannot be encoded.
pub fn authorities_of(key: &LeaseKey, members: &BTreeSet<HostId>) -> FabricResult<Vec<HostId>> {
    let key = minicbor::to_vec(key).map_err(|e| FabricError::InvalidState(format!("encode a lease key: {e}")))?;
    let mut ranked: Vec<([u8; 32], HostId)> = members
        .iter()
        .map(|member| {
            let mut hasher = blake3::Hasher::new_derive_key("fabric 2026-12 lease authorities v1");
            hasher.update(&member.0);
            hasher.update(&key);
            (*hasher.finalize().as_bytes(), *member)
        })
        .collect();
    ranked.sort_unstable_by(|a, b| b.cmp(a));
    ranked.truncate(AUTHORITIES);
    Ok(ranked.into_iter().map(|(_, member)| member).collect())
}

/// Who decides on a lease.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Authorities {
    #[n(0)]
    pub current: Vec<HostId>,
    /// Those that the holder is moving the lease to.
    #[n(1)]
    pub next: Option<Vec<HostId>>,
    /// Counts the steps of all moves. Only a holder that took a step, or a host that heard of it, asks with more than none.
    #[n(2)]
    pub step: u64,
}

impl From<Vec<HostId>> for Authorities {
    fn from(current: Vec<HostId>) -> Self {
        Self { current, next: None, step: 0 }
    }
}

impl Authorities {
    /// Every host that has a vote.
    #[must_use]
    pub fn all(&self) -> BTreeSet<HostId> {
        self.current.iter().chain(self.next.iter().flatten()).copied().collect()
    }

    fn sets(&self) -> impl Iterator<Item = &Vec<HostId>> {
        std::iter::once(&self.current).chain(&self.next)
    }

    /// Whether nobody else can take the lease from a host that `granted` gave it to.
    fn holds_with(&self, granted: &BTreeSet<HostId>) -> bool {
        count(&self.current, granted) >= majority(self.current.len())
    }

    /// Whether a host that did not have the lease takes it with the votes of `granted`.
    fn is_taken_with(&self, granted: &BTreeSet<HostId>) -> bool {
        self.sets().all(|set| count(set, granted) >= majority(set.len()))
    }

    fn is_valid(&self) -> bool {
        // The next ones are never fewer, because a lease of fewer than AUTHORITIES never runs out and one that moves to them could.
        let is_set = |set: &Vec<HostId>| (1..=AUTHORITIES).contains(&set.len()) && set.iter().collect::<BTreeSet<_>>().len() == set.len();
        self.sets().all(is_set) && self.next.as_ref().is_none_or(|next| next.len() == AUTHORITIES)
    }

    /// Whether an authority that knows of these decides together with `wanted`. A host that picked its own without knowing of a move is refused.
    fn may_become(&self, wanted: &Self) -> bool {
        wanted.step > self.step || self == wanted
    }

    /// These, in a step that an authority takes over from `earlier` whatever that says. Only for a host that nobody else can have the lease besides.
    pub(crate) fn or_after(self, earlier: &Self) -> Self {
        if self.current == earlier.current && earlier.next.is_none() && self.step <= earlier.step {
            return earlier.clone();
        }
        // An authority takes a step that is not the next one for proof that its record is outdated.
        Self { step: self.step.max(earlier.step + 2), ..self }
    }

    /// The first step of a move to `next`, also when these are already in one to others. The holder has to have these from a majority of the current ones.
    pub(crate) fn begin_move(&self, next: Vec<HostId>) -> Self {
        Self { current: self.current.clone(), next: Some(next), step: self.step + 1 }
    }

    /// The current ones go on to decide alone. The holder has to have these from a majority of them.
    pub(crate) fn cancel_move(&self) -> Self {
        Self { current: self.current.clone(), next: None, step: self.step + 1 }
    }

    /// The second step of the move that these are in, if they are in one.
    pub(crate) fn finish_move(&self) -> Option<Self> {
        let current = self.next.clone()?;
        Some(Self { current, next: None, step: self.step + 1 })
    }
}

fn count(set: &[HostId], granted: &BTreeSet<HostId>) -> usize {
    set.iter().filter(|host| granted.contains(host)).count()
}

/// A lease as an authority has it recorded.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct GrantedLease {
    #[n(0)]
    pub holder: HostId,
    /// Stays the same for as long as the holder renews the lease, and is higher for every later holder.
    #[n(1)]
    pub token: FencingToken,
    #[n(2)]
    pub ttl_ms: u64,
    #[n(3)]
    pub authorities: Authorities,
    /// The host that the holder lets take the lease before it has run out.
    #[n(4)]
    pub successor: Option<HostId>,
    /// The holder gave the lease back. It stays recorded for its token.
    #[n(5)]
    pub is_released: bool,
    /// The host that keeps a copy ready to run what the lease is for. It takes the lease only as any other host does.
    #[n(6)]
    pub standby: Option<HostId>,
}

/// What a host asks an authority. The host is the one that signed the request.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum LeaseAsk {
    /// Take the lease, or renew it with the token that the sender already has it with.
    #[n(0)]
    Take {
        #[n(0)]
        key: LeaseKey,
        #[n(1)]
        token: FencingToken,
        #[n(2)]
        ttl_ms: u64,
        #[n(3)]
        authorities: Authorities,
        #[n(4)]
        successor: Option<HostId>,
        #[n(5)]
        standby: Option<HostId>,
    },
    /// Give the lease back that the sender has with this token.
    #[n(1)]
    Release {
        #[n(0)]
        key: LeaseKey,
        #[n(1)]
        token: FencingToken,
    },
    /// Say who has the lease. Changes nothing.
    #[n(2)]
    Read {
        #[n(0)]
        key: LeaseKey,
        /// Those that the sender knows of.
        #[n(1)]
        authorities: Authorities,
    },
}

impl LeaseAsk {
    /// The lease that this is about.
    #[must_use]
    pub const fn key(&self) -> &LeaseKey {
        match self {
            Self::Take { key, .. } | Self::Release { key, .. } | Self::Read { key, .. } => key,
        }
    }
}

/// Why an authority answers as it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum Verdict {
    #[n(0)]
    Granted,
    /// Another host has the lease.
    #[n(1)]
    Held,
    /// The lease is free, but not for a token that is not above the recorded one.
    #[n(2)]
    StaleToken,
    /// This host is not an authority of the lease, or the lease has others than those that the request names.
    #[n(3)]
    OtherAuthorities,
    /// No lease of this fabric is as long as that, or has that many authorities.
    #[n(4)]
    Invalid,
    /// As far as this authority knows, nobody has the lease. Only a request to read it is answered so.
    #[n(5)]
    Free,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct LeaseVote {
    #[n(0)]
    pub verdict: Verdict,
    /// What the authority has recorded now.
    #[n(1)]
    pub recorded: Option<GrantedLease>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
struct Grant {
    #[n(0)]
    lease: GrantedLease,
    /// When this authority last granted it, on its boot clock. A restarted authority counts from its start instead, because the holder may have renewed the lease until just before.
    #[cbor(skip)]
    contact_ms: u64,
    /// Whether this was read from the disk and not granted again since, so the longest lease has to be waited for.
    #[cbor(skip)]
    is_from_disk: bool,
}

impl Grant {
    fn has_run_out(&self, kind: &TargetKind, policy: &LeaseTimingPolicy, now: BootTime) -> bool {
        // Between two hosts a split looks the same as a crash from either side, so only the holder ends the lease of what runs. Every other holder acts on hosts that refuse its token once there is a newer one.
        if self.lease.authorities.current.len() < AUTHORITIES && *kind == TargetKind::ComputeSession {
            return false;
        }
        let ttl_ms = if self.is_from_disk { policy.t_max_ms } else { self.lease.ttl_ms };
        now.saturating_sub_ms(BootTime::from_millis(self.contact_ms)) >= ttl_ms.saturating_add(policy.epsilon_ms)
    }

    fn is_free_for(&self, kind: &TargetKind, host: HostId, policy: &LeaseTimingPolicy, now: BootTime) -> bool {
        self.lease.is_released || self.lease.successor == Some(host) || self.has_run_out(kind, policy, now)
    }
}

/// What this host granted as an authority.
#[derive(Debug, Default)]
pub struct GrantLedger {
    policy: LeaseTimingPolicy,
    grants: BTreeMap<LeaseKey, Grant>,
    /// Counts the changes that a restarted authority has to know.
    revision: u64,
    saved_revision: u64,
}

impl GrantLedger {
    /// What this host recorded in `state_dir` before it started at `now`.
    ///
    /// # Errors
    ///
    /// `Transport` or `InvalidState` when there is a file that cannot be read. An authority without its grants could contradict them.
    pub fn load(state_dir: &Path, now: BootTime) -> FabricResult<Self> {
        let bytes = match std::fs::read(state_dir.join(GRANTS_FILE)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(FabricError::Transport(format!("read {GRANTS_FILE}: {e}"))),
        };
        let mut grants: BTreeMap<LeaseKey, Grant> =
            minicbor::decode(&bytes).map_err(|e| FabricError::InvalidState(format!("decode {GRANTS_FILE}: {e}")))?;
        for grant in grants.values_mut() {
            (grant.contact_ms, grant.is_from_disk) = (now.as_millis(), true);
        }
        Ok(Self { grants, ..Self::default() })
    }

    /// Record in `state_dir` what [`Self::snapshot`] returned.
    ///
    /// # Errors
    ///
    /// Those of writing the file.
    pub fn write(state_dir: &Path, snapshot: &[u8]) -> FabricResult<()> {
        write_state_file(state_dir, GRANTS_FILE, snapshot)
    }

    /// Whether there is a decision that is not on the disk. No answer that rests on it may leave this host before it is.
    #[must_use]
    pub const fn has_unsaved(&self) -> bool {
        self.revision != self.saved_revision
    }

    /// The grants to record, and the revision that they are of.
    ///
    /// # Errors
    ///
    /// `InvalidState` when they cannot be encoded.
    pub fn snapshot(&self) -> FabricResult<(u64, Vec<u8>)> {
        let bytes = minicbor::to_vec(&self.grants)
            .map_err(|e| FabricError::InvalidState(format!("encode {GRANTS_FILE}: {e}")))?;
        Ok((self.revision, bytes))
    }

    /// The grants up to `revision` are recorded.
    pub fn saved(&mut self, revision: u64) {
        self.saved_revision = self.saved_revision.max(revision);
    }

    #[must_use]
    pub fn recorded(&self, key: &LeaseKey) -> Option<&GrantedLease> {
        self.grants.get(key).map(|grant| &grant.lease)
    }

    /// Decide on `ask`, which `sender` signed, as the authority `me`.
    pub fn vote(&mut self, me: HostId, sender: HostId, ask: &LeaseAsk, now: BootTime) -> LeaseVote {
        let (key, verdict) = match ask {
            LeaseAsk::Take { key, token, ttl_ms, authorities, successor, standby } => {
                let wanted = GrantedLease {
                    holder: sender,
                    token: *token,
                    ttl_ms: *ttl_ms,
                    authorities: authorities.clone(),
                    successor: *successor,
                    is_released: false,
                    standby: *standby,
                };
                (key, self.take(me, key, wanted, now))
            }
            LeaseAsk::Release { key, token } => (key, self.release(sender, key, *token)),
            LeaseAsk::Read { key, authorities } => (key, self.read(key, authorities, now)),
        };
        LeaseVote { verdict, recorded: self.recorded(key).cloned() }
    }

    fn take(&mut self, me: HostId, key: &LeaseKey, wanted: GrantedLease, now: BootTime) -> Verdict {
        if !(1..=self.policy.t_max_ms).contains(&wanted.ttl_ms) || !wanted.authorities.is_valid() {
            return Verdict::Invalid;
        }
        if !wanted.authorities.all().contains(&me) {
            return Verdict::OtherAuthorities;
        }
        if let Some(grant) = self.grants.get_mut(key) {
            let recorded = &grant.lease;
            if !recorded.authorities.may_become(&wanted.authorities) {
                return Verdict::OtherAuthorities;
            }
            let is_holder = recorded.holder == wanted.holder && !recorded.is_released;
            // Without this authority, a majority recorded the step in between, so what this one has protects nobody any more.
            let is_outdated = wanted.authorities.step > recorded.authorities.step + 1;
            if !is_holder && !is_outdated && !grant.is_free_for(&key.kind, wanted.holder, &self.policy, now) {
                return Verdict::Held;
            }
            // A renewal has the recorded token. Whoever takes the lease or moves it needs one that nobody had before.
            let is_renewal = is_holder && recorded.authorities == wanted.authorities;
            if wanted.token < recorded.token || (wanted.token == recorded.token && !is_renewal) {
                return Verdict::StaleToken;
            }
            if grant.lease == wanted {
                (grant.contact_ms, grant.is_from_disk) = (now.as_millis(), false);
                return Verdict::Granted;
            }
        }
        let grant = Grant { lease: wanted, contact_ms: now.as_millis(), is_from_disk: false };
        self.grants.insert(key.clone(), grant);
        self.revision += 1;
        Verdict::Granted
    }

    fn read(&self, key: &LeaseKey, authorities: &Authorities, now: BootTime) -> Verdict {
        match self.grants.get(key) {
            Some(grant) if grant.lease.authorities.step > authorities.step => Verdict::OtherAuthorities,
            Some(grant) if !grant.lease.is_released && !grant.has_run_out(&key.kind, &self.policy, now) => Verdict::Held,
            _ => Verdict::Free,
        }
    }

    /// Whether a lease that this host has nothing recorded of has other authorities, as far as `known` says, than the host that asks for it picked.
    #[must_use]
    pub fn contradicts(&self, ask: &LeaseAsk, known: Option<&Authorities>) -> bool {
        match (ask, known) {
            (LeaseAsk::Take { key, authorities, .. }, Some(known)) => {
                self.recorded(key).is_none() && !known.may_become(authorities)
            }
            _ => false,
        }
    }

    fn release(&mut self, sender: HostId, key: &LeaseKey, token: FencingToken) -> Verdict {
        match self.grants.get_mut(key) {
            Some(Grant { lease, .. }) if lease.holder == sender && lease.token == token => {
                if !lease.is_released {
                    lease.is_released = true;
                    self.revision += 1;
                }
                Verdict::Granted
            }
            _ => Verdict::Held,
        }
    }

    /// The answer to the last grant of `key` leaves this host at `now`, which is later than when it was decided. The silence of the holder counts from here.
    pub fn answered(&mut self, key: &LeaseKey, now: BootTime) {
        if let Some(grant) = self.grants.get_mut(key) {
            grant.contact_ms = grant.contact_ms.max(now.as_millis());
        }
    }
}

/// Carries a request to an authority, which may be this host.
#[async_trait]
pub trait AskAuthority: Send + Sync {
    /// The vote of `authority` on `ask`.
    ///
    /// # Errors
    ///
    /// When it does not answer in time. That is no vote.
    async fn ask(&self, authority: HostId, ask: LeaseAsk) -> FabricResult<LeaseVote>;
}

/// A lease that a majority of its authorities granted to this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    pub token: FencingToken,
    /// Who granted it. These are not those that were asked first if the lease already had others.
    pub authorities: Authorities,
    /// When this host asked for it. The time that the lease lasts counts from here for the holder, which is earlier than for any authority.
    pub asked_at: BootTime,
}

/// Why a holder did not get its lease renewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRenewed {
    /// So many authorities refused that no majority grants this token any more, however often it is asked. Otherwise too few of them answered.
    pub is_lost: bool,
    /// The lease with the highest token that an authority has recorded.
    pub recorded: Option<Box<GrantedLease>>,
}

/// A renewal that a majority granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renewed {
    /// When this host asked, from which the renewed lease lasts.
    pub asked_at: BootTime,
    /// All of the authorities that the lease moves to have it recorded, so they can have it alone.
    pub may_finish_move: bool,
    /// The highest token that an authority has recorded. It is above that of the holder where another host failed to take the lease.
    pub highest: FencingToken,
}

/// Renew the lease `key` with exactly `token`, let `successor` take it from now on, and record `standby`. A holder moves the lease with other `authorities` and a higher token than before.
///
/// A holder never asks for a higher token by itself, because it could not tell whether another host had the lease in between.
///
/// # Errors
///
/// [`NotRenewed`] when no majority grants it.
pub async fn renew_lease(
    asker: &Arc<dyn AskAuthority>,
    key: &LeaseKey,
    authorities: &Authorities,
    token: FencingToken,
    ttl_ms: u64,
    successor: Option<HostId>,
    standby: Option<HostId>,
) -> Result<Renewed, NotRenewed> {
    let ask = LeaseAsk::Take { key: key.clone(), token, ttl_ms, authorities: authorities.clone(), successor, standby };
    // A move waits for all of them.
    let is_enough = |granted: &BTreeSet<HostId>| authorities.next.is_none() && authorities.holds_with(granted);
    let round = ask_all(asker, authorities, &ask, is_enough).await;
    if authorities.holds_with(&round.granted) {
        let may_finish_move = authorities.next.as_ref().is_some_and(|next| count(next, &round.granted) == next.len());
        let recorded = round.votes.values().filter_map(|vote| vote.recorded.as_ref());
        let highest = recorded.map(|lease| lease.token).fold(token, FencingToken::max);
        return Ok(Renewed { asked_at: round.asked_at, may_finish_move, highest });
    }
    let is_lost = count(&authorities.current, &round.refused) >= read_quorum(authorities.current.len());
    let recorded = round.votes.into_values().filter_map(|vote| vote.recorded).max_by_key(|lease| lease.token);
    Err(NotRenewed { is_lost, recorded: recorded.map(Box::new) })
}

/// Give the lease `key` back to every one of `authorities` that answers. At the others it runs out.
pub async fn release_lease(asker: &Arc<dyn AskAuthority>, key: &LeaseKey, authorities: &Authorities, token: FencingToken) {
    let asks = authorities.all().into_iter().map(|authority| {
        let (asker, ask) = (Arc::clone(asker), LeaseAsk::Release { key: key.clone(), token });
        tokio::spawn(async move { asker.ask(authority, ask).await })
    });
    for asked in asks.collect::<Vec<_>>() {
        // One that did not hear this lets the lease run out.
        let _ = asked.await;
    }
}

/// The votes of one round.
struct Round {
    asked_at: BootTime,
    granted: BTreeSet<HostId>,
    refused: BTreeSet<HostId>,
    votes: BTreeMap<HostId, LeaseVote>,
    /// Why each of the others gave no vote or no grant.
    refusals: Vec<String>,
}

/// Ask every one of `authorities` at once, and return as soon as `is_enough` holds for those that granted `ask` or everybody has answered.
async fn ask_all(
    asker: &Arc<dyn AskAuthority>,
    authorities: &Authorities,
    ask: &LeaseAsk,
    is_enough: impl Fn(&BTreeSet<HostId>) -> bool,
) -> Round {
    let mut round = Round {
        asked_at: BootTime::now(),
        granted: BTreeSet::new(),
        refused: BTreeSet::new(),
        votes: BTreeMap::new(),
        refusals: Vec::new(),
    };
    let (answers, mut answered) = unbounded_channel();
    for authority in authorities.all() {
        let (asker, ask, answers) = (Arc::clone(asker), ask.clone(), answers.clone());
        // Apart from this, so that the votes that a majority does not need are cast all the same.
        tokio::spawn(async move {
            let answer = asker.ask(authority, ask).await;
            // Nobody listens any more once there is a majority.
            let _ = answers.send((authority, answer));
        });
    }
    drop(answers);
    while !is_enough(&round.granted) {
        match answered.recv().await {
            Some((authority, Ok(vote))) => {
                if vote.verdict == Verdict::Granted {
                    round.granted.insert(authority);
                } else {
                    round.refused.insert(authority);
                    round.refusals.push(format!("{:?}", vote.verdict));
                }
                round.votes.insert(authority, vote);
            }
            Some((_, Err(e))) => round.refusals.push(e.to_string()),
            None => break,
        }
    }
    round
}

/// How many of `set` did not answer.
fn silent(set: &[HostId], round: &Round) -> usize {
    set.len() - count(set, &round.granted) - count(set, &round.refused)
}

/// Who has the lease `key`, or `None` if nobody does. `authorities` are those that this host knows of. If the lease has moved on, the later ones are asked.
///
/// # Errors
///
/// `Denied` when too few of the authorities answer to tell, or they disagree because the lease is changing hands.
pub async fn read_lease(
    asker: &Arc<dyn AskAuthority>,
    key: &LeaseKey,
    authorities: &Authorities,
) -> FabricResult<Option<GrantedLease>> {
    let mut authorities = authorities.clone();
    loop {
        let ask = LeaseAsk::Read { key: key.clone(), authorities: authorities.clone() };
        let round = ask_all(asker, &authorities, &ask, |_| false).await;
        // Every move is recorded by a majority of the authorities before it, so a read quorum of those tells of it.
        let recorded = round.votes.values().filter_map(|vote| vote.recorded.as_ref());
        let later = recorded.map(|lease| &lease.authorities).filter(|later| later.step > authorities.step).max_by_key(|later| later.step);
        if let Some(later) = later.cloned() {
            authorities = later;
            continue;
        }
        let with = |is_one: &dyn Fn(&LeaseVote) -> bool| -> BTreeSet<HostId> {
            round.votes.iter().filter(|(_, vote)| is_one(vote)).map(|(host, _)| *host).collect()
        };
        if authorities.is_taken_with(&with(&|vote| vote.verdict == Verdict::Free)) {
            return Ok(None);
        }
        let answered = authorities.sets().all(|set| set.len() - silent(set, &round) >= read_quorum(set.len()));
        let held = round.votes.values().filter(|vote| vote.verdict == Verdict::Held).filter_map(|vote| vote.recorded.as_ref());
        for lease in held {
            let is_same = |vote: &LeaseVote| {
                let recorded = vote.recorded.as_ref().is_some_and(|other| (other.holder, other.token) == (lease.holder, lease.token));
                vote.verdict == Verdict::Held && recorded
            };
            if answered && authorities.holds_with(&with(&is_same)) {
                return Ok(Some(lease.clone()));
            }
        }
        return Err(FabricError::Denied(format!("no majority of the authorities says who has the lease of '{}'", key.name)));
    }
}

/// Take the lease `key` for `ttl_ms` with a token above `known`, the highest that this host has heard of.
///
/// One round is enough unless an authority has a higher token than `known`. Then a second one asks for a token above the highest that a read quorum has. If the lease already has other authorities than `authorities`, those are asked instead.
///
/// # Errors
///
/// `Denied` when no majority grants it. What a minority granted is given back.
pub async fn take_lease(
    asker: &Arc<dyn AskAuthority>,
    key: &LeaseKey,
    authorities: &Authorities,
    known: FencingToken,
    ttl_ms: u64,
) -> FabricResult<Taken> {
    let above = |token: FencingToken| {
        token.next_seq().map_err(|e| FabricError::InvalidState(format!("the token of the lease '{}': {e}", key.name)))
    };
    let mut token = above(known)?;
    let mut is_second = false;
    let mut authorities = authorities.clone();
    let mut has_moved = false;
    loop {
        let ask = LeaseAsk::Take {
            key: key.clone(),
            token,
            ttl_ms,
            authorities: authorities.clone(),
            successor: None,
            standby: None,
        };
        let round = ask_all(asker, &authorities, &ask, |granted| authorities.is_taken_with(granted)).await;
        if authorities.is_taken_with(&round.granted) {
            return Ok(Taken { token, authorities, asked_at: round.asked_at });
        }
        if !round.granted.is_empty() {
            // Without this a minority of the authorities would refuse everybody until the lease runs out.
            release_lease(asker, key, &authorities, token).await;
        }
        let elsewhere = round.votes.values().filter(|vote| vote.verdict == Verdict::OtherAuthorities);
        let elsewhere = elsewhere.filter_map(|vote| vote.recorded.as_ref()).max_by_key(|lease| (lease.authorities.step, lease.token));
        if let Some(lease) = elsewhere.filter(|lease| !has_moved && lease.authorities != authorities) {
            token = above(lease.token.max(token))?;
            authorities.clone_from(&lease.authorities);
            (has_moved, is_second) = (true, false);
            continue;
        }
        let is_stale = round.votes.values().any(|vote| vote.verdict == Verdict::StaleToken);
        let highest = round.votes.values().filter_map(|vote| vote.recorded.as_ref()).map(|lease| lease.token).max();
        match highest {
            Some(highest) if is_stale && !is_second && authorities.sets().all(|set| set.len() - silent(set, &round) >= read_quorum(set.len())) => {
                token = above(highest.max(token))?;
                is_second = true;
            }
            _ => {
                return Err(FabricError::Denied(format!(
                    "no majority of the authorities grants the lease of '{}': {} of {} did [{}]",
                    key.name,
                    round.granted.len(),
                    authorities.all().len(),
                    round.refusals.join(", ")
                )));
            }
        }
    }
}

#[cfg(test)]
#[path = "lease_grant/tests.rs"]
mod tests;
