//! Leases that a host takes only with the votes of a majority of their authorities.
//!
//! The authorities of a lease are three enrolled hosts that rendezvous hashing picks from its key. They are picked once, from the members of the fabric and never from those that answer, and stay with the lease: two sides of a network split that each picked from the hosts they see would each find a majority.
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
    pub authorities: Vec<HostId>,
    /// The host that the holder lets take the lease before it has run out.
    #[n(4)]
    pub successor: Option<HostId>,
    /// The holder gave the lease back. It stays recorded for its token.
    #[n(5)]
    pub is_released: bool,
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
        authorities: Vec<HostId>,
        #[n(4)]
        successor: Option<HostId>,
    },
    /// Give the lease back that the sender has with this token.
    #[n(1)]
    Release {
        #[n(0)]
        key: LeaseKey,
        #[n(1)]
        token: FencingToken,
    },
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
    fn has_run_out(&self, policy: &LeaseTimingPolicy, now: BootTime) -> bool {
        // Between two hosts a split looks the same as a crash from either side, so only the holder ends the lease.
        if self.lease.authorities.len() < AUTHORITIES {
            return false;
        }
        let ttl_ms = if self.is_from_disk { policy.t_max_ms } else { self.lease.ttl_ms };
        now.saturating_sub_ms(BootTime::from_millis(self.contact_ms)) >= ttl_ms.saturating_add(policy.epsilon_ms)
    }

    fn is_free_for(&self, host: HostId, policy: &LeaseTimingPolicy, now: BootTime) -> bool {
        self.lease.is_released || self.lease.successor == Some(host) || self.has_run_out(policy, now)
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
            LeaseAsk::Take { key, token, ttl_ms, authorities, successor } => {
                let wanted = GrantedLease {
                    holder: sender,
                    token: *token,
                    ttl_ms: *ttl_ms,
                    authorities: authorities.clone(),
                    successor: *successor,
                    is_released: false,
                };
                (key, self.take(me, key, wanted, now))
            }
            LeaseAsk::Release { key, token } => (key, self.release(sender, key, *token)),
        };
        LeaseVote { verdict, recorded: self.recorded(key).cloned() }
    }

    fn take(&mut self, me: HostId, key: &LeaseKey, wanted: GrantedLease, now: BootTime) -> Verdict {
        let distinct: BTreeSet<&HostId> = wanted.authorities.iter().collect();
        let is_valid = (1..=self.policy.t_max_ms).contains(&wanted.ttl_ms)
            && distinct.len() == wanted.authorities.len()
            && distinct.len() <= AUTHORITIES;
        if !is_valid {
            return Verdict::Invalid;
        }
        if !distinct.contains(&me) {
            return Verdict::OtherAuthorities;
        }
        if let Some(grant) = self.grants.get_mut(key) {
            let recorded = &grant.lease;
            if recorded.authorities != wanted.authorities {
                return Verdict::OtherAuthorities;
            }
            let is_holder = recorded.holder == wanted.holder && !recorded.is_released;
            if !is_holder && !grant.is_free_for(wanted.holder, &self.policy, now) {
                return Verdict::Held;
            }
            // A renewal has the recorded token. Whoever takes the lease needs one that nobody had before.
            if wanted.token < recorded.token || (wanted.token == recorded.token && !is_holder) {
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
    pub authorities: Vec<HostId>,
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

/// Renew the lease `key` with exactly `token`, and let `successor` take it from now on.
///
/// A holder never asks for a higher token by itself, because it could not tell whether another host had the lease in between.
///
/// Returns when this host asked, from which the renewed lease lasts.
///
/// # Errors
///
/// [`NotRenewed`] when no majority grants it.
pub async fn renew_lease(
    asker: &Arc<dyn AskAuthority>,
    key: &LeaseKey,
    authorities: &[HostId],
    token: FencingToken,
    ttl_ms: u64,
    successor: Option<HostId>,
) -> Result<BootTime, NotRenewed> {
    let ask = LeaseAsk::Take { key: key.clone(), token, ttl_ms, authorities: authorities.to_vec(), successor };
    let round = ask_all(asker, authorities, &ask).await;
    if round.granted >= majority(authorities.len()) {
        return Ok(round.asked_at);
    }
    let refused = round.votes.len() - round.granted;
    let recorded = round.votes.into_iter().filter_map(|vote| vote.recorded).max_by_key(|lease| lease.token);
    Err(NotRenewed { is_lost: refused >= read_quorum(authorities.len()), recorded: recorded.map(Box::new) })
}

/// Give the lease `key` back to every one of `authorities` that answers. At the others it runs out.
pub async fn release_lease(asker: &Arc<dyn AskAuthority>, key: &LeaseKey, authorities: &[HostId], token: FencingToken) {
    let asks = authorities.iter().map(|&authority| {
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
    granted: usize,
    votes: Vec<LeaseVote>,
    /// Why each of the others gave no vote or no grant.
    refusals: Vec<String>,
}

/// Ask every one of `authorities` at once, and return as soon as a majority has granted `ask` or everybody has answered.
async fn ask_all(asker: &Arc<dyn AskAuthority>, authorities: &[HostId], ask: &LeaseAsk) -> Round {
    let mut round = Round { asked_at: BootTime::now(), granted: 0, votes: Vec::new(), refusals: Vec::new() };
    let (answers, mut answered) = unbounded_channel();
    for &authority in authorities {
        let (asker, ask, answers) = (Arc::clone(asker), ask.clone(), answers.clone());
        // Apart from this, so that the votes that a majority does not need are cast all the same.
        tokio::spawn(async move {
            let answer = asker.ask(authority, ask).await;
            // Nobody listens any more once there is a majority.
            let _ = answers.send(answer);
        });
    }
    drop(answers);
    while round.granted < majority(authorities.len()) {
        match answered.recv().await {
            Some(Ok(vote)) => {
                if vote.verdict == Verdict::Granted {
                    round.granted += 1;
                } else {
                    round.refusals.push(format!("{:?}", vote.verdict));
                }
                round.votes.push(vote);
            }
            Some(Err(e)) => round.refusals.push(e.to_string()),
            None => break,
        }
    }
    round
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
    authorities: &[HostId],
    known: FencingToken,
    ttl_ms: u64,
) -> FabricResult<Taken> {
    let above = |token: FencingToken| {
        token.next_seq().map_err(|e| FabricError::InvalidState(format!("the token of the lease '{}': {e}", key.name)))
    };
    let mut token = above(known)?;
    let mut is_second = false;
    let mut authorities = authorities.to_vec();
    let mut has_moved = false;
    loop {
        let ask = LeaseAsk::Take {
            key: key.clone(),
            token,
            ttl_ms,
            authorities: authorities.clone(),
            successor: None,
        };
        let round = ask_all(asker, &authorities, &ask).await;
        if round.granted >= majority(authorities.len()) {
            return Ok(Taken { token, authorities, asked_at: round.asked_at });
        }
        if round.granted > 0 {
            // Without this a minority of the authorities would refuse everybody until the lease runs out.
            release_lease(asker, key, &authorities, token).await;
        }
        let elsewhere = round.votes.iter().filter(|vote| vote.verdict == Verdict::OtherAuthorities);
        let elsewhere = elsewhere.filter_map(|vote| vote.recorded.as_ref()).max_by_key(|lease| lease.token);
        if let Some(lease) = elsewhere.filter(|lease| !has_moved && lease.authorities != authorities) {
            token = above(lease.token.max(token))?;
            authorities.clone_from(&lease.authorities);
            has_moved = true;
            continue;
        }
        let is_stale = round.votes.iter().any(|vote| vote.verdict == Verdict::StaleToken);
        let highest = round.votes.iter().filter_map(|vote| vote.recorded.as_ref()).map(|lease| lease.token).max();
        match highest {
            Some(highest) if is_stale && !is_second && round.votes.len() >= read_quorum(authorities.len()) => {
                token = above(highest.max(token))?;
                is_second = true;
            }
            _ => {
                return Err(FabricError::Denied(format!(
                    "{} of the {} votes that the lease of '{}' needs: [{}]",
                    round.granted,
                    majority(authorities.len()),
                    key.name,
                    round.refusals.join(", ")
                )));
            }
        }
    }
}

#[cfg(test)]
#[path = "lease_grant/tests.rs"]
mod tests;
