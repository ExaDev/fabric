use std::sync::{Mutex, MutexGuard};

use super::*;

const TTL_MS: u64 = 10_000;

fn host(n: u8) -> HostId {
    HostId([n; 32])
}

fn key() -> LeaseKey {
    LeaseKey { kind: TargetKind::ComputeSession, name: "app".into() }
}

fn at(ms: u64) -> BootTime {
    BootTime::from_millis(1_000_000 + ms)
}

fn token(seq: u64) -> FencingToken {
    FencingToken::new(0, seq)
}

/// When an authority that granted the lease at 0 ms gives it to another host.
fn run_out() -> BootTime {
    at(TTL_MS + LeaseTimingPolicy::default().epsilon_ms)
}

fn take_from(authorities: &[HostId], seq: u64) -> LeaseAsk {
    LeaseAsk::Take { key: key(), token: token(seq), ttl_ms: TTL_MS, authorities: authorities.to_vec(), successor: None }
}

fn take(seq: u64) -> LeaseAsk {
    take_from(&[host(1), host(2), host(3)], seq)
}

fn release(seq: u64) -> LeaseAsk {
    LeaseAsk::Release { key: key(), token: token(seq) }
}

/// What the authority 1 decides.
fn vote(ledger: &mut GrantLedger, sender: u8, ask: &LeaseAsk, now: BootTime) -> Verdict {
    ledger.vote(host(1), host(sender), ask, now).verdict
}

/// An authority that granted the lease to host 2 at 0 ms.
fn granted() -> GrantLedger {
    let mut ledger = GrantLedger::default();
    assert_eq!(vote(&mut ledger, 2, &take(1), at(0)), Verdict::Granted);
    ledger
}

#[test]
fn every_read_quorum_meets_every_majority() {
    for authorities in 1..=AUTHORITIES {
        assert_eq!(read_quorum(authorities) + majority(authorities), authorities + 1);
    }
    assert_eq!([1, 2, 3].map(read_quorum), [1, 1, 2]);
}

#[test]
fn the_authorities_are_three_whatever_the_size_of_the_fabric() {
    for size in 1..=64 {
        let members: BTreeSet<HostId> = (1..=size).map(host).collect();
        let chosen = authorities_of(&key(), &members).unwrap();
        assert_eq!(chosen.len(), usize::from(size).min(AUTHORITIES));
        assert!(chosen.iter().all(|authority| members.contains(authority)));
        assert_eq!(chosen.iter().collect::<BTreeSet<_>>().len(), chosen.len());
    }
    // Only an authority that leaves is replaced.
    let mut members: BTreeSet<HostId> = (1..=64).map(host).collect();
    let before = authorities_of(&key(), &members).unwrap();
    members.remove(&before[1]);
    let after = authorities_of(&key(), &members).unwrap();
    assert_eq!([after[0], after[1]], [before[0], before[2]]);
}

#[test]
fn another_host_gets_the_lease_only_after_it_has_run_out() {
    let early = BootTime::from_millis(run_out().as_millis() - 1);
    assert_eq!(vote(&mut granted(), 3, &take(2), early), Verdict::Held);
    assert_eq!(vote(&mut granted(), 3, &take(2), run_out()), Verdict::Granted);
    let mut renewed = granted();
    assert_eq!(vote(&mut renewed, 2, &take(1), at(5_000)), Verdict::Granted);
    assert_eq!(vote(&mut renewed, 3, &take(2), run_out()), Verdict::Held);
    let mut answered = granted();
    answered.answered(&key(), at(5));
    assert_eq!(vote(&mut answered, 3, &take(2), run_out()), Verdict::Held);
}

#[test]
fn a_token_that_was_used_takes_nothing() {
    let mut ledger = GrantLedger::default();
    assert_eq!(vote(&mut ledger, 2, &take(5), at(0)), Verdict::Granted);
    for stale in [4, 5] {
        assert_eq!(vote(&mut ledger, 3, &take(stale), run_out()), Verdict::StaleToken);
    }
    assert_eq!(vote(&mut ledger, 2, &take(4), at(1)), Verdict::StaleToken, "sent before the holder took it again");
    assert_eq!(vote(&mut ledger, 3, &take(6), run_out()), Verdict::Granted);
    let back = BootTime::from_millis(run_out().as_millis() + 1);
    assert_eq!(vote(&mut ledger, 2, &take(5), back), Verdict::Held, "the first holder is back after a split");
}

#[test]
fn a_lease_that_is_given_back_goes_to_anybody_with_a_higher_token() {
    let mut ledger = granted();
    assert_eq!(vote(&mut ledger, 3, &release(1), at(1)), Verdict::Held);
    assert_eq!(vote(&mut ledger, 2, &release(2), at(1)), Verdict::Held);
    assert_eq!(vote(&mut ledger, 3, &take(2), at(1)), Verdict::Held);
    assert_eq!(vote(&mut ledger, 2, &release(1), at(1)), Verdict::Granted);
    assert_eq!(vote(&mut ledger, 2, &take(1), at(1)), Verdict::StaleToken, "a renewal that arrives after the release");
    assert_eq!(vote(&mut ledger, 3, &take(2), at(1)), Verdict::Granted);
}

#[test]
fn only_the_successor_that_the_holder_named_takes_a_lease_that_has_not_run_out() {
    let mut ledger = granted();
    let naming = LeaseAsk::Take {
        key: key(),
        token: token(1),
        ttl_ms: TTL_MS,
        authorities: vec![host(1), host(2), host(3)],
        successor: Some(host(3)),
    };
    assert_eq!(vote(&mut ledger, 2, &naming, at(1)), Verdict::Granted);
    assert_eq!(vote(&mut ledger, 4, &take(2), at(2)), Verdict::Held);
    assert_eq!(vote(&mut ledger, 2, &naming, at(2)), Verdict::Granted, "until then the holder keeps it");
    assert_eq!(vote(&mut ledger, 3, &take(2), at(3)), Verdict::Granted);
    assert_eq!(vote(&mut ledger, 2, &naming, at(4)), Verdict::Held);
}

#[test]
fn an_authority_refuses_what_other_authorities_decide_on() {
    let elsewhere = take_from(&[host(2), host(3), host(4)], 1);
    assert_eq!(vote(&mut GrantLedger::default(), 2, &elsewhere, at(0)), Verdict::OtherAuthorities);
    let moved = take_from(&[host(1), host(4), host(5)], 2);
    for sender in [2, 3] {
        assert_eq!(vote(&mut granted(), sender, &moved, run_out()), Verdict::OtherAuthorities);
    }
}

#[test]
fn no_lease_is_longer_than_the_longest_or_has_an_authority_twice() {
    let ask = |ttl_ms, authorities: &[u8]| LeaseAsk::Take {
        key: key(),
        token: token(1),
        ttl_ms,
        authorities: authorities.iter().copied().map(host).collect(),
        successor: None,
    };
    let longest = LeaseTimingPolicy::default().t_max_ms;
    for (ttl_ms, authorities) in [(0, &[1, 2, 3][..]), (longest + 1, &[1, 2, 3]), (1, &[1, 1, 2]), (1, &[1, 2, 3, 4])] {
        assert_eq!(vote(&mut GrantLedger::default(), 2, &ask(ttl_ms, authorities), at(0)), Verdict::Invalid);
    }
    assert_eq!(vote(&mut GrantLedger::default(), 2, &ask(longest, &[1, 2, 3]), at(0)), Verdict::Granted);
}

#[test]
fn two_hosts_never_take_a_lease_from_each_other() {
    let of_two = |seq| take_from(&[host(1), host(2)], seq);
    let mut ledger = GrantLedger::default();
    assert_eq!(vote(&mut ledger, 2, &of_two(1), at(0)), Verdict::Granted);
    assert_eq!(vote(&mut ledger, 1, &of_two(2), at(u64::MAX / 2)), Verdict::Held);
    assert_eq!(vote(&mut ledger, 2, &release(1), at(1)), Verdict::Granted);
    assert_eq!(vote(&mut ledger, 1, &of_two(2), at(2)), Verdict::Granted);
}

#[test]
fn a_restarted_authority_waits_for_the_longest_lease() {
    let dir = tempfile::tempdir().unwrap();
    let start = at(1_000_000);
    let restarted = || {
        GrantLedger::write(dir.path(), &granted().snapshot().unwrap().1).unwrap();
        GrantLedger::load(dir.path(), start).unwrap()
    };
    let amnesia_until = LeaseTimingPolicy::default().amnesia_until(start).unwrap();
    let early = BootTime::from_millis(amnesia_until.as_millis() - 1);
    assert_eq!(vote(&mut restarted(), 3, &take(2), early), Verdict::Held);
    assert_eq!(vote(&mut restarted(), 3, &take(2), amnesia_until), Verdict::Granted);
    assert_eq!(vote(&mut restarted(), 3, &take(1), amnesia_until), Verdict::StaleToken);
    assert_eq!(vote(&mut restarted(), 2, &take(1), start), Verdict::Granted, "the holder goes on");
}

#[test]
fn only_a_decision_is_worth_a_write() {
    let mut ledger = granted();
    assert!(ledger.has_unsaved());
    let (revision, _) = ledger.snapshot().unwrap();
    ledger.saved(revision);
    assert_eq!(vote(&mut ledger, 2, &take(1), at(1)), Verdict::Granted);
    assert_eq!(vote(&mut ledger, 3, &take(2), at(1)), Verdict::Held);
    assert!(!ledger.has_unsaved());
    assert_eq!(vote(&mut ledger, 2, &release(1), at(1)), Verdict::Granted);
    assert!(ledger.has_unsaved());
}

#[test]
fn requests_and_votes_survive_the_wire() {
    for ask in [take(1), release(1)] {
        let received: LeaseAsk = minicbor::decode(&minicbor::to_vec(&ask).unwrap()).unwrap();
        assert_eq!(received, ask);
    }
    let vote = granted().vote(host(1), host(3), &take(2), at(1));
    let received: LeaseVote = minicbor::decode(&minicbor::to_vec(&vote).unwrap()).unwrap();
    assert_eq!(received, vote);
}

/// The hosts 1, 2 and 3 as authorities, on one clock that the test sets.
struct Fabric {
    ledgers: Mutex<BTreeMap<HostId, GrantLedger>>,
    now: Mutex<BootTime>,
}

/// What `from` reaches of the fabric.
struct Side {
    fabric: Arc<Fabric>,
    from: HostId,
    reaches: Vec<HostId>,
}

impl Fabric {
    fn new() -> Arc<Self> {
        let ledgers = (1..=3).map(|n| (host(n), GrantLedger::default())).collect();
        Arc::new(Self { ledgers: Mutex::new(ledgers), now: Mutex::new(at(0)) })
    }

    fn ledgers(&self) -> MutexGuard<'_, BTreeMap<HostId, GrantLedger>> {
        self.ledgers.lock().unwrap()
    }

    fn set_now(&self, now: BootTime) {
        *self.now.lock().unwrap() = now;
    }

    fn side(self: &Arc<Self>, from: u8, reaches: &[u8]) -> Arc<dyn AskAuthority> {
        let reaches = reaches.iter().copied().map(host).collect();
        Arc::new(Side { fabric: Arc::clone(self), from: host(from), reaches })
    }

    async fn takes(self: &Arc<Self>, from: u8, reaches: &[u8], known: u64) -> FabricResult<Taken> {
        take_lease(&self.side(from, reaches), &key(), &[host(1), host(2), host(3)], token(known), TTL_MS).await
    }

    async fn renews(self: &Arc<Self>, from: u8, reaches: &[u8], seq: u64) -> Result<BootTime, NotRenewed> {
        renew_lease(&self.side(from, reaches), &key(), &[host(1), host(2), host(3)], token(seq), TTL_MS, None).await
    }
}

#[async_trait]
impl AskAuthority for Side {
    async fn ask(&self, authority: HostId, ask: LeaseAsk) -> FabricResult<LeaseVote> {
        if !self.reaches.contains(&authority) {
            return Err(FabricError::Transport("no answer in time".into()));
        }
        let now = *self.fabric.now.lock().unwrap();
        Ok(self.fabric.ledgers().get_mut(&authority).unwrap().vote(authority, self.from, &ask, now))
    }
}

#[tokio::test]
async fn a_minority_takes_no_lease_and_leaves_none_behind() {
    let fabric = Fabric::new();
    let refused = fabric.takes(1, &[1], 0).await;
    assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
    assert!(fabric.ledgers()[&host(1)].recorded(&key()).unwrap().is_released);
    fabric.takes(2, &[1, 2, 3], 0).await.unwrap();
}

#[tokio::test]
async fn a_split_leaves_the_lease_with_one_side_at_a_time() {
    let fabric = Fabric::new();
    let first = fabric.takes(1, &[1, 2, 3], 0).await.unwrap();
    // Host 1 is alone from here on, and the others wait until its lease has run out.
    fabric.takes(2, &[2, 3], first.token.seq).await.unwrap_err();
    fabric.set_now(run_out());
    let second = fabric.takes(2, &[2, 3], first.token.seq).await.unwrap();
    assert!(second.token > first.token);
    fabric.takes(1, &[1], first.token.seq).await.unwrap_err();
    // The split is over, and the authority that knows nothing of the second lease does not outvote the others.
    fabric.takes(1, &[1, 2, 3], first.token.seq).await.unwrap_err();
    assert_eq!(fabric.ledgers()[&host(3)].recorded(&key()).unwrap().holder, host(2));
}

#[tokio::test]
async fn a_host_that_heard_of_no_token_reads_it_from_a_quorum() {
    let fabric = Fabric::new();
    let first = fabric.takes(1, &[1, 2, 3], 41).await.unwrap();
    fabric.set_now(run_out());
    let second = fabric.takes(2, &[2, 3], 0).await.unwrap();
    assert!(second.token > first.token, "{second:?}");
}

#[tokio::test]
async fn a_holder_learns_whether_it_has_lost_its_lease_or_only_its_authorities() {
    let fabric = Fabric::new();
    let first = fabric.takes(1, &[1, 2, 3], 0).await.unwrap().token.seq;
    fabric.renews(1, &[1, 2], first).await.unwrap();
    let silent = fabric.renews(1, &[1], first).await.unwrap_err();
    assert!(!silent.is_lost, "the others may still renew it: {silent:?}");

    fabric.set_now(run_out());
    let second = fabric.takes(2, &[2, 3], first).await.unwrap();
    let lost = fabric.renews(1, &[1, 2, 3], first).await.unwrap_err();
    assert!(lost.is_lost);
    assert_eq!(lost.recorded.unwrap().token, second.token);

    // The microVM ran elsewhere in between, so the old token stays worth nothing after that host gave the lease back.
    release_lease(&fabric.side(2, &[2, 3]), &key(), &[host(1), host(2), host(3)], second.token).await;
    assert!(fabric.renews(1, &[1, 2, 3], first).await.unwrap_err().is_lost);
}

#[tokio::test]
async fn a_host_that_picks_other_authorities_asks_those_that_the_lease_has() {
    let fabric = Fabric::new();
    let first = fabric.takes(1, &[1, 2, 3], 0).await.unwrap();
    fabric.ledgers().insert(host(4), GrantLedger::default());
    fabric.set_now(run_out());
    let picked = [host(2), host(3), host(4)];
    let taken = take_lease(&fabric.side(4, &[1, 2, 3, 4]), &key(), &picked, token(0), TTL_MS).await.unwrap();
    assert_eq!(taken.authorities, [host(1), host(2), host(3)]);
    assert!(taken.token > first.token);
}
