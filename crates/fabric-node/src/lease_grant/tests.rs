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

fn of_three() -> Authorities {
    vec![host(1), host(2), host(3)].into()
}

fn token(seq: u64) -> FencingToken {
    FencingToken::new(0, seq)
}

/// When an authority that granted the lease at 0 ms gives it to another host.
fn run_out() -> BootTime {
    at(TTL_MS + LeaseTimingPolicy::default().epsilon_ms)
}

fn take_from(authorities: &[HostId], seq: u64) -> LeaseAsk {
    LeaseAsk::Take { key: key(), token: token(seq), ttl_ms: TTL_MS, authorities: authorities.to_vec().into(), successor: None, standby: None }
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
        authorities: vec![host(1), host(2), host(3)].into(),
        successor: Some(host(3)),
        standby: None,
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
        authorities: authorities.iter().copied().map(host).collect::<Vec<_>>().into(),
        successor: None,
        standby: None,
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
fn the_lease_of_a_volume_runs_out_with_two_hosts_too() {
    let volume = |seq| {
        let LeaseAsk::Take { token, ttl_ms, authorities, successor, standby, .. } = take_from(&[host(1), host(2)], seq) else { unreachable!() };
        let key = LeaseKey { kind: TargetKind::Volume, name: "app".into() };
        LeaseAsk::Take { key, token, ttl_ms, authorities, successor, standby }
    };
    let mut ledger = GrantLedger::default();
    assert_eq!(vote(&mut ledger, 2, &volume(1), at(0)), Verdict::Granted);
    assert_eq!(vote(&mut ledger, 1, &volume(2), at(1)), Verdict::Held);
    assert_eq!(vote(&mut ledger, 1, &volume(2), run_out()), Verdict::Granted);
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
fn the_standby_is_on_record_and_takes_nothing_early() {
    let LeaseAsk::Take { key, token, ttl_ms, authorities, successor, .. } = take(1) else { unreachable!() };
    let naming = LeaseAsk::Take { key: key.clone(), token, ttl_ms, authorities, successor, standby: Some(host(3)) };
    let mut ledger = granted();
    ledger.saved(ledger.snapshot().unwrap().0);
    assert_eq!(vote(&mut ledger, 2, &naming, at(1)), Verdict::Granted);
    assert_eq!(ledger.recorded(&key).unwrap().standby, Some(host(3)));
    assert!(ledger.has_unsaved(), "a restarted authority still knows it");
    assert_eq!(vote(&mut ledger, 3, &take(2), at(2)), Verdict::Held);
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
    for ask in [take(1), release(1), LeaseAsk::Read { key: key(), authorities: of_three() }] {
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
        take_lease(&self.side(from, reaches), &key(), &of_three(), token(known), TTL_MS).await
    }

    async fn renews(self: &Arc<Self>, from: u8, reaches: &[u8], seq: u64) -> Result<Renewed, NotRenewed> {
        renew_lease(&self.side(from, reaches), &key(), &of_three(), token(seq), TTL_MS, None, None).await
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
    release_lease(&fabric.side(2, &[2, 3]), &key(), &of_three(), second.token).await;
    assert!(fabric.renews(1, &[1, 2, 3], first).await.unwrap_err().is_lost);
}

#[tokio::test]
async fn a_host_that_picks_other_authorities_asks_those_that_the_lease_has() {
    let fabric = Fabric::new();
    let first = fabric.takes(1, &[1, 2, 3], 0).await.unwrap();
    fabric.ledgers().insert(host(4), GrantLedger::default());
    fabric.set_now(run_out());
    let picked = vec![host(2), host(3), host(4)].into();
    let taken = take_lease(&fabric.side(4, &[1, 2, 3, 4]), &key(), &picked, token(0), TTL_MS).await.unwrap();
    assert_eq!(taken.authorities, of_three());
    assert!(taken.token > first.token);
}

/// The authorities `current`, and those that the lease moves to.
fn moving(current: &[u8], next: &[u8]) -> Authorities {
    let hosts = |ids: &[u8]| ids.iter().copied().map(host).collect::<Vec<_>>();
    Authorities::from(hosts(current)).begin_move(hosts(next))
}

/// A fabric that host 1 began alone, with the lease of it, and that the hosts 2, 3 and 4 have joined.
async fn grown() -> Arc<Fabric> {
    let fabric = Fabric::new();
    fabric.ledgers().insert(host(4), GrantLedger::default());
    take_lease(&fabric.side(1, &[1]), &key(), &vec![host(1)].into(), token(0), TTL_MS).await.unwrap();
    fabric
}

#[tokio::test]
async fn a_lease_that_one_host_decided_on_moves_to_three_that_let_it_run_out() {
    let fabric = grown().await;
    let everybody = fabric.side(1, &[1, 2, 3, 4]);
    let joint = moving(&[1], &[2, 3, 4]);
    let begun = renew_lease(&everybody, &key(), &joint, token(2), TTL_MS, None, None).await.unwrap();
    assert!(begun.may_finish_move);
    let next = joint.finish_move().unwrap();
    renew_lease(&everybody, &key(), &next, token(3), TTL_MS, None, None).await.unwrap();

    let other = fabric.side(2, &[2, 3, 4]);
    take_lease(&other, &key(), &next, token(3), TTL_MS).await.unwrap_err();
    fabric.set_now(run_out());
    take_lease(&other, &key(), &next, token(3), TTL_MS).await.unwrap();
}

#[tokio::test]
async fn a_move_waits_for_all_of_the_next_authorities_and_until_then_the_old_ones_decide() {
    let fabric = grown().await;
    let joint = moving(&[1], &[2, 3, 4]);
    let begun = renew_lease(&fabric.side(1, &[1, 2, 3]), &key(), &joint, token(2), TTL_MS, None, None).await.unwrap();
    assert!(!begun.may_finish_move, "host 4 has not heard of it");
    // A lease that one host decided on does not run out, so those that it moves to cannot take it without the old one.
    fabric.set_now(run_out());
    let others = fabric.side(2, &[2, 3, 4]);
    for asked in [joint.clone(), vec![host(2), host(3), host(4)].into()] {
        take_lease(&others, &key(), &asked, token(2), TTL_MS).await.unwrap_err();
    }
    renew_lease(&fabric.side(1, &[1]), &key(), &joint, token(2), TTL_MS, None, None).await.unwrap();
}

/// The hosts `n` for which the bit `n - 1` of `mask` is set.
fn hosts_in(mask: u8) -> Vec<u8> {
    (1..=4).filter(|id| mask & (1 << (id - 1)) != 0).collect()
}

/// The steps that a holder can be in, each with those before it and the fewest hosts that heard of each of them.
fn chains() -> Vec<Vec<(Authorities, u8)>> {
    let first = (of_three(), 0b0111);
    let joint = moving(&[1, 2, 3], &[2, 3, 4]);
    let other = joint.begin_move(vec![host(1), host(2), host(4)]);
    let to = |step: Option<Authorities>| (step.unwrap(), 0);
    vec![
        vec![first.clone(), (joint.clone(), 0)],
        vec![first.clone(), (joint.clone(), 0b1110), to(joint.finish_move())],
        vec![first.clone(), (joint.clone(), 0b0011), (other.clone(), 0)],
        vec![first.clone(), (joint.clone(), 0b0011), (other.clone(), 0b1011), to(other.finish_move())],
        vec![first, (joint.clone(), 0b0011), (joint.cancel_move(), 0)],
    ]
}

/// A fabric in which host 1 has the lease and has taken every step of `chain` but the last.
async fn in_last_step(chain: &[(Authorities, u8)]) -> Arc<Fabric> {
    let fabric = Fabric::new();
    fabric.ledgers().insert(host(4), GrantLedger::default());
    let mut taken = chain[..chain.len() - 1].iter().zip(1..);
    let ((first, heard), _) = taken.next().unwrap();
    take_lease(&fabric.side(1, &hosts_in(*heard)), &key(), first, token(0), TTL_MS).await.unwrap();
    for ((step, heard), seq) in taken {
        renew_lease(&fabric.side(1, &hosts_in(*heard)), &key(), step, token(seq), TTL_MS, None, None).await.unwrap();
    }
    fabric
}

/// Whether host 9 gets the lease from `reaches` in any step of `chain`.
async fn rival_takes(fabric: &Arc<Fabric>, reaches: &[u8], chain: &[(Authorities, u8)]) -> bool {
    let mut taken = false;
    for (step, _) in chain {
        taken |= take_lease(&fabric.side(9, reaches), &key(), step, token(9), TTL_MS).await.is_ok();
    }
    taken
}

#[tokio::test]
async fn a_step_that_no_authority_has_heard_of_lets_nobody_take_the_lease_early() {
    for (n, chain) in chains().iter().enumerate() {
        let fabric = in_last_step(chain).await;
        assert!(!rival_takes(&fabric, &[1, 2, 3, 4], chain).await, "chain {n}");
    }
}

#[tokio::test]
async fn in_a_move_only_one_side_of_a_split_has_the_lease() {
    for (n, chain) in chains().iter().enumerate() {
        let (last, seq) = chain.iter().zip(1..).last().unwrap();
        for (heard, near) in (0..16).flat_map(|heard| (0..16).map(move |near| (heard, near))) {
            for is_holder_first in [true, false] {
                let fabric = in_last_step(chain).await;
                let holds = async |reaches: &[u8]| {
                    renew_lease(&fabric.side(1, reaches), &key(), &last.0, token(seq), TTL_MS, None, None).await.is_ok()
                };
                // It has a majority or not. From here on it counts only the authorities of this step.
                holds(&hosts_in(heard)).await;
                fabric.set_now(run_out());
                let (mine, theirs) = (hosts_in(near), hosts_in(!near));
                let (held, taken) = if is_holder_first {
                    (holds(&mine).await, rival_takes(&fabric, &theirs, chain).await)
                } else {
                    let taken = rival_takes(&fabric, &theirs, chain).await;
                    (holds(&mine).await, taken)
                };
                assert!(!(held && taken), "chain {n}, {heard:04b} {near:04b} {is_holder_first}");
            }
        }
    }
}

#[tokio::test]
async fn a_host_that_failed_to_take_the_lease_does_not_stop_a_move() {
    let fabric = in_last_step(&chains()[0]).await;
    let joint = moving(&[1, 2, 3], &[2, 3, 4]);
    assert!(!rival_takes(&fabric, &[4], &[(joint.clone(), 0)]).await);
    let everybody = fabric.side(1, &[1, 2, 3, 4]);
    let begun = renew_lease(&everybody, &key(), &joint, token(2), TTL_MS, None, None).await.unwrap();
    assert!(!begun.may_finish_move);
    assert_eq!(begun.highest, token(10));
    let again = renew_lease(&everybody, &key(), &joint, token(11), TTL_MS, None, None).await.unwrap();
    assert!(again.may_finish_move);
}

#[test]
fn an_authority_that_missed_a_move_takes_part_in_the_next_one() {
    // It has a lease of its own from before, which nothing ends.
    let mut ledger = GrantLedger::default();
    assert_eq!(vote(&mut ledger, 2, &take_from(&[host(1), host(2)], 1), at(0)), Verdict::Granted);
    let moved = Authorities::from(vec![host(1), host(2)]).begin_move(vec![host(2), host(3), host(4)]).finish_move().unwrap();
    let back = moved.begin_move(vec![host(1), host(2), host(3)]);
    let ask = LeaseAsk::Take { key: key(), token: token(9), ttl_ms: TTL_MS, authorities: back, successor: None, standby: None };
    assert_eq!(vote(&mut ledger, 3, &ask, at(1)), Verdict::Granted);
    assert_eq!(vote(&mut ledger, 2, &take_from(&[host(1), host(2)], 10), at(2)), Verdict::OtherAuthorities);
}

#[test]
fn a_host_refuses_authorities_that_contradict_what_it_heard_of() {
    let known = Authorities::from(vec![host(7)]);
    let ledger = GrantLedger::default();
    assert!(ledger.contradicts(&take(1), Some(&known)));
    assert!(!ledger.contradicts(&take(1), Some(&of_three())));
    assert!(!ledger.contradicts(&take(1), None));
    assert!(!granted().contradicts(&take(1), Some(&known)), "what it recorded itself counts");
}

#[tokio::test]
async fn a_read_names_the_holder_only_with_a_majority() {
    let fabric = Fabric::new();
    let read = async |from, reaches: &[u8]| {
        let lease = read_lease(&fabric.side(from, reaches), &key(), &of_three()).await;
        lease.map(|lease| lease.map(|lease| lease.holder))
    };
    assert_eq!(read(3, &[1, 2, 3]).await.unwrap(), None);
    let first = fabric.takes(1, &[1, 2], 0).await.unwrap();
    assert_eq!(read(3, &[1, 2, 3]).await.unwrap(), Some(host(1)), "one authority has not heard of it");
    read(3, &[1]).await.unwrap_err();
    read(3, &[2, 3]).await.unwrap_err();

    fabric.set_now(run_out());
    assert_eq!(read(3, &[1, 2, 3]).await.unwrap(), None);
    fabric.takes(2, &[2, 3], first.token.seq).await.unwrap();
    assert_eq!(read(3, &[1, 2, 3]).await.unwrap(), Some(host(2)), "the first authority has the old one");
}

#[tokio::test]
async fn a_read_follows_a_lease_to_its_later_authorities() {
    let fabric = Fabric::new();
    for id in 4..=6 {
        fabric.ledgers().insert(host(id), GrantLedger::default());
    }
    let everybody = fabric.side(1, &[1, 2, 3, 4, 5, 6]);
    fabric.takes(1, &[1, 2, 3], 0).await.unwrap();
    let joint = moving(&[1, 2, 3], &[4, 5, 6]);
    renew_lease(&everybody, &key(), &joint, token(2), TTL_MS, None, None).await.unwrap();
    let next = joint.finish_move().unwrap();
    renew_lease(&everybody, &key(), &next, token(3), TTL_MS, None, None).await.unwrap();
    // What the old ones have recorded runs out, but the lease is held.
    fabric.set_now(run_out());
    renew_lease(&everybody, &key(), &next, token(3), TTL_MS, None, None).await.unwrap();
    let lease = read_lease(&everybody, &key(), &of_three()).await.unwrap().unwrap();
    assert_eq!((lease.holder, lease.token), (host(1), token(3)));
    read_lease(&fabric.side(1, &[1, 2, 3]), &key(), &of_three()).await.unwrap_err();
}
