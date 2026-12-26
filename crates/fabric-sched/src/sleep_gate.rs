//! Which hosts may sleep without taking a quorum, the vault, a stripe or a root pointer below what it needs (Architecture Section 3, Layer 3 (2d)).

use std::collections::{BTreeMap, BTreeSet};

use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::identity::HostId;
use fabric_schema::lease::FencingToken;
use fabric_traits::{FabricError, FabricResult};

/// State of one replica of a root pointer on its HRW ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootReplicaState {
    Active,
    Dormant,
    /// It holds no root pointer any more, so it counts towards no quorum.
    Deleted,
}

/// The replicas of one root pointer, written to `w` of `n`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootReplicas {
    pub n: usize,
    pub w: usize,
    pub replicas: BTreeMap<HostId, RootReplicaState>,
}

/// The hosts that hold a shard of one `(k, m)` stripe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeShards {
    pub k: usize,
    pub holders: BTreeSet<HostId>,
}

/// What has to stay awake.
///
/// The sets name hosts that are asleep or can be reached. A host that is down is in none of them, because it cannot stand in for one that goes to sleep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AwakeRequirements {
    pub voters: BTreeSet<HostId>,
    pub t_quorum: usize,
    pub vault_holders: BTreeSet<HostId>,
    pub t_vault: usize,
    pub stripes: Vec<StripeShards>,
    pub roots: Vec<RootReplicas>,
    /// The present time on the boot clock of each host. A garbage-collection hold ends on the clock of the host that it is on, and no other clock can be compared with it.
    pub host_clocks: BTreeMap<HostId, BootTime>,
}

/// The sleeping hosts that the control quorum has recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SleepState {
    sleep_epoch: u64,
    sleeping: BTreeSet<HostId>,
    /// `gc_amnesia_until` of each host that has resumed, on its own boot clock.
    gc_holds: BTreeMap<HostId, BootTime>,
}

/// Hosts to put to sleep, valid only for the [`SleepState`] that it was made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SleepProposal {
    pub sleep_epoch: u64,
    pub hosts: BTreeSet<HostId>,
}

impl SleepState {
    /// Raised by each change, so that a proposal made before the change can be told from one made after it.
    pub const fn sleep_epoch(&self) -> u64 {
        self.sleep_epoch
    }

    pub const fn sleeping(&self) -> &BTreeSet<HostId> {
        &self.sleeping
    }

    /// Record that the hosts of `proposal` go to sleep.
    ///
    /// The requirements are those of this moment, and they are checked again, because voters, shards and replicas move without raising `sleep_epoch`. Fails with `StaleFence` when the state has changed since the proposal, and otherwise as [`SleepGate::admit`] does. The state is unchanged after a failure.
    pub fn commit(&mut self, proposal: &SleepProposal, required: &AwakeRequirements) -> FabricResult<()> {
        if proposal.sleep_epoch != self.sleep_epoch {
            let token = |persisted_gen| FencingToken { persisted_gen, seq: 0 };
            return Err(FabricError::StaleFence {
                have: token(self.sleep_epoch),
                incoming: token(proposal.sleep_epoch),
            });
        }
        let mut gate = SleepGate::new(self, required)?;
        proposal.hosts.iter().try_for_each(|host| gate.admit(*host))?;
        self.sleeping.extend(&proposal.hosts);
        self.sleep_epoch += 1;
        Ok(())
    }

    /// Record that `host` has started or resumed at `t_resume_boot` on its own boot clock, and return the `gc_amnesia_until` that its shards hold to.
    ///
    /// A host that was down or asleep missed the roots written meanwhile, so it must neither collect chunks nor go back to sleep before then.
    pub fn resume(
        &mut self,
        host: HostId,
        t_resume_boot: BootTime,
        policy: &LeaseTimingPolicy,
    ) -> FabricResult<BootTime> {
        let hold = policy.gc_amnesia_until(t_resume_boot)?;
        self.sleeping.remove(&host);
        self.gc_holds.insert(host, hold);
        self.sleep_epoch += 1;
        Ok(hold)
    }
}

/// Admits hosts to sleep one after another. Each one counts as asleep for those after it.
#[derive(Debug, Clone)]
pub struct SleepGate<'a> {
    state: &'a SleepState,
    required: &'a AwakeRequirements,
    admitted: BTreeSet<HostId>,
}

impl<'a> SleepGate<'a> {
    /// Fails with `InvalidState` for a root pointer whose write quorum is not between one and its number of replicas.
    pub fn new(state: &'a SleepState, required: &'a AwakeRequirements) -> FabricResult<Self> {
        if let Some(root) = required.roots.iter().find(|root| root.w == 0 || root.w > root.n) {
            return Err(FabricError::InvalidState(format!(
                "a root pointer cannot be written to {} of {} replicas",
                root.w, root.n
            )));
        }
        Ok(Self { state, required, admitted: BTreeSet::new() })
    }

    /// Whether `host` is asleep or has been admitted by this gate.
    pub fn is_asleep(&self, host: &HostId) -> bool {
        self.state.sleeping.contains(host) || self.admitted.contains(host)
    }

    /// Check that `host` can go to sleep on top of every host that is asleep or admitted. Fails with `Denied` and the first requirement that would no longer hold.
    pub fn check(&self, host: HostId) -> FabricResult<()> {
        if let Some(until) = self.state.gc_holds.get(&host) {
            if self.required.host_clocks.get(&host).is_none_or(|now| now < until) {
                return Err(FabricError::Denied(
                    "the host holds back garbage collection after a resume".into(),
                ));
            }
        }
        let awake = |h: &HostId| *h != host && !self.is_asleep(h);
        let keep = |what: &str, awake: usize, needed: usize| {
            if awake >= needed {
                Ok(())
            } else {
                Err(FabricError::Denied(format!("sleep leaves {awake} {what} awake of {needed} needed")))
            }
        };
        let required = self.required;
        keep("voters", required.voters.iter().filter(|h| awake(h)).count(), required.t_quorum)?;
        keep(
            "vault shareholders",
            required.vault_holders.iter().filter(|h| awake(h)).count(),
            required.t_vault,
        )?;
        for stripe in &required.stripes {
            keep("shards of a stripe", stripe.holders.iter().filter(|h| awake(h)).count(), stripe.k + 1)?;
        }
        for root in &required.roots {
            let replicas = root
                .replicas
                .iter()
                .filter(|(h, state)| **state != RootReplicaState::Deleted && awake(h))
                .count();
            keep("replicas of a root pointer", replicas, root.w.max(root.n - root.w + 1))?;
        }
        Ok(())
    }

    /// Admit `host` when [`Self::check`] passes.
    pub fn admit(&mut self, host: HostId) -> FabricResult<()> {
        self.check(host)?;
        self.admitted.insert(host);
        Ok(())
    }

    /// The admitted hosts, for [`SleepState::commit`].
    pub fn into_proposal(self) -> SleepProposal {
        SleepProposal { sleep_epoch: self.state.sleep_epoch, hosts: self.admitted }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(v: u8) -> HostId {
        HostId([v; 32])
    }

    fn hosts(range: std::ops::RangeInclusive<u8>) -> BTreeSet<HostId> {
        range.map(h).collect()
    }

    fn root(n: usize, w: usize, replicas: &[(u8, RootReplicaState)]) -> RootReplicas {
        RootReplicas { n, w, replicas: replicas.iter().map(|(v, state)| (h(*v), *state)).collect() }
    }

    /// The hosts that the gate admits when 1 to 5 ask in this order.
    fn admitted(required: &AwakeRequirements) -> Vec<u8> {
        let state = SleepState::default();
        let mut gate = SleepGate::new(&state, required).unwrap();
        (1..=5).filter(|v| gate.admit(h(*v)).is_ok()).collect()
    }

    #[test]
    fn each_requirement_alone_limits_the_hosts_that_sleep() {
        use RootReplicaState::{Active, Deleted, Dormant};
        let five = hosts(1..=5);
        let none = AwakeRequirements::default;
        assert_eq!(admitted(&none()), [1, 2, 3, 4, 5]);
        assert_eq!(admitted(&AwakeRequirements { voters: five.clone(), t_quorum: 3, ..none() }), [1, 2]);
        assert_eq!(admitted(&AwakeRequirements { vault_holders: five.clone(), t_vault: 4, ..none() }), [1]);
        // One shard more than the stripe needs to be read.
        let stripes = vec![StripeShards { k: 3, holders: five }];
        assert_eq!(admitted(&AwakeRequirements { stripes, ..none() }), [1]);

        let of_roots = |n, w, replicas: &[(u8, RootReplicaState)]| {
            admitted(&AwakeRequirements { roots: vec![root(n, w, replicas)], ..none() })
        };
        let all_active = [1, 2, 3, 4, 5].map(|v| (v, Active));
        // Five replicas written to four leave a read quorum of two, so the write quorum decides, and the other way round.
        assert_eq!(of_roots(5, 4, &all_active), [1]);
        assert_eq!(of_roots(5, 2, &all_active), [1]);
        assert_eq!(of_roots(5, 3, &all_active), [1, 2]);
        assert_eq!(of_roots(5, 3, &[(1, Active), (2, Dormant), (3, Dormant), (4, Active), (5, Active)]), [1, 2]);
        // Host 5 holds a deleted replica, so it can sleep and it cannot stand in for the others.
        assert_eq!(of_roots(5, 3, &[(1, Active), (2, Active), (3, Active), (4, Active), (5, Deleted)]), [1, 5]);
    }

    #[test]
    fn hosts_that_already_sleep_count_against_the_next_proposal() {
        let required = AwakeRequirements { voters: hosts(1..=5), t_quorum: 3, ..Default::default() };
        let mut state = SleepState::default();
        let propose = |state: &SleepState, host| {
            let mut gate = SleepGate::new(state, &required).unwrap();
            gate.admit(host).map(|()| gate.into_proposal())
        };
        let first = propose(&state, h(1)).unwrap();
        let second = propose(&state, h(2)).unwrap();
        state.commit(&first, &required).unwrap();
        // Made from the same state as the first, it does not know that a host sleeps already.
        assert!(matches!(state.commit(&second, &required), Err(FabricError::StaleFence { .. })));
        let second = propose(&state, h(2)).unwrap();
        state.commit(&second, &required).unwrap();
        assert!(matches!(propose(&state, h(3)), Err(FabricError::Denied(_))));
        assert_eq!(*state.sleeping(), hosts(1..=2));
    }

    #[test]
    fn a_commit_checks_the_requirements_of_its_own_moment() {
        let mut state = SleepState::default();
        let planned = AwakeRequirements { voters: hosts(1..=4), t_quorum: 3, ..Default::default() };
        let mut gate = SleepGate::new(&state, &planned).unwrap();
        gate.admit(h(1)).unwrap();
        let proposal = gate.into_proposal();
        let voter_lost = AwakeRequirements { voters: hosts(1..=3), ..planned.clone() };
        assert!(matches!(state.commit(&proposal, &voter_lost), Err(FabricError::Denied(_))));
        assert_eq!(state, SleepState::default());
        state.commit(&proposal, &planned).unwrap();
    }

    #[test]
    fn a_resumed_host_stays_awake_until_its_own_clock_passes_the_hold() {
        let policy = LeaseTimingPolicy::default();
        let mut state = SleepState::default();
        let resumed_at = BootTime::from_millis(1_000);
        let hold = state.resume(h(1), resumed_at, &policy).unwrap();
        assert_eq!(hold, resumed_at.checked_add_ms(policy.t_gc_grace_ms).unwrap());

        let admits = |clocks: &[(u8, BootTime)]| {
            let required = AwakeRequirements {
                host_clocks: clocks.iter().map(|(v, now)| (h(*v), *now)).collect(),
                ..Default::default()
            };
            SleepGate::new(&state, &required).unwrap().check(h(1)).is_ok()
        };
        assert!(!admits(&[(1, resumed_at)]));
        assert!(!admits(&[(2, hold)]), "another host's clock ended the hold");
        assert!(admits(&[(1, hold)]));
    }

    #[test]
    fn a_resume_makes_the_proposals_before_it_stale() {
        let required = AwakeRequirements::default();
        let mut state = SleepState::default();
        let mut gate = SleepGate::new(&state, &required).unwrap();
        gate.admit(h(1)).unwrap();
        let proposal = gate.into_proposal();
        state.resume(h(2), BootTime::from_millis(1), &LeaseTimingPolicy::default()).unwrap();
        assert!(matches!(state.commit(&proposal, &required), Err(FabricError::StaleFence { .. })));
    }

    #[test]
    fn a_root_pointer_without_a_possible_write_quorum_is_refused() {
        let state = SleepState::default();
        for w in [0, 4] {
            let required = AwakeRequirements { roots: vec![root(3, w, &[])], ..Default::default() };
            assert!(SleepGate::new(&state, &required).is_err());
        }
    }
}
