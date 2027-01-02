//! Seam 5: the firing of a trigger that several hosts learn of runs on one of them, and again when that host is lost before the end. The authorities are the real ones, and the test moves their clock.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fabric_node::lease_grant::{AUTHORITIES, AskAuthority, Authorities, GrantLedger, LeaseAsk, LeaseVote, authorities_of};
use fabric_node::trigger::{Claimed, claim_firing, trigger_lease};
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};

const HOSTS: u8 = 5;
const TTL_MS: u64 = 5_000;
const TRIGGER: &str = "nightly";

struct Fabric {
    now: BootTime,
    ledgers: BTreeMap<HostId, GrantLedger>,
}

/// What the host `from` asks the authorities.
struct Asker {
    from: HostId,
    fabric: Arc<Mutex<Fabric>>,
}

#[async_trait]
impl AskAuthority for Asker {
    async fn ask(&self, authority: HostId, ask: LeaseAsk) -> FabricResult<LeaseVote> {
        let mut fabric = self.fabric.lock().unwrap();
        let now = fabric.now;
        Ok(fabric.ledgers.entry(authority).or_default().vote(authority, self.from, &ask, now))
    }
}

/// The hosts of a fabric, each with a majority of the authorities in reach.
struct Hosts(Arc<Mutex<Fabric>>);

impl Hosts {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Fabric { now: BootTime::from_millis(1), ledgers: BTreeMap::new() })))
    }

    fn authorities() -> Authorities {
        let members: BTreeSet<_> = (1..=HOSTS).map(|host| HostId([host; 32])).collect();
        authorities_of(&trigger_lease(TRIGGER), &members).unwrap().into()
    }

    /// Wait for the votes that a majority did not need, which would otherwise come at a later time of the test.
    async fn settle(&self) {
        while Arc::strong_count(&self.0) > 1 {
            tokio::task::yield_now().await;
        }
    }

    fn asker(&self, host: u8) -> Arc<dyn AskAuthority> {
        Arc::new(Asker { from: HostId([host; 32]), fabric: Arc::clone(&self.0) })
    }

    async fn claim(&self, host: u8, firing: u64) -> FabricResult<Option<Claimed>> {
        let claimed = claim_firing(&self.asker(host), trigger_lease(TRIGGER), &Self::authorities(), firing, TTL_MS).await;
        self.settle().await;
        claimed
    }

    async fn complete(&self, host: u8, claimed: Claimed) -> FabricResult<()> {
        let completed = claimed.complete(&self.asker(host)).await;
        self.settle().await;
        completed
    }

    fn pass(&self, ms: u64) {
        let mut fabric = self.0.lock().unwrap();
        fabric.now = fabric.now.saturating_add_ms(ms);
    }

    /// Start every authority again with what it has on its disk.
    fn restart_authorities(&self) {
        let mut fabric = self.0.lock().unwrap();
        let now = fabric.now;
        assert_eq!(fabric.ledgers.len(), AUTHORITIES);
        for ledger in fabric.ledgers.values_mut() {
            let dir = tempfile::tempdir().unwrap();
            GrantLedger::write(dir.path(), &ledger.snapshot().unwrap().1).unwrap();
            *ledger = GrantLedger::load(dir.path(), now).unwrap();
        }
    }

    /// No host gets to run `firing`.
    async fn assert_is_over(&self, firing: u64) {
        for host in 1..=HOSTS {
            let claimed = self.claim(host, firing).await.unwrap();
            assert!(claimed.is_none(), "host {host} runs firing {firing} again");
        }
    }
}

fn assert_refused<T: std::fmt::Debug>(outcome: FabricResult<T>) {
    assert!(matches!(outcome, Err(FabricError::Denied(_))), "{outcome:?}");
}

#[tokio::test]
async fn one_of_many_hosts_runs_a_firing_and_none_runs_it_again() {
    let hosts = Hosts::new();
    let mut claims = Vec::new();
    for host in 1..=HOSTS {
        if let Ok(Some(claimed)) = hosts.claim(host, 7).await {
            claims.push((host, claimed));
        }
    }
    let [(first, claimed)] = claims.try_into().unwrap();
    hosts.complete(first, claimed).await.unwrap();

    hosts.assert_is_over(7).await;
    hosts.assert_is_over(6).await;
    hosts.restart_authorities();
    hosts.pass(LeaseTimingPolicy::default().t_max_ms * 2);
    hosts.assert_is_over(7).await;

    // The next one waits for nobody.
    let next = hosts.claim(3, 8).await.unwrap().expect("nobody has run it");
    hosts.complete(3, next).await.unwrap();
    hosts.assert_is_over(8).await;
}

#[tokio::test]
async fn a_firing_runs_again_when_its_host_is_lost_before_the_end() {
    let hosts = Hosts::new();
    let lost = hosts.claim(1, 7).await.unwrap().expect("nobody has run it");
    hosts.pass(TTL_MS - 1);
    assert_refused(hosts.claim(2, 7).await);

    hosts.pass(1 + LeaseTimingPolicy::default().epsilon_ms);
    let again = hosts.claim(2, 7).await.unwrap().expect("its host did not complete it");
    // The first host was only slow. What it says does not end the run of the other one.
    assert_refused(hosts.complete(1, lost).await);
    assert_refused(hosts.claim(3, 7).await);
    hosts.complete(2, again).await.unwrap();
    hosts.assert_is_over(7).await;
}
