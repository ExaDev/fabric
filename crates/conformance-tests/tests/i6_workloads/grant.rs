//! I6: what a host has to ask before it has a lease. It counts requests and rounds, so a slow runner does not change the outcome.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fabric_node::lease_grant::{
    AUTHORITIES, AskAuthority, GrantLedger, LeaseAsk, LeaseKey, LeaseVote, authorities_of, take_lease,
};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{FencingToken, TargetKind};
use fabric_traits::FabricResult;

const TTL_MS: u64 = 10_000;

/// Every host of a fabric as an authority, and the requests of `from` that each has had.
struct Hosts {
    from: HostId,
    now: BootTime,
    ledgers: Mutex<BTreeMap<HostId, GrantLedger>>,
    asked: Mutex<BTreeMap<HostId, usize>>,
}

#[async_trait]
impl AskAuthority for Hosts {
    async fn ask(&self, authority: HostId, ask: LeaseAsk) -> FabricResult<LeaseVote> {
        *self.asked.lock().unwrap().entry(authority).or_default() += 1;
        Ok(self.ledgers.lock().unwrap().entry(authority).or_default().vote(authority, self.from, &ask, self.now))
    }
}

fn members(size: u8) -> BTreeSet<HostId> {
    (1..=size).map(|n| HostId([n; 32])).collect()
}

/// How often each host was asked before `from` had the lease that `ledgers` know of, and those ledgers afterwards.
async fn grant(from: u8, size: u8, ledgers: BTreeMap<HostId, GrantLedger>, now: BootTime) -> (Vec<usize>, BTreeMap<HostId, GrantLedger>) {
    let key = LeaseKey { kind: TargetKind::ComputeSession, name: "app".into() };
    let picked = authorities_of(&key, &members(size)).unwrap();
    let authorities = picked.clone().into();
    let hosts = Arc::new(Hosts { from: HostId([from; 32]), now, ledgers: Mutex::new(ledgers), asked: Mutex::default() });
    let asker: Arc<dyn AskAuthority> = hosts.clone();
    take_lease(&asker, &key, &authorities, FencingToken::new(0, 0), TTL_MS).await.unwrap();
    // The vote that the majority did not need is on its way still.
    drop(asker);
    while Arc::strong_count(&hosts) > 1 {
        tokio::task::yield_now().await;
    }
    let asked = std::mem::take(&mut *hosts.asked.lock().unwrap());
    assert!(asked.keys().all(|host| picked.contains(host)), "a host that is no authority was asked");
    let ledgers = std::mem::take(&mut *hosts.ledgers.lock().unwrap());
    (asked.into_values().collect(), ledgers)
}

#[tokio::test]
async fn a_grant_asks_three_hosts_once_whatever_the_size_of_the_fleet() {
    for size in [3, 4, 16, 250] {
        let (asked, _) = grant(1, size, BTreeMap::new(), BootTime::from_millis(1)).await;
        assert_eq!(asked, [1; AUTHORITIES], "a fleet of {size}");
    }
}

#[tokio::test]
async fn a_host_that_knows_no_earlier_lease_needs_one_round_more() {
    for size in [3, 250] {
        let start = BootTime::from_millis(1);
        let (_, ledgers) = grant(1, size, BTreeMap::new(), start).await;
        let (asked, _) = grant(2, size, ledgers, start.saturating_add_ms(2 * TTL_MS)).await;
        assert_eq!(asked, [2; AUTHORITIES], "a fleet of {size}");
    }
}
