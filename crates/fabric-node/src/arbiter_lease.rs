//! Which host arbitrates the gangs and the device slots of a site.
//!
//! [`FabricDaemon::take_arbiter`] takes the lease of that, which a majority of its authorities grants. `arbiter_epoch` is the sequence number of its token, so no two hosts have the same one, and the hosts that hold the capacity and the devices refuse an arbiter once they follow a later one.

use std::collections::BTreeSet;
use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{FencingToken, TargetKind};
use fabric_sched::ArbiterClaim;
use fabric_sched::gang_lock::gang_arbiter;
use fabric_traits::{FabricError, FabricResult};

use crate::daemon::FabricDaemon;
use crate::failover::DEFAULT_VM_LEASE_TTL_MS;
use crate::held_lease::HeldLease;
use crate::host_scheduler::SITE;
use crate::lease_grant::{LeaseKey, read_lease};

/// How long to wait before asking again for the lease that another arbiter has.
const ARBITER_RETRY: Duration = Duration::from_millis(250);

pub(crate) fn arbiter_key(site_id: &str) -> LeaseKey {
    LeaseKey { kind: TargetKind::Custom("gang_arbiter".into()), name: site_id.to_owned() }
}

/// The lease with which this host arbitrates a site. One that is dropped without [`Self::give_back`] runs out.
pub struct ArbiterLease {
    host: HostId,
    lease: HeldLease,
}

impl ArbiterLease {
    /// The epoch to reserve a gang or to open the stub of a device with, right after this. It stays the same as long as this host has the lease.
    ///
    /// # Errors
    ///
    /// `Denied` when the lease has run out, so another host may arbitrate the site.
    pub fn epoch(&self) -> FabricResult<u64> {
        if !self.lease.is_valid() {
            return Err(FabricError::Denied("another host may arbitrate the site by now".into()));
        }
        Ok(self.lease.token().seq)
    }

    /// The claim to reserve a gang with, for `reservation_ttl_ms`.
    ///
    /// # Errors
    ///
    /// Those of [`Self::epoch`].
    pub fn claim(&self, reservation_ttl_ms: u64) -> FabricResult<ArbiterClaim> {
        Ok(ArbiterClaim { arbiter: self.host, arbiter_epoch: self.epoch()?, reservation_ttl_ms })
    }

    /// Renew the lease if it is due. Returns whether this host still arbitrates the site. Whoever goes on for longer than a few seconds calls this every second.
    pub async fn keep(&mut self) -> bool {
        self.lease.keep().await
    }

    /// Let another host arbitrate the site.
    pub async fn give_back(self) {
        self.lease.give_back().await;
    }
}

impl FabricDaemon {
    /// Arbitrate the site `site_id`, which has `hosts`, unless another host does.
    ///
    /// The scheduler takes a claim only from the host that rendezvous hashing ranks first in its epoch. So this host raises the token that it was granted to the next epoch in which that is itself.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities grants the lease, and `InvalidState` when this host is not one of `hosts`.
    pub async fn take_arbiter(&self, site_id: &str, hosts: &BTreeSet<HostId>) -> FabricResult<ArbiterLease> {
        let host = self.identity.host_id;
        if !hosts.contains(&host) {
            return Err(FabricError::InvalidState(format!("this host is not in the site '{site_id}'")));
        }
        let mut lease = HeldLease::take(self, arbiter_key(site_id), FencingToken::new(0, 0)).await?;
        let granted = lease.token();
        let is_mine = |epoch: &u64| gang_arbiter(site_id, *epoch, hosts.iter().copied()) == Some(host);
        let epoch = (granted.seq..=u64::MAX).find(is_mine);
        let raised = match epoch {
            Some(epoch) if epoch == granted.seq => Ok(()),
            Some(epoch) => lease.raise(FencingToken { seq: epoch, ..granted }).await,
            None => Err(FabricError::InvalidState(format!("the site '{site_id}' has no epoch left"))),
        };
        match raised {
            Ok(()) => Ok(ArbiterLease { host, lease }),
            Err(e) => {
                lease.give_back().await;
                Err(e)
            }
        }
    }

    /// Become the arbiter of the fleet. Another one, even if its host has gone, has the lease for no longer than its time to live. The caller has [`crate::gang::Gangs::arbitrating`].
    pub(crate) async fn wait_for_arbiter(&self) -> FabricResult<ArbiterLease> {
        let mut site = self.authorized_peers.all();
        site.insert(self.identity.host_id);
        let started = BootTime::now();
        loop {
            match self.take_arbiter(SITE, &site).await {
                Err(FabricError::Denied(_)) if BootTime::now().saturating_sub_ms(started) < DEFAULT_VM_LEASE_TTL_MS => {
                    tokio::time::sleep(ARBITER_RETRY).await;
                }
                taken => return taken,
            }
        }
    }

    /// Check that `host` arbitrates the site `site_id` in `arbiter_epoch`. A host that holds capacity or a device asks this before it follows an epoch, because one that nobody was granted would shut out every arbiter after it.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities says so.
    pub(crate) async fn check_arbiter(&self, site_id: &str, host: HostId, arbiter_epoch: u64) -> FabricResult<()> {
        let key = arbiter_key(site_id);
        let authorities = match self.vm_leases.decided(&key) {
            Some(decided) => decided.authorities,
            None => self.wanted_authorities(&key)?.into(),
        };
        let lease = read_lease(&self.lease_asker(), &key, &authorities).await?;
        if lease.is_some_and(|lease| lease.holder == host && lease.token.seq == arbiter_epoch) {
            return Ok(());
        }
        Err(FabricError::Denied(format!("the sender does not arbitrate the site '{site_id}' in epoch {arbiter_epoch}")))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use fabric_sched::gang_lock::HostGangLocks;
    use super::*;
    use crate::daemon::tests::enrolled_pair;
    use crate::vm_lease::tests::{split, three_hosts, until};

    #[tokio::test]
    async fn a_minority_neither_becomes_nor_stays_the_arbiter() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b, c] = &three_hosts(dir.path()).await;
        let site: BTreeSet<HostId> = [a, b, c].map(|host| host.identity.host_id).into();
        let first = a.take_arbiter(SITE, &site).await.unwrap();
        let old = first.claim(1_000).unwrap();
        assert!(matches!(b.take_arbiter(SITE, &site).await.map(drop), Err(FabricError::Denied(_))));

        split(a, &[b, c], true);
        until("the majority has an arbiter", async || b.take_arbiter(SITE, &site).await.is_ok()).await;
        assert!(matches!(first.epoch(), Err(FabricError::Denied(_))));
        a.take_arbiter(SITE, &site).await.map(drop).unwrap_err();
        let later = b.vm_leases.decided(&arbiter_key(SITE)).unwrap().token.seq;
        assert!(later > old.arbiter_epoch);

        // A host that follows the new arbiter takes nothing from the old one, even if that did not look at its lease again.
        let mut locks = HostGangLocks::default();
        locks.follow(old.arbiter_epoch, BootTime::now()).unwrap();
        locks.follow(later, BootTime::now()).unwrap();
        assert!(matches!(locks.follow(old.arbiter_epoch, BootTime::now()), Err(FabricError::StaleFence { .. })));
    }

    #[tokio::test]
    async fn the_scheduler_accepts_every_arbiter_in_its_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(dir.path()).await;
        let site: BTreeSet<HostId> = [a, b].map(|host| host.identity.host_id).into();
        let mut last = 0;
        for host in [a, b, a, a, b, b] {
            let lease = host.take_arbiter(SITE, &site).await.unwrap();
            let claim = lease.claim(1_000).unwrap();
            assert_eq!(claim.arbiter, host.identity.host_id);
            assert_eq!(gang_arbiter(SITE, claim.arbiter_epoch, site.iter().copied()), Some(claim.arbiter));
            assert!(claim.arbiter_epoch > last);
            last = claim.arbiter_epoch;
            lease.give_back().await;
        }
    }

    #[tokio::test]
    async fn only_a_host_of_the_site_arbitrates_it() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(dir.path()).await;
        let refused = a.take_arbiter(SITE, &[b.identity.host_id].into()).await.map(drop);
        assert!(matches!(refused, Err(FabricError::InvalidState(_))));
    }
}
