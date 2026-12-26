//! `(arbiter_epoch, reservation_ttl)` locks that hold the capacity of a gang on every member host until the gang starts (Architecture Section 3, Layer 3).

use std::collections::BTreeMap;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::FencingToken;
use fabric_traits::{FabricError, FabricResult};

use crate::admission::{Demand, GrantId};

/// The host that arbitrates gangs of `site_id` in `arbiter_epoch`: the one of `hosts` that rendezvous hashing ranks first.
///
/// Every host that knows the same members of the site finds the same one, without a message.
pub fn gang_arbiter(
    site_id: &str,
    arbiter_epoch: u64,
    hosts: impl IntoIterator<Item = HostId>,
) -> Option<HostId> {
    hosts.into_iter().max_by_key(|host| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"fabric/gang_arbiter/v1");
        hasher.update(&arbiter_epoch.to_le_bytes());
        hasher.update(&host.0);
        hasher.update(site_id.as_bytes());
        (*hasher.finalize().as_bytes(), *host)
    })
}

/// Capacity that one host holds for one member of a gang.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GangLock {
    pub arbiter_epoch: u64,
    /// End of `reservation_ttl` on the boot clock of the host that holds the lock.
    pub expires_at: BootTime,
    pub demand: Demand,
    pub grant: Option<GrantId>,
}

/// The gang locks of one host.
///
/// Every time passed to it is one of its own boot clock.
#[derive(Debug, Clone, Default)]
pub struct HostGangLocks {
    /// The highest `arbiter_epoch` that this host has heard of. An arbiter of an earlier one has been replaced.
    arbiter_epoch: u64,
    locks: BTreeMap<[u8; 16], GangLock>,
}

impl HostGangLocks {
    /// Follow the arbiter of `arbiter_epoch`. Fails with `StaleFence` when the host follows a later one.
    ///
    /// A later epoch drops the locks of the earlier ones, because their arbiter can no longer commit them. Locks that have expired at `now` go as well.
    pub fn follow(&mut self, arbiter_epoch: u64, now: BootTime) -> FabricResult<()> {
        self.check_epoch(arbiter_epoch)?;
        self.arbiter_epoch = arbiter_epoch;
        self.locks
            .retain(|_, lock| lock.arbiter_epoch == arbiter_epoch && now < lock.expires_at);
        Ok(())
    }

    /// Check that the host follows no later arbiter than that of `arbiter_epoch`.
    pub fn check_epoch(&self, arbiter_epoch: u64) -> FabricResult<()> {
        if arbiter_epoch < self.arbiter_epoch {
            let token = |persisted_gen| FencingToken {
                persisted_gen,
                seq: 0,
            };
            return Err(FabricError::StaleFence {
                have: token(self.arbiter_epoch),
                incoming: token(arbiter_epoch),
            });
        }
        Ok(())
    }

    /// The locks that have not expired at `now`, except that of `gang_id`.
    pub fn held(&self, now: BootTime, except: Option<[u8; 16]>) -> impl Iterator<Item = &GangLock> {
        self.locks
            .iter()
            .filter(move |(gang_id, lock)| Some(**gang_id) != except && now <= lock.expires_at)
            .map(|(_, lock)| lock)
    }

    /// Lock capacity for `gang_id`, in place of an earlier lock of the same gang. The caller has checked that the host has the room.
    pub fn lock(&mut self, gang_id: [u8; 16], lock: GangLock, now: BootTime) -> FabricResult<()> {
        self.follow(lock.arbiter_epoch, now)?;
        self.locks.insert(gang_id, lock);
        Ok(())
    }

    /// The lock of `gang_id` that the arbiter of `arbiter_epoch` may turn into a placement at `now`.
    ///
    /// Fails with `StaleFence` for an earlier arbiter, and with `NotFound` when the host holds no lock for the gang or it has expired, because another workload may have the room by then.
    pub fn locked(
        &self,
        gang_id: [u8; 16],
        arbiter_epoch: u64,
        now: BootTime,
    ) -> FabricResult<&GangLock> {
        self.check_epoch(arbiter_epoch)?;
        self.locks
            .get(&gang_id)
            .filter(|lock| lock.arbiter_epoch == arbiter_epoch && now < lock.expires_at)
            .ok_or_else(|| FabricError::NotFound("the host holds no live lock for the gang".into()))
    }

    /// Give up the lock of `gang_id`, if there is one. Fails with `StaleFence` for an earlier arbiter, so that a late release does not undo the lock of its successor.
    pub fn release(&mut self, gang_id: [u8; 16], arbiter_epoch: u64) -> FabricResult<()> {
        self.check_epoch(arbiter_epoch)?;
        self.locks.remove(&gang_id);
        Ok(())
    }
}
