//! A lease that this host has for a piece of work, whatever it is for.

use fabric_schema::clock::BootTime;
use fabric_schema::lease::FencingToken;
use fabric_traits::{FabricError, FabricResult};

use crate::daemon::FabricDaemon;
use crate::failover::DEFAULT_VM_LEASE_TTL_MS;
use crate::lease_grant::{Authorities, LeaseKey, Renewed, release_lease, renew_lease, take_lease};
use crate::vm_lease::{Decided, next_token};

/// The age from which a holder renews the lease. Two renewals can fail before it runs out.
const RENEW_AFTER_MS: u64 = 2_000;

/// One that is dropped without [`Self::give_back`] runs out.
pub(crate) struct HeldLease {
    daemon: FabricDaemon,
    key: LeaseKey,
    authorities: Authorities,
    token: FencingToken,
    asked_at: BootTime,
    /// The token that a majority granted first, before this host raised it.
    taken_with: FencingToken,
}

impl HeldLease {
    /// Take the lease `key` with a token above `known`, from the authorities that the members of the fabric call for by now.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities grants it.
    pub(crate) async fn take(daemon: &FabricDaemon, key: LeaseKey, known: FencingToken) -> FabricResult<Self> {
        let (authorities, known) = match daemon.vm_leases.decided(&key) {
            Some(decided) => (decided.authorities, decided.token.max(known)),
            None => (daemon.wanted_authorities(&key)?.into(), known),
        };
        let taken = take_lease(&daemon.lease_asker(), &key, &authorities, known, DEFAULT_VM_LEASE_TTL_MS).await?;
        let mut lease = Self {
            daemon: daemon.clone(),
            key,
            authorities: taken.authorities,
            token: taken.token,
            asked_at: taken.asked_at,
            taken_with: taken.token,
        };
        match lease.move_on().await {
            Ok(()) => Ok(lease),
            Err(e) => {
                lease.give_back().await;
                Err(e)
            }
        }
    }

    pub(crate) const fn token(&self) -> FencingToken {
        self.token
    }

    pub(crate) const fn taken_with(&self) -> FencingToken {
        self.taken_with
    }

    /// Whether no other host can have the lease yet.
    pub(crate) fn is_valid(&self) -> bool {
        self.age_ms() < DEFAULT_VM_LEASE_TTL_MS
    }

    /// Renew the lease if it is due. Returns whether this host still has it.
    pub(crate) async fn keep(&mut self) -> bool {
        self.age_ms() < RENEW_AFTER_MS || self.renew().await.is_ok() || self.is_valid()
    }

    /// Have the lease with the higher `token` from now on.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities agrees.
    pub(crate) async fn raise(&mut self, token: FencingToken) -> FabricResult<()> {
        self.token = token;
        self.renew().await?;
        self.tell_who_decides().await;
        Ok(())
    }

    pub(crate) async fn give_back(self) {
        release_lease(&self.daemon.lease_asker(), &self.key, &self.authorities, self.token).await;
    }

    fn age_ms(&self) -> u64 {
        BootTime::now().saturating_sub_ms(self.asked_at)
    }

    async fn renew(&mut self) -> FabricResult<Renewed> {
        let asker = self.daemon.lease_asker();
        let renewed = renew_lease(&asker, &self.key, &self.authorities, self.token, DEFAULT_VM_LEASE_TTL_MS, None, None)
            .await
            .map_err(|_| FabricError::Denied(format!("no majority lets this host keep the lease of '{}'", self.key.name)))?;
        self.asked_at = renewed.asked_at;
        Ok(renewed)
    }

    /// Move the lease to the authorities that the members of the fabric call for, as far as those answer.
    async fn move_on(&mut self) -> FabricResult<()> {
        let mut renewed = if self.authorities.next.is_some() {
            self.renew().await?
        } else {
            Renewed { asked_at: self.asked_at, may_finish_move: false, highest: self.token }
        };
        while let Some(step) = self.daemon.next_step(&self.key, &self.authorities, self.token, &renewed).await? {
            (self.authorities, self.token) = (step, next_token(&self.key.name, renewed.highest)?);
            renewed = self.renew().await?;
        }
        self.tell_who_decides().await;
        Ok(())
    }

    /// The other hosts hear of it by gossip.
    async fn tell_who_decides(&self) {
        let decided = Decided { authorities: self.authorities.clone(), token: self.token };
        self.daemon.vm_leases.learn(vec![(self.key.clone(), decided)]).await;
    }
}
