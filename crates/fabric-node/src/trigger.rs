//! Which host runs a workload for a trigger, such as a time, a change of files or a request from outside, when several hosts learn of it.
//!
//! The firings of a trigger have numbers that only rise. A host claims a firing with the lease of its trigger (see [`crate::lease_grant`]), runs it, and completes it. A host that is lost before it has completed the firing leaves a lease that runs out, and the next host that claims the firing runs it again. So a firing can run more than once until it is completed, and never afterwards.
//!
//! The generation of the fencing token is the number of the first firing that is not completed. A majority of the authorities has that recorded, so every later claim hears of it. There is one record for each trigger, however often it fires.

use std::sync::Arc;

use fabric_schema::lease::{FencingToken, TargetKind};
use fabric_traits::{FabricError, FabricResult};

use crate::lease_grant::{AskAuthority, Authorities, LeaseKey, Taken, release_lease, renew_lease, take_lease};

/// The lease of the trigger `name`.
#[must_use]
pub fn trigger_lease(name: &str) -> LeaseKey {
    LeaseKey { kind: TargetKind::Custom("trigger".into()), name: name.to_owned() }
}

/// A firing that this host alone may run, until its lease runs out.
#[derive(Debug)]
pub struct Claimed {
    key: LeaseKey,
    number: u64,
    taken: Taken,
    ttl_ms: u64,
}

/// Claim the firing `number` of the trigger with the lease `key` for `ttl_ms`. Returns `None` if that firing is completed, or a later one was claimed.
///
/// # Errors
///
/// `Denied` while another host has a firing of this trigger, or when no majority of `authorities` answers. The caller can ask again later.
pub async fn claim_firing(
    asker: &Arc<dyn AskAuthority>,
    key: LeaseKey,
    authorities: &Authorities,
    number: u64,
    ttl_ms: u64,
) -> FabricResult<Option<Claimed>> {
    let taken = take_lease(asker, &key, authorities, FencingToken::new(number, 0), ttl_ms).await?;
    if taken.token.persisted_gen > number {
        release_lease(asker, &key, &taken.authorities, taken.token).await;
        return Ok(None);
    }
    Ok(Some(Claimed { key, number, taken, ttl_ms }))
}

impl Claimed {
    /// Record that the firing has run, and let any host claim the next one.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities records it, as when the lease ran out and another host has it. The firing can then run again.
    pub async fn complete(self, asker: &Arc<dyn AskAuthority>) -> FabricResult<()> {
        let Self { key, number, taken, ttl_ms } = self;
        let next = number.checked_add(1).ok_or_else(|| {
            FabricError::InvalidState(format!("the trigger '{}' has no firing after {number}", key.name))
        })?;
        let completed = FencingToken::new(next, 0);
        renew_lease(asker, &key, &taken.authorities, completed, ttl_ms, None, None).await.map_err(|refused| {
            FabricError::Denied(format!("firing {number} of the trigger '{}' is not recorded as completed: {refused:?}", key.name))
        })?;
        release_lease(asker, &key, &taken.authorities, completed).await;
        Ok(())
    }
}
