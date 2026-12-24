//! Fencing thresholds of `ha_mode = shadow_live`, derived from the witness lease `T_max_shadow`.
//!
//! Exactly one of the primary and its shadow may write. The primary fences itself first, then the witness marks its lease stale, and only then may the shadow be promoted:
//!
//! ```text
//! T_fence_primary < T_witness_stale < T_max_shadow + epsilon <= T_shadow_promote
//! ```
//!
//! The order holds in real time because the anchors are conservative. The primary counts from the moment it sent the last renewal that was acknowledged, and the witness counts from the moment it sent that grant, which is later.

use crate::clock::BootTime;
use crate::SchemaError;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

/// `T_max_shadow + epsilon` stays below this limit, so that promotion can finish within a recovery time of one second.
pub const SHADOW_RECOVERY_LIMIT_MS: u64 = 1_000;

/// Renewals sent within one `T_max_shadow`.
const RENEWALS_PER_LEASE: u64 = 10;
/// Share of `T_max_shadow` after which the primary fences itself.
const FENCE_PRIMARY_PERCENT: u64 = 70;
/// Share of `T_max_shadow` after which the witness marks its lease stale.
const WITNESS_STALE_PERCENT: u64 = 85;

/// Thresholds in milliseconds. Take them from [`ShadowTiming::derive`], or pass thresholds from elsewhere through [`ShadowTiming::validate`] before use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct ShadowTiming {
    /// Longest lease that the witness grants the primary (`T_max_shadow`).
    #[n(1)]
    pub t_max_shadow_ms: u64,
    /// Allowance for clock skew and actuation jitter.
    #[n(2)]
    pub epsilon_ms: u64,
    /// Time between two renewals.
    #[n(3)]
    pub renewal_interval_ms: u64,
    /// Time after the last acknowledged `t_req_send_boot` at which the primary fences itself.
    #[n(4)]
    pub t_fence_primary_ms: u64,
    /// Time after the witness's last `t_send_boot` at which it marks the lease stale.
    #[n(5)]
    pub t_witness_stale_ms: u64,
    /// Time after the witness's last `t_send_boot` at which the shadow may be promoted.
    #[n(6)]
    pub t_shadow_promote_ms: u64,
}

impl ShadowTiming {
    /// Derive every threshold from `t_max_shadow_ms` and `epsilon_ms`.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::validate`]: `T_max_shadow` is too short for the thresholds to stay apart, or `T_max_shadow + epsilon` reaches [`SHADOW_RECOVERY_LIMIT_MS`].
    pub fn derive(t_max_shadow_ms: u64, epsilon_ms: u64) -> Result<Self, SchemaError> {
        let share = |percent: u64| t_max_shadow_ms.saturating_mul(percent) / 100;
        let timing = Self {
            t_max_shadow_ms,
            epsilon_ms,
            renewal_interval_ms: t_max_shadow_ms / RENEWALS_PER_LEASE,
            t_fence_primary_ms: share(FENCE_PRIMARY_PERCENT),
            t_witness_stale_ms: share(WITNESS_STALE_PERCENT),
            t_shadow_promote_ms: t_max_shadow_ms.saturating_add(epsilon_ms),
        };
        timing.validate()?;
        Ok(timing)
    }

    /// Check the order of the thresholds.
    ///
    /// # Errors
    ///
    /// [`SchemaError::ShadowTiming`] naming the first rule that does not hold.
    pub fn validate(&self) -> Result<(), SchemaError> {
        let lease_end_ms = self.t_max_shadow_ms.saturating_add(self.epsilon_ms);
        let rules = [
            (self.epsilon_ms > 0, "epsilon > 0"),
            (lease_end_ms < SHADOW_RECOVERY_LIMIT_MS, "T_max_shadow + epsilon < 1 s"),
            (
                self.renewal_interval_ms > 0
                    && self.renewal_interval_ms <= self.t_max_shadow_ms / RENEWALS_PER_LEASE,
                "0 < renewal interval <= T_max_shadow / 10",
            ),
            (
                self.renewal_interval_ms < self.t_fence_primary_ms,
                "renewal interval < T_fence_primary",
            ),
            (
                self.t_fence_primary_ms < self.t_witness_stale_ms,
                "T_fence_primary < T_witness_stale",
            ),
            (
                self.t_witness_stale_ms < lease_end_ms,
                "T_witness_stale < T_max_shadow + epsilon",
            ),
            (
                lease_end_ms <= self.t_shadow_promote_ms,
                "T_max_shadow + epsilon <= T_shadow_promote",
            ),
        ];
        match rules.into_iter().find(|(holds, _)| !holds) {
            Some((_, rule)) => Err(SchemaError::ShadowTiming { rule }),
            None => Ok(()),
        }
    }

    /// Latest time for the renewal that follows one sent at `last_req_send_boot`.
    pub const fn renewal_due_at(&self, last_req_send_boot: BootTime) -> BootTime {
        last_req_send_boot.saturating_add_ms(self.renewal_interval_ms)
    }

    /// Whether the primary must have stopped writing. `acked_req_send_boot` is when it sent the last renewal whose nonce came back, on its own clock. A renewal still in flight never counts.
    pub const fn primary_is_fenced(&self, acked_req_send_boot: BootTime, now: BootTime) -> bool {
        acked_req_send_boot
            .saturating_add_ms(self.t_fence_primary_ms)
            .is_expired_at(now)
    }

    /// Whether the witness must treat the lease it granted at `t_send_boot`, on its own clock, as stale.
    pub const fn witness_lease_is_stale(&self, t_send_boot: BootTime, now: BootTime) -> bool {
        t_send_boot
            .saturating_add_ms(self.t_witness_stale_ms)
            .is_expired_at(now)
    }

    /// Whether the witness may promote the shadow. `t_send_boot` is when it sent its last grant to the primary, on its own clock.
    pub const fn may_promote_shadow(
        &self,
        t_send_boot: BootTime,
        now: BootTime,
        storage: ShadowStorageFence,
    ) -> bool {
        let storage_is_safe = match storage {
            ShadowStorageFence::NoWritableLease => true,
            ShadowStorageFence::WritableLease { barrier_cleared } => barrier_cleared,
        };
        storage_is_safe
            && t_send_boot
                .saturating_add_ms(self.t_shadow_promote_ms)
                .is_expired_at(now)
    }
}

/// Layer 2 storage state that a promotion depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShadowStorageFence {
    /// The VM holds no writable Layer 2 lease.
    NoWritableLease,
    /// The VM holds one. The shadow may write only after the storage quorum reports `barrier_cleared` for the primary's lease.
    WritableLease { barrier_cleared: bool },
}
