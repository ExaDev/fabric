//! Monotonic `CLOCK_BOOTTIME` timing and lease deadline primitives.
//!
//! Fabric strictly forbids `std::time::Instant` for lease, fencing, amnesia,
//! or GC-grace timing because `CLOCK_MONOTONIC` pauses during host sleep/suspend
//! while `CLOCK_BOOTTIME` advances across suspend/resume.

use crate::SchemaError;
use minicbor::{Decode, Encode};
#[cfg(unix)]
use rustix::time::{clock_gettime, ClockId};
use serde::{Deserialize, Serialize};

/// Monotonic timestamp sampled from a suspend-aware host clock (`CLOCK_BOOTTIME` on Linux,
/// `CLOCK_MONOTONIC` / `mach_continuous_time()` on Darwin, or a hardware TEE clock)
/// represented in milliseconds since an arbitrary epoch.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
pub struct BootTime(#[n(0)] u64);

impl BootTime {
    /// Sample the host kernel's suspend-aware monotonic clock.
    #[inline]
    pub fn now() -> Self {
        #[cfg(unix)]
        {
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "fuchsia",
                target_os = "openbsd"
            ))]
            let clock_id = ClockId::Boottime;
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "fuchsia",
                target_os = "openbsd"
            )))]
            let clock_id = ClockId::Monotonic;

            let ts = clock_gettime(clock_id);
            let secs = u64::try_from(ts.tv_sec.max(0)).unwrap_or(u64::MAX);
            let sub_ms = u64::try_from(ts.tv_nsec.max(0)).unwrap_or(0) / 1_000_000;
            Self(secs.saturating_mul(1_000).saturating_add(sub_ms))
        }
        #[cfg(not(unix))]
        {
            let ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            Self(u64::try_from(ms).unwrap_or(u64::MAX))
        }
    }

    /// Construct a `BootTime` directly from milliseconds (for deserialization & deterministic tests).
    #[inline]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// Return milliseconds since boot.
    #[inline]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Add `delta_ms` using checked arithmetic, failing on overflow.
    #[inline]
    pub fn checked_add_ms(self, delta_ms: u64) -> Result<Self, SchemaError> {
        self.0
            .checked_add(delta_ms)
            .map(Self)
            .ok_or(SchemaError::TimestampOverflow)
    }

    /// Add `delta_ms` saturating at `u64::MAX`.
    #[inline]
    pub const fn saturating_add_ms(self, delta_ms: u64) -> Self {
        Self(self.0.saturating_add(delta_ms))
    }

    /// Return elapsed milliseconds since `earlier`, saturating at zero.
    #[inline]
    pub const fn saturating_sub_ms(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    /// Return `true` when `now` is at or past this deadline.
    #[inline]
    pub const fn is_expired_at(self, now: Self) -> bool {
        now.0 >= self.0
    }
}

/// Hardware or kernel clock backing lease, epoch, and usage attestation timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum ClockSourceKind {
    #[n(0)]
    LinuxClockBoottime,
    #[n(1)]
    TeeSecureTsc,
    #[n(2)]
    TeeImmutableTsc,
    #[n(3)]
    ArmCntvctEl0,
    #[n(4)]
    QuorumSynchronizedFallback,
    #[n(5)]
    DarwinContinuousTime,
}

impl ClockSourceKind {
    /// Default suspend-aware clock source for the current host OS.
    #[inline]
    pub const fn host_default() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::LinuxClockBoottime
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            Self::DarwinContinuousTime
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            Self::QuorumSynchronizedFallback
        }
    }
}

/// Timing bounds enforced across storage leases, key rotation, amnesia holds, and GC epochs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct LeaseTimingPolicy {
    /// Maximum allowed single-grant lease TTL (`T_max`) in milliseconds.
    #[n(1)]
    pub t_max_ms: u64,
    /// Maximum allowed CAS active-roll window (`T_roll_max`) in milliseconds.
    #[n(2)]
    pub t_roll_max_ms: u64,
    /// Garbage-collection epoch grace window (`T_gc_grace`) in milliseconds.
    #[n(3)]
    pub t_gc_grace_ms: u64,
    /// Bounded clock skew/drift allowance (`epsilon`) in milliseconds.
    #[n(4)]
    pub epsilon_ms: u64,
}

impl Default for LeaseTimingPolicy {
    fn default() -> Self {
        Self {
            t_max_ms: 15_000,
            t_roll_max_ms: 5_000,
            t_gc_grace_ms: 60_000,
            epsilon_ms: 500,
        }
    }
}

impl LeaseTimingPolicy {
    /// Compute `amnesia_until = t_start_boot + T_max + epsilon`.
    pub fn amnesia_until(&self, t_start_boot: BootTime) -> Result<BootTime, SchemaError> {
        t_start_boot
            .checked_add_ms(self.t_max_ms)?
            .checked_add_ms(self.epsilon_ms)
    }

    /// Compute conservative client deadline `t_req_send_boot + lease_ttl_ms` after validating `lease_ttl_ms <= t_max_ms`.
    pub fn client_deadline(
        &self,
        t_req_send_boot: BootTime,
        lease_ttl_ms: u64,
    ) -> Result<BootTime, SchemaError> {
        if lease_ttl_ms == 0 || lease_ttl_ms > self.t_max_ms {
            return Err(SchemaError::InvalidLeaseTtl {
                requested_ms: lease_ttl_ms,
                max_ms: self.t_max_ms,
            });
        }
        t_req_send_boot.checked_add_ms(lease_ttl_ms)
    }

    /// Compute conservative GC amnesia hold `gc_start_boot + T_gc_grace + epsilon`.
    pub fn gc_amnesia_until(&self, gc_start_boot: BootTime) -> Result<BootTime, SchemaError> {
        gc_start_boot
            .checked_add_ms(self.t_gc_grace_ms)?
            .checked_add_ms(self.epsilon_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_time_now_is_monotonic_and_darwin_clock_roundtrips() {
        let t1 = BootTime::now();
        let t2 = BootTime::now();
        assert!(t2 >= t1);

        let encoded = minicbor::to_vec(ClockSourceKind::DarwinContinuousTime).unwrap();
        let decoded: ClockSourceKind = minicbor::decode(&encoded).unwrap();
        assert_eq!(decoded, ClockSourceKind::DarwinContinuousTime);

        #[cfg(any(target_os = "macos", target_os = "ios"))]
        assert_eq!(
            ClockSourceKind::host_default(),
            ClockSourceKind::DarwinContinuousTime
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            ClockSourceKind::host_default(),
            ClockSourceKind::LinuxClockBoottime
        );
    }
}
