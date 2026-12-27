//! The pause between two epochs of a `shadow_live` session, which follows the backlog of dirty pages.
//!
//! What the guest sends leaves the host only when the shadow has its epoch, so short pauses keep the guest responsive. An epoch occupies the link and stops the VM, so the pause grows with the time that an epoch takes.

use std::time::{Duration, Instant};

use fabric_traits::{FabricError, FabricResult};

use crate::shadow_lease::TIMING;

/// The shortest pause (`epoch_min`), which is the lowest commit latency that `shadow_live` aims for.
const EPOCH_MIN: Duration = Duration::from_millis(5);

/// What one epoch sent to the shadow, and how long that took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EpochSent {
    pub(crate) dirty_bytes: u64,
    /// Stopping the VM and collecting what it changed. It does not depend on the backlog.
    pub(crate) collecting: Duration,
    /// From the first frame to the acknowledgement of the last one.
    pub(crate) sending: Duration,
}

/// The pace of one session.
#[derive(Debug)]
pub(crate) struct EpochPacer {
    longest: Duration,
    collecting: Duration,
    /// Bytes sent and the time that took. Every epoch halves the weight of the ones before it, so large epochs decide the rate and small ones, which mostly wait for the round trip, hardly count.
    sent_bytes: u64,
    sent_in: Duration,
    backlog_bytes: u64,
    last_epoch_ended: Instant,
}

/// What [`EpochPacer::record`] learned from an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pace {
    /// From the end of the epoch before to the end of this one.
    pub(crate) period: Duration,
    /// Whether the link clears a backlog of this size within the longest pause.
    pub(crate) keeps_up: bool,
}

impl EpochPacer {
    /// A pacer whose pauses never exceed `epoch_ms` (`epoch_max`).
    ///
    /// # Errors
    ///
    /// `InvalidState` if `epoch_ms` is shorter than `epoch_min`, or longer than `T_max_shadow`, because the shadow would then be further behind than one lease.
    pub(crate) fn new(epoch_ms: u64) -> FabricResult<Self> {
        let longest = Duration::from_millis(epoch_ms);
        let limit = Duration::from_millis(TIMING.t_max_shadow_ms);
        if !(EPOCH_MIN..=limit).contains(&longest) {
            return Err(FabricError::InvalidState(format!(
                "the longest epoch interval of shadow_live is {} to {} ms, not {epoch_ms} ms",
                EPOCH_MIN.as_millis(),
                limit.as_millis()
            )));
        }
        Ok(Self {
            longest,
            collecting: Duration::ZERO,
            sent_bytes: 0,
            sent_in: Duration::ZERO,
            backlog_bytes: 0,
            last_epoch_ended: Instant::now(),
        })
    }

    /// Learn from an epoch that ended at `now`.
    pub(crate) fn record(&mut self, sent: EpochSent, now: Instant) -> Pace {
        self.collecting = sent.collecting;
        self.sent_bytes = (self.sent_bytes / 2).saturating_add(sent.dirty_bytes);
        self.sent_in = (self.sent_in / 2).saturating_add(sent.sending);
        self.backlog_bytes = sent.dirty_bytes;
        let period = now.duration_since(self.last_epoch_ended);
        self.last_epoch_ended = now;
        Pace { period, keeps_up: self.time_to_send(sent.dirty_bytes) <= self.longest }
    }

    /// The pause before the next epoch, from the backlog that the last one found.
    pub(crate) fn pause(&self) -> Duration {
        self.pause_for(self.backlog_bytes)
    }

    /// As long as an epoch with `backlog_bytes` takes, so that the link and the VM are free for at least as long as an epoch occupies them, within `[epoch_min, epoch_max]`.
    fn pause_for(&self, backlog_bytes: u64) -> Duration {
        self.collecting
            .saturating_add(self.time_to_send(backlog_bytes))
            .clamp(EPOCH_MIN, self.longest)
    }

    fn time_to_send(&self, bytes: u64) -> Duration {
        if self.sent_bytes == 0 {
            return Duration::ZERO;
        }
        let nanos = self.sent_in.as_nanos().saturating_mul(u128::from(bytes)) / u128::from(self.sent_bytes);
        Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    fn sent(dirty_bytes: u64, collecting_ms: u64, sending_ms: u64) -> EpochSent {
        EpochSent {
            dirty_bytes,
            collecting: Duration::from_millis(collecting_ms),
            sending: Duration::from_millis(sending_ms),
        }
    }

    #[test]
    fn an_interval_below_the_former_floor_of_150_ms_is_kept() {
        let mut pacer = EpochPacer::new(20).unwrap();
        assert_eq!(pacer.pause(), EPOCH_MIN);
        pacer.record(sent(100 * MIB, 0, 1_000), Instant::now());
        assert_eq!(pacer.pause(), Duration::from_millis(20));
    }

    #[test]
    fn an_interval_outside_the_bounds_is_refused() {
        let shortest = EPOCH_MIN.as_millis() as u64;
        let longest = TIMING.t_max_shadow_ms;
        for epoch_ms in [0, shortest - 1, longest + 1, u64::MAX] {
            assert!(EpochPacer::new(epoch_ms).is_err(), "{epoch_ms}");
        }
        for epoch_ms in [shortest, longest] {
            assert!(EpochPacer::new(epoch_ms).is_ok(), "{epoch_ms}");
        }
    }

    #[test]
    fn the_pause_stays_within_its_bounds_and_never_shrinks_as_the_backlog_grows() {
        let backlogs = || std::iter::once(0).chain((0..u64::BITS).map(|bit| 1 << bit)).chain([u64::MAX]);
        for longest_ms in [EPOCH_MIN.as_millis() as u64, 40, 150, TIMING.t_max_shadow_ms] {
            let longest = Duration::from_millis(longest_ms);
            for collecting_ms in [0, 3, 90, 10_000] {
                for bytes in backlogs() {
                    for sending_ms in [0, 1, 70, 10_000] {
                        let mut pacer = EpochPacer::new(longest_ms).unwrap();
                        pacer.record(sent(bytes, collecting_ms, sending_ms), Instant::now());
                        assert!((EPOCH_MIN..=longest).contains(&pacer.pause()));
                        let pauses: Vec<Duration> = backlogs().map(|backlog| pacer.pause_for(backlog)).collect();
                        assert!(pauses.is_sorted(), "{pauses:?}");
                        assert!(pauses.iter().all(|pause| (EPOCH_MIN..=longest).contains(pause)), "{pauses:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_busy_guest_gets_longer_pauses_than_an_idle_one_and_short_ones_again_once_idle() {
        let mut pacer = EpochPacer::new(150).unwrap();
        pacer.record(sent(64 * MIB, 2, 64), Instant::now());
        assert_eq!(pacer.pause(), Duration::from_millis(66));
        pacer.record(sent(128 * MIB, 2, 128), Instant::now());
        assert_eq!(pacer.pause(), Duration::from_millis(130));
        pacer.record(sent(0, 2, 1), Instant::now());
        assert_eq!(pacer.pause(), EPOCH_MIN);
    }

    #[test]
    fn a_link_that_cannot_clear_the_backlog_within_the_longest_pause_does_not_keep_up() {
        let start = Instant::now();
        let mut pacer = EpochPacer::new(100).unwrap();
        pacer.last_epoch_ended = start;
        let first = pacer.record(sent(MIB, 0, 100), start + Duration::from_millis(130));
        assert_eq!(first, Pace { period: Duration::from_millis(130), keeps_up: true });
        let second = pacer.record(sent(4 * MIB, 0, 400), start + Duration::from_millis(630));
        assert_eq!(second, Pace { period: Duration::from_millis(500), keeps_up: false });
    }
}
