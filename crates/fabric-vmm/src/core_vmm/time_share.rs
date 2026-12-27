//! Shares the time of the processors that a VM may use among all its vCPUs, where the host has no control group for that.
//!
//! No vCPU stops for good, because the guest waits for each of them when it interrupts all. Every vCPU has a slice of its own in each period, and the rest of the time goes to whichever asks first. A vCPU leaves the guest when its slice ends, wherever the guest is.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// In each period the vCPUs together have the time of as many processors as the VM may use.
const PERIOD_NS: u64 = 10_000_000;
/// The most that a vCPU takes of the common time at once.
const SLICE_NS: u64 = 1_000_000;

/// What a vCPU does next. Times are those that the caller gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Turn {
    /// It runs, until then at the latest.
    Run { until: u64 },
    /// The time of this period is used up, and the next one starts then.
    Wait { until: u64 },
}

#[derive(Debug, Clone, Copy)]
struct Slice {
    until: u64,
    /// Whether it is of the own time of the vCPU.
    own: bool,
    /// End of the period that it is of.
    period_end: u64,
}

#[derive(Debug)]
pub(crate) struct TimeShare {
    active: u32,
    period_end: u64,
    /// What is left in this period for any vCPU.
    common: u64,
    /// What is left in this period for each vCPU alone.
    own: Vec<u64>,
    held: Vec<Option<Slice>>,
}

impl TimeShare {
    /// For a VM that has `vcpus` online and may use the time of `active` of them.
    pub(crate) fn new(vcpus: usize, active: u32) -> Self {
        Self { active, period_end: 0, common: 0, own: vec![0; vcpus], held: vec![None; vcpus] }
    }

    /// Change how many vCPUs the VM may use the time of, from the next period on.
    pub(crate) fn set_active(&mut self, active: u32) {
        self.active = active;
    }

    /// Whether the slice that the vCPU holds goes on at `now`.
    pub(crate) fn runs(&self, vcpu: usize, now: u64) -> bool {
        self.held[vcpu].is_some_and(|slice| now < slice.until)
    }

    /// The next slice of the vCPU, which gives back the one that it holds.
    pub(crate) fn turn(&mut self, vcpu: usize, now: u64) -> Turn {
        if now >= self.period_end {
            self.start_period(now);
        }
        self.leave(vcpu, now);
        let own = self.own[vcpu] > 0;
        let left = if own { &mut self.own[vcpu] } else { &mut self.common };
        let len = (*left).min(SLICE_NS).min(self.period_end - now);
        if len == 0 {
            return Turn::Wait { until: self.period_end };
        }
        *left -= len;
        let until = now + len;
        self.held[vcpu] = Some(Slice { until, own, period_end: self.period_end });
        Turn::Run { until }
    }

    /// The vCPU is out of the guest: what it did not use of its slice is there for later in the period, and what it used beyond that is taken from the common time.
    pub(crate) fn leave(&mut self, vcpu: usize, now: u64) {
        let Some(slice) = self.held[vcpu].take() else { return };
        self.common = self.common.saturating_sub(now.saturating_sub(slice.until));
        if slice.period_end == self.period_end {
            let unused = slice.until.saturating_sub(now);
            if slice.own {
                self.own[vcpu] += unused;
            } else {
                self.common += unused;
            }
        }
    }

    /// The vCPUs whose slice has ended at `now`, and which are not out of the guest.
    pub(crate) fn late(&self, now: u64) -> impl Iterator<Item = usize> + '_ {
        self.held.iter().enumerate().filter(move |(_, slice)| slice.is_some_and(|slice| now >= slice.until)).map(|(vcpu, _)| vcpu)
    }

    /// When the first of the slices ends that go on at `now`.
    fn next_end(&self, now: u64) -> Option<u64> {
        self.held.iter().flatten().map(|slice| slice.until).filter(|until| *until > now).min()
    }

    fn start_period(&mut self, now: u64) {
        let vcpus = self.own.len() as u64;
        let time = PERIOD_NS * u64::from(self.active).min(vcpus);
        let own = time / (2 * vcpus);
        self.own.fill(own);
        self.common = time - own * vcpus;
        self.period_end = now + PERIOD_NS;
    }
}

/// The time of a running VM, which the threads of its vCPUs and the one that ends their slices share.
pub(crate) struct Slicer {
    start: Instant,
    share: Mutex<TimeShare>,
}

impl Slicer {
    /// The longest that [`Self::late`] lets a slice go on unseen.
    const LONGEST_NAP: Duration = Duration::from_nanos(SLICE_NS);
    const SHORTEST_NAP: Duration = Duration::from_nanos(SLICE_NS / 10);

    pub(crate) fn new(vcpus: usize, active: u32) -> Self {
        Self { start: Instant::now(), share: Mutex::new(TimeShare::new(vcpus, active)) }
    }

    fn share(&self) -> (MutexGuard<'_, TimeShare>, u64) {
        let share = self.share.lock().unwrap_or_else(PoisonError::into_inner);
        // Read under the lock, so that time does not go back from one holder to the next.
        let now = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        (share, now)
    }

    pub(crate) fn set_active(&self, active: u32) {
        self.share().0.set_active(active);
    }

    /// Called before each entry into the guest. The vCPU enters if this is `None`, and else asks again after that long.
    pub(crate) fn enter(&self, vcpu: usize) -> Option<Duration> {
        let (mut share, now) = self.share();
        if share.runs(vcpu, now) {
            return None;
        }
        match share.turn(vcpu, now) {
            Turn::Run { .. } => None,
            Turn::Wait { until } => Some(Duration::from_nanos(until - now)),
        }
    }

    /// Called when the vCPU does not enter the guest again at once.
    pub(crate) fn leave(&self, vcpu: usize) {
        let (mut share, now) = self.share();
        share.leave(vcpu, now);
    }

    /// The vCPUs that have to leave the guest now, and how long until this is asked again.
    pub(crate) fn late(&self) -> (Vec<usize>, Duration) {
        let (share, now) = self.share();
        let nap = share.next_end(now).map_or(Self::LONGEST_NAP, |end| Duration::from_nanos(end - now));
        (share.late(now).collect(), nap.clamp(Self::SHORTEST_NAP, Self::LONGEST_NAP))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long each of `vcpus` ran in `periods` periods, when `wants` says which of them always have something to do.
    fn run(share: &mut TimeShare, vcpus: usize, periods: u64, wants: impl Fn(usize) -> bool) -> Vec<u64> {
        const STEP_NS: u64 = 10_000;
        let start = share.period_end;
        let mut ran = vec![0; vcpus];
        let mut waits = vec![0; vcpus];
        for now in (start..start + periods * PERIOD_NS).step_by(STEP_NS as usize) {
            for vcpu in (0..vcpus).filter(|vcpu| wants(*vcpu)) {
                if now < waits[vcpu] {
                    continue;
                }
                if !share.runs(vcpu, now) {
                    match share.turn(vcpu, now) {
                        Turn::Run { until } => assert!(until > now),
                        Turn::Wait { until } => {
                            waits[vcpu] = until;
                            continue;
                        }
                    }
                }
                ran[vcpu] += STEP_NS;
            }
        }
        for vcpu in 0..vcpus {
            share.leave(vcpu, start + periods * PERIOD_NS);
        }
        ran
    }

    #[test]
    fn busy_vcpus_have_the_time_of_those_that_the_vm_may_use_and_each_runs() {
        for (vcpus, active) in [(8, 2), (4, 1), (3, 2), (64, 1), (4, 4)] {
            let mut share = TimeShare::new(vcpus, active);
            let ran = run(&mut share, vcpus, 5, |_| true);
            let allowed = 5 * PERIOD_NS * u64::from(active);
            let all: u64 = ran.iter().sum();
            assert!(all <= allowed + allowed / 10 && all >= allowed * 9 / 10, "{active} of {vcpus}: {all} of {allowed}");
            let own = 5 * PERIOD_NS * u64::from(active) / (2 * vcpus as u64);
            assert!(ran.iter().all(|time| *time >= own / 2), "{active} of {vcpus}: {ran:?}");
        }
    }

    #[test]
    fn one_busy_vcpu_has_a_processor_for_itself() {
        let ran = run(&mut TimeShare::new(8, 2), 8, 5, |vcpu| vcpu == 3);
        assert_eq!(ran[3], 5 * PERIOD_NS);
    }

    #[test]
    fn a_vcpu_that_was_idle_answers_though_the_others_are_busy() {
        let mut share = TimeShare::new(4, 1);
        run(&mut share, 4, 1, |vcpu| vcpu != 0);
        let mut now = share.period_end;
        // The others take all the common time first.
        while let Turn::Run { until } = share.turn(1, now) {
            now = until;
            if now >= share.period_end {
                break;
            }
        }
        assert!(matches!(share.turn(0, now), Turn::Run { .. }));
    }

    #[test]
    fn a_vcpu_that_stops_early_gives_back_what_is_left_and_a_late_one_pays() {
        let mut share = TimeShare::new(2, 1);
        assert_eq!(share.turn(0, 0), Turn::Run { until: SLICE_NS });
        let (own, common) = (share.own[0], share.common);
        assert!(share.late(SLICE_NS - 1).next().is_none());
        share.leave(0, SLICE_NS / 4);
        assert_eq!(share.own[0], own + SLICE_NS * 3 / 4);
        assert!(share.late(SLICE_NS).next().is_none(), "it is out of the guest");

        share.turn(1, SLICE_NS);
        assert_eq!(share.late(2 * SLICE_NS).collect::<Vec<_>>(), [1]);
        share.leave(1, 2 * SLICE_NS + 5);
        assert_eq!(share.common, common - 5);
    }

    #[test]
    fn a_vcpu_asks_once_for_a_slice_and_waits_when_there_is_none() {
        let slicer = Slicer::new(2, 0);
        assert!(slicer.enter(0).is_some_and(|wait| wait <= Duration::from_nanos(PERIOD_NS)));
        assert_eq!(slicer.late(), (Vec::new(), Slicer::LONGEST_NAP));
        slicer.set_active(2);
        slicer.share().0.period_end = 0;
        assert_eq!(slicer.enter(1), None);
        let held = slicer.share().0.held[1].map(|slice| slice.until);
        assert!(held.is_some());
        slicer.leave(1);
        assert!(slicer.share().0.held[1].is_none());
    }

    #[test]
    fn a_new_number_counts_from_the_next_period() {
        let mut share = TimeShare::new(4, 1);
        run(&mut share, 4, 1, |_| true);
        share.set_active(3);
        let all: u64 = run(&mut share, 4, 1, |_| true).iter().sum();
        assert!(all > 2 * PERIOD_NS, "{all}");
    }
}
