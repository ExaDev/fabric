//! The virtual counter of a guest across a move.

use fabric_schema::arm64_state::CoreVmmSnapshot;

/// The value from which `CNTVCT_EL0` goes on in the restored VM. All vCPUs share one counter, and the greatest of what they read before the snapshot goes back for none of them.
pub(crate) fn resume_counter(snapshot: &CoreVmmSnapshot) -> Result<u64, String> {
    let mut counter = 0;
    for vcpu in &snapshot.vcpus {
        let read = vcpu.cntvct_el0.ok_or_else(|| format!("the snapshot has no counter for vCPU {}", vcpu.vcpu_index))?;
        counter = counter.max(read);
    }
    Ok(counter)
}

/// Set the timers of `snapshot` for a host whose counter has `to_hz`.
pub(crate) fn resume_timers(snapshot: &mut CoreVmmSnapshot, to_hz: u64) -> Result<(), String> {
    let counter = resume_counter(snapshot)?;
    let from_hz = snapshot.source_profile.cntfrq_hz;
    if from_hz == 0 {
        return Err("the snapshot has no frequency of its counter".into());
    }
    for vcpu in &mut snapshot.vcpus {
        vcpu.cntv_cval_el0 = resume_deadline(vcpu.cntv_cval_el0, counter, from_hz, to_hz);
    }
    Ok(())
}

/// `CNTV_CVAL_EL0` for a counter that goes on from `counter` with `to_hz` instead of `from_hz`, such that a timer that has not fired does so after the same time.
fn resume_deadline(cval: u64, counter: u64, from_hz: u64, to_hz: u64) -> u64 {
    if cval <= counter || from_hz == to_hz {
        return cval;
    }
    let left = u128::from(cval - counter) * u128::from(to_hz) / u128::from(from_hz);
    counter.saturating_add(u64::try_from(left).unwrap_or(u64::MAX))
}

/// Lets the counter of a guest count the time that its host slept, in which the counter of the host stands still.
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
#[derive(Debug)]
pub(crate) struct SleepOfHost {
    /// How much of the sleep of the host the guest has in its counter. It goes back for no reading.
    counted: std::sync::atomic::AtomicU64,
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
impl SleepOfHost {
    /// For a guest that starts when the host has slept for `asleep` ticks since its boot.
    pub(crate) fn since(asleep: u64) -> Self {
        Self { counted: asleep.into() }
    }

    /// Before the vCPUs go on: the host has slept for `asleep` ticks since its boot.
    pub(crate) fn count(&self, asleep: u64) {
        self.counted.fetch_max(asleep, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn counted(&self) -> u64 {
        self.counted.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The offset for a vCPU with `offset` that has `had` of the sleep in its counter, and how much it has then, or `None` if it has all. The counter of a guest is that of the host less its offset.
    pub(crate) fn offset(&self, offset: u64, had: u64) -> Option<(u64, u64)> {
        let counted = self.counted();
        (counted > had).then(|| (offset.wrapping_sub(counted - had), counted))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use fabric_schema::arm64_state::Arm64VcpuState;

    use crate::core_vmm::plan::plan_boot;
    use crate::core_vmm::plan::tests::{host, snapshot, spec};

    #[test]
    fn every_vcpu_goes_on_from_one_counter() {
        let host = host(40, 8);
        let mut saved = snapshot(&plan_boot(&spec(), &host).unwrap(), &host);
        let vcpu = |vcpu_index, cntvct_el0, cntv_cval_el0| Arm64VcpuState {
            vcpu_index,
            cntvct_el0,
            cntv_cval_el0,
            ..Arm64VcpuState::default()
        };
        saved.vcpus = vec![vcpu(0, Some(1_000), 5_000), vcpu(1, Some(2_000), 1_500), vcpu(2, Some(1_500), 2_100)];
        assert_eq!(resume_counter(&saved), Ok(2_000), "it goes back for no vCPU");

        let mut elsewhere = saved.clone();
        resume_timers(&mut elsewhere, host.cntfrq_hz * 2).unwrap();
        let deadlines: Vec<u64> = elsewhere.vcpus.iter().map(|vcpu| vcpu.cntv_cval_el0).collect();
        assert_eq!(deadlines, [8_000, 1_500, 2_200]);

        saved.vcpus[1].cntvct_el0 = None;
        assert!(resume_timers(&mut saved, host.cntfrq_hz).unwrap_err().contains("vCPU 1"));
    }

    #[test]
    fn the_counter_of_a_guest_goes_on_while_its_host_sleeps() {
        let sleep = SleepOfHost::since(500);
        let counter = |host: u64, offset: u64| host.wrapping_sub(offset);
        assert_eq!(sleep.offset(300, sleep.counted()), None, "the host did not sleep");

        // The counter of the host stood at 1000 over a sleep of 70 ticks.
        sleep.count(570);
        let (offset, had) = sleep.offset(300, 500).unwrap();
        assert_eq!(counter(1_000, offset), counter(1_000, 300) + 70);
        assert_eq!(sleep.offset(offset, had), None, "it is counted once");

        sleep.count(569);
        assert_eq!(sleep.counted(), 570, "a reading of the two clocks can be off by some ticks");
        // The sleep can be longer than the offset.
        sleep.count(1_570);
        assert_eq!(counter(1_000, sleep.offset(100, 570).unwrap().0), 1_900);
    }

    #[test]
    fn a_timer_fires_after_the_same_time_at_another_frequency() {
        const MHZ: u64 = 1_000_000;
        assert_eq!(resume_deadline(1_240, 1_000, 24 * MHZ, 24 * MHZ), 1_240);
        assert_eq!(resume_deadline(1_024, 1_000, 24 * MHZ, 1_000 * MHZ), 2_000);
        assert_eq!(resume_deadline(2_000, 1_000, 1_000 * MHZ, 24 * MHZ), 1_024);
        assert_eq!(resume_deadline(900, 1_000, 24 * MHZ, 1_000 * MHZ), 900, "one that is due stays due");
        assert_eq!(resume_deadline(u64::MAX, 1_000, 24 * MHZ, 1_000 * MHZ), u64::MAX);
    }
}
