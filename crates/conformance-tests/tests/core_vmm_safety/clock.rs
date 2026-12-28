//! Contract 4: a guest reads the clock of its host against its own counter, by the calls that Linux makes for `ptp_kvm`.

use fabric_vmm::core_vmm::devices::{ClockSample, PsciOutcome, handle_psci_or_smccc};

const PSCI_FEATURES: u32 = 0x8400_000a;
const SMCCC_VERSION: u32 = 0x8000_0000;
const SMCCC_1_1: u64 = 0x1_0001;
const HYPERVISOR_UID: u32 = 0x8600_ff01;
const KVM_UID: [u32; 4] = [0xb66f_b428, 0xe911_c52e, 0x564b_caa9, 0x743a_004d];
const KVM_FEATURES: u32 = 0x8600_0000;
const KVM_PTP: u32 = 0x8600_0001;
const KVM_PTP_BIT: u32 = 1 << 1;
const VIRTUAL_COUNTER: u64 = 0;
const PHYSICAL_COUNTER: u64 = 1;

/// The wall clock and the counter as a guest gets them, or `None` as soon as a call is not answered in the way that Linux needs.
fn clock_of_the_host(counter: u64, clock: impl Fn() -> Result<ClockSample, String>) -> Option<ClockSample> {
    let call = |id, argument| handle_psci_or_smccc(id, argument, 0, 0, &clock);
    if call(PSCI_FEATURES, u64::from(SMCCC_VERSION)) != PsciOutcome::Return(0)
        || call(SMCCC_VERSION, 0) != PsciOutcome::Return(SMCCC_1_1)
        || call(HYPERVISOR_UID, 0) != PsciOutcome::Return4(KVM_UID)
    {
        return None;
    }
    let PsciOutcome::Return4([services, ..]) = call(KVM_FEATURES, 0) else {
        return None;
    };
    if services & KVM_PTP_BIT == 0 {
        return None;
    }
    let PsciOutcome::Return4(words) = call(KVM_PTP, counter) else {
        return None;
    };
    let [wall_high, wall_low, counter_high, counter_low] = words.map(u64::from);
    Some(ClockSample { counter: (counter_high << 32) | counter_low, wall_ns: (wall_high << 32) | wall_low })
}

#[test]
fn a_guest_gets_the_clock_of_its_host_whole_or_not_at_all() {
    let sample = ClockSample { counter: 0x0123_4567_89ab_cdef, wall_ns: 0x18a5_0000_dead_beef };
    assert_eq!(clock_of_the_host(VIRTUAL_COUNTER, || Ok(sample)), Some(sample));
    // The guest does not read that counter, so a sample against it would set its clock wrong.
    assert_eq!(clock_of_the_host(PHYSICAL_COUNTER, || Ok(sample)), None);
    assert_eq!(clock_of_the_host(VIRTUAL_COUNTER, || Err("no clock".into())), None);
}
