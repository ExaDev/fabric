//! `BootTime::now()` on macOS reads `mach_continuous_time()`.
#![cfg(target_os = "macos")]

use fabric_macos_ffi::clock::register_continuous_clock;
use fabric_schema::clock::BootTime;

#[repr(C)]
struct Timebase {
    numer: u32,
    denom: u32,
}

extern "C" {
    fn mach_continuous_time() -> u64;
    fn mach_timebase_info(info: *mut Timebase) -> i32;
}

fn mach_continuous_millis() -> u64 {
    let mut base = Timebase { numer: 0, denom: 0 };
    // SAFETY: `base` is a valid, writable `mach_timebase_info` for the whole call.
    assert_eq!(unsafe { mach_timebase_info(&mut base) }, 0);
    // SAFETY: the function takes no arguments and only reads the kernel's clock.
    let ticks = unsafe { mach_continuous_time() };
    let nanos = u128::from(ticks) * u128::from(base.numer) / u128::from(base.denom);
    u64::try_from(nanos / 1_000_000).unwrap()
}

#[test]
fn boot_time_is_bracketed_by_the_mach_continuous_clock() {
    register_continuous_clock().unwrap();
    for _ in 0..1_000 {
        let before = mach_continuous_millis();
        let now = BootTime::now().as_millis();
        let after = mach_continuous_millis();
        assert!(before <= now && now <= after, "{before} <= {now} <= {after}");
    }
}
