//! Apple continuous clock, supplied to `fabric-schema`, which forbids unsafe code and so cannot read it itself.

use fabric_schema::clock::{register_clock_source, BootTime};
use fabric_schema::SchemaError;

/// Read `CLOCK_MONOTONIC_RAW`, the POSIX name of `mach_continuous_time()`: it counts suspended time and no clock discipline adjusts it.
pub fn continuous_now() -> BootTime {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable `timespec` for the whole call, and the kernel keeps no reference to it.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts) };
    // The call fails only for an unknown clock id or a bad pointer, and neither can happen here.
    assert_eq!(rc, 0, "clock_gettime(CLOCK_MONOTONIC_RAW) failed");
    let secs = u64::try_from(ts.tv_sec).expect("time since boot is not negative");
    let nanos = u64::try_from(ts.tv_nsec).expect("nanoseconds are not negative");
    BootTime::from_millis(secs * 1_000 + nanos / 1_000_000)
}

/// Make [`continuous_now`] the clock behind every `BootTime::now()` of this process. Call it once, as the first statement of `main`.
///
/// # Errors
///
/// [`SchemaError::ClockSourceFixed`] when the process has already read `BootTime::now()` or registered a source.
pub fn register_continuous_clock() -> Result<(), SchemaError> {
    register_clock_source(continuous_now)
}
