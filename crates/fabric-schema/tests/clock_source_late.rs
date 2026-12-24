//! A source registered after the first reading is refused, because the process has already compared times from another clock. The source is fixed per process, so this case has a test binary of its own.
#![cfg(target_vendor = "apple")]

use fabric_schema::clock::{clock_source_name, register_clock_source, BootTime};
use fabric_schema::SchemaError;

#[test]
fn registration_after_the_first_reading_is_refused() {
    let first = BootTime::now();
    assert_eq!(
        register_clock_source(|| BootTime::from_millis(0)),
        Err(SchemaError::ClockSourceFixed)
    );
    assert!(BootTime::now() >= first);
    assert_eq!(clock_source_name(), "unregistered CLOCK_MONOTONIC");
}
