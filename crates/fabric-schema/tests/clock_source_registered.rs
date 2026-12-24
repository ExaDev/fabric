//! A clock source registered before the first reading supplies every reading. The source is fixed per process, so this case has a test binary of its own.
#![cfg(target_vendor = "apple")]

use fabric_schema::clock::{clock_source_name, register_clock_source, BootTime};
use fabric_schema::SchemaError;

const SENTINEL: BootTime = BootTime::from_millis(42);

#[test]
fn registered_source_supplies_every_reading_and_cannot_be_replaced() {
    assert_eq!(clock_source_name(), "unregistered CLOCK_MONOTONIC");
    assert_eq!(register_clock_source(|| SENTINEL), Ok(()));
    assert_eq!(clock_source_name(), "registered");
    assert_eq!(BootTime::now(), SENTINEL);
    assert_eq!(
        register_clock_source(|| BootTime::from_millis(7)),
        Err(SchemaError::ClockSourceFixed)
    );
    assert_eq!(BootTime::now(), SENTINEL);
}
