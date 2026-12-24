//! The diagnostic name of the clock on hosts where no source can be registered.
#![cfg(target_os = "linux")]

use fabric_schema::clock::clock_source_name;

#[test]
fn linux_reads_the_suspend_aware_boot_clock() {
    assert_eq!(clock_source_name(), "CLOCK_BOOTTIME");
}
