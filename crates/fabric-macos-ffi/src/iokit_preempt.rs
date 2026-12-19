//! Pure-Rust macOS `IOKit` + `NSProcessInfo` owner-preemption probe (`IOHIDSystem`,
//! `AppleSmartBattery`, thermal state, and Low Power Mode).

use serde::{Deserialize, Serialize};

/// Mirror of `NSProcessInfoThermalState` (`0..=3`) across all platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MacOsThermalState {
    Nominal,
    Fair,
    Serious,
    Critical,
}

/// Snapshot of macOS owner HID activity, battery status, thermal state, and Low Power Mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacOsOwnerPreemptSnapshot {
    pub is_macos: bool,
    pub hid_idle_ns: Option<u64>,
    pub thermal_state: MacOsThermalState,
    pub low_power_mode: bool,
    pub on_battery: bool,
    pub battery_percent: Option<u8>,
    pub owner_hid_active: bool,
    pub power_or_thermal_pressure: bool,
}

#[cfg(target_os = "macos")]
const HID_ACTIVE_THRESHOLD_NS: u64 = 30_000_000_000;

/// Query native macOS `IOHIDSystem`, `AppleSmartBattery`, and `NSProcessInfo`.
#[cfg(target_os = "macos")]
#[must_use]
pub fn probe_macos_owner_preempt() -> MacOsOwnerPreemptSnapshot {
    use objc2_foundation::{NSProcessInfo, NSProcessInfoThermalState};

    let info = NSProcessInfo::processInfo();
    let thermal_state = match info.thermalState() {
        NSProcessInfoThermalState::Nominal => MacOsThermalState::Nominal,
        NSProcessInfoThermalState::Fair => MacOsThermalState::Fair,
        NSProcessInfoThermalState::Serious => MacOsThermalState::Serious,
        NSProcessInfoThermalState::Critical => MacOsThermalState::Critical,
        _ => MacOsThermalState::Serious,
    };
    let low_power_mode = info.isLowPowerModeEnabled();

    let hid_idle_ns = darwin::query_hid_idle_ns();
    let (on_battery, battery_percent) = darwin::query_battery_status();

    let owner_hid_active = hid_idle_ns.is_some_and(|ns| ns < HID_ACTIVE_THRESHOLD_NS);
    let power_or_thermal_pressure = matches!(
        thermal_state,
        MacOsThermalState::Serious | MacOsThermalState::Critical
    ) || low_power_mode
        || (on_battery && battery_percent.is_some_and(|pct| pct <= 20));

    MacOsOwnerPreemptSnapshot {
        is_macos: true,
        hid_idle_ns,
        thermal_state,
        low_power_mode,
        on_battery,
        battery_percent,
        owner_hid_active,
        power_or_thermal_pressure,
    }
}

/// Non-macOS targets return a structured `is_macos = false` snapshot cleanly.
#[cfg(not(target_os = "macos"))]
#[must_use]
pub fn probe_macos_owner_preempt() -> MacOsOwnerPreemptSnapshot {
    MacOsOwnerPreemptSnapshot {
        is_macos: false,
        hid_idle_ns: None,
        thermal_state: MacOsThermalState::Nominal,
        low_power_mode: false,
        on_battery: false,
        battery_percent: None,
        owner_hid_active: false,
        power_or_thermal_pressure: false,
    }
}

#[cfg(target_os = "macos")]
mod darwin {
    use core::ffi::{c_char, c_void};
    use std::ffi::CString;
    use std::ptr;

    type CFAllocatorRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;
    type CFTypeID = usize;
    type CFIndex = isize;
    type IOObjectT = u32;
    type IOServiceT = u32;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: i32 = 4;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
        fn IOServiceGetMatchingService(main_port: u32, matching: CFMutableDictionaryRef) -> IOServiceT;
        fn IORegistryEntryCreateCFProperty(
            entry: IOObjectT,
            key: CFStringRef,
            allocator: CFAllocatorRef,
            options: u32,
        ) -> CFTypeRef;
        fn IOObjectRelease(object: IOObjectT) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(
            alloc: CFAllocatorRef,
            c_str: *const c_char,
            encoding: u32,
        ) -> CFStringRef;
        fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;
        fn CFNumberGetTypeID() -> CFTypeID;
        fn CFBooleanGetTypeID() -> CFTypeID;
        fn CFDataGetTypeID() -> CFTypeID;
        fn CFNumberGetValue(number: CFNumberRef, the_type: i32, value_ptr: *mut c_void) -> bool;
        fn CFBooleanGetValue(boolean: CFBooleanRef) -> bool;
        fn CFDataGetLength(the_data: CFDataRef) -> CFIndex;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFRelease(cf: CFTypeRef);
    }

    struct CfOwned(CFTypeRef);

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` came from a CoreFoundation Create/Copy function and is non-null.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    struct IoServiceOwned(IOServiceT);

    impl Drop for IoServiceOwned {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: `self.0` is a live `io_service_t` handle acquired from IOKit.
                unsafe {
                    let _ = IOObjectRelease(self.0);
                }
            }
        }
    }

    fn open_service(name: &str) -> Option<IoServiceOwned> {
        let cname = CString::new(name).ok()?;
        // SAFETY: `cname` is NUL-terminated ASCII/UTF-8 and returned dict is consumed by `IOServiceGetMatchingService`.
        let matching = unsafe { IOServiceMatching(cname.as_ptr()) };
        if matching.is_null() {
            return None;
        }
        // SAFETY: `kIOMainPortDefault` (`0`) and `matching` dictionary consumed by IOKit.
        let svc = unsafe { IOServiceGetMatchingService(0, matching) };
        if svc == 0 {
            None
        } else {
            Some(IoServiceOwned(svc))
        }
    }

    fn create_cf_key(key: &str) -> Option<CfOwned> {
        let ckey = CString::new(key).ok()?;
        // SAFETY: `ckey` is valid NUL-terminated UTF-8; caller owns returned `CFStringRef`.
        let cf = unsafe { CFStringCreateWithCString(ptr::null(), ckey.as_ptr(), K_CF_STRING_ENCODING_UTF8) };
        if cf.is_null() {
            None
        } else {
            Some(CfOwned(cf))
        }
    }

    fn read_cf_i64(svc: &IoServiceOwned, key: &str) -> Option<i64> {
        let cf_key = create_cf_key(key)?;
        // SAFETY: `svc.0` and `cf_key.0` are valid non-null/non-zero CoreFoundation/IOKit handles.
        let raw = unsafe { IORegistryEntryCreateCFProperty(svc.0, cf_key.0, ptr::null(), 0) };
        if raw.is_null() {
            return None;
        }
        let prop = CfOwned(raw);
        // SAFETY: `prop.0` is verified non-null CoreFoundation object.
        let tid = unsafe { CFGetTypeID(prop.0) };
        // SAFETY: Thread-safe constant CFTypeID lookup functions.
        let num_tid = unsafe { CFNumberGetTypeID() };
        // SAFETY: Thread-safe constant CFTypeID lookup functions.
        let data_tid = unsafe { CFDataGetTypeID() };
        if tid == num_tid {
            let mut out: i64 = 0;
            // SAFETY: `prop.0` is confirmed `CFNumberRef`; `out` points to initialized stack `i64`.
            let ok = unsafe {
                CFNumberGetValue(
                    prop.0,
                    K_CF_NUMBER_SINT64_TYPE,
                    (&mut out as *mut i64).cast::<c_void>(),
                )
            };
            if ok { Some(out) } else { None }
        } else if tid == data_tid {
            // SAFETY: `prop.0` is confirmed `CFDataRef`.
            let len = unsafe { CFDataGetLength(prop.0) };
            if len == 8 {
                // SAFETY: `CFDataGetBytePtr` returns valid buffer of `len == 8` bytes.
                let bytes = unsafe {
                    std::slice::from_raw_parts(CFDataGetBytePtr(prop.0), 8)
                };
                let mut arr = [0u8; 8];
                arr.copy_from_slice(bytes);
                let val = i64::from_ne_bytes(arr);
                Some(val)
            } else {
                None
            }
        } else {
            None
        }
    }

    fn read_cf_bool(svc: &IoServiceOwned, key: &str) -> Option<bool> {
        let cf_key = create_cf_key(key)?;
        // SAFETY: `svc.0` and `cf_key.0` are valid handles.
        let raw = unsafe { IORegistryEntryCreateCFProperty(svc.0, cf_key.0, ptr::null(), 0) };
        if raw.is_null() {
            return None;
        }
        let prop = CfOwned(raw);
        // SAFETY: `prop.0` is non-null CoreFoundation object.
        if unsafe { CFGetTypeID(prop.0) == CFBooleanGetTypeID() } {
            // SAFETY: `prop.0` is confirmed `CFBooleanRef`.
            Some(unsafe { CFBooleanGetValue(prop.0) })
        } else {
            None
        }
    }

    pub(super) fn query_hid_idle_ns() -> Option<u64> {
        let svc = open_service("IOHIDSystem")?;
        let raw = read_cf_i64(&svc, "HIDIdleTime")?;
        u64::try_from(raw.max(0)).ok()
    }

    pub(super) fn query_battery_status() -> (bool, Option<u8>) {
        let Some(svc) = open_service("AppleSmartBattery") else {
            return (false, None);
        };
        let external = read_cf_bool(&svc, "ExternalConnected").unwrap_or(true);
        let pct = match (
            read_cf_i64(&svc, "CurrentCapacity"),
            read_cf_i64(&svc, "MaxCapacity"),
        ) {
            (Some(cur), Some(max)) if max > 0 => {
                let ratio = (cur.max(0).saturating_mul(100)) / max;
                u8::try_from(ratio.clamp(0, 100)).ok()
            }
            _ => None,
        };
        (!external, pct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iokit_owner_preempt_probe_returns_consistent_snapshot() {
        let snap = probe_macos_owner_preempt();
        #[cfg(target_os = "macos")]
        {
            assert!(snap.is_macos);
            if let Some(pct) = snap.battery_percent {
                assert!(pct <= 100);
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(!snap.is_macos);
            assert_eq!(snap.thermal_state, MacOsThermalState::Nominal);
        }
    }
}
