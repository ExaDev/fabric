//! Spike S11 integration validation: Native macOS Host Dataplane
//! (objc2 Virtualization.framework / Rosetta, Hypervisor.framework,
//! FSKit / FileProvider / Security frameworks, CLOCK_MONOTONIC_RAW,
//! APFS F_FULLFSYNC, and utun / bridge interfaces).

use fabric_macos_ffi::probe_macos_dataplane;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use fabric_schema::clock::ClockSourceKind;

#[test]
fn spike_s11_native_macos_host_dataplane_probe() {
    let tmp = tempfile::tempdir().unwrap();
    let report = probe_macos_dataplane(tmp.path());

    assert!(report.clock_monotonic_ok);
    #[cfg(target_os = "macos")]
    {
        assert!(report.is_macos);
        assert_eq!(report.clock_source, ClockSourceKind::DarwinContinuousTime);
        #[cfg(target_arch = "aarch64")]
        assert_eq!(report.host_page_size, 16_384);
        #[cfg(not(target_arch = "aarch64"))]
        assert_eq!(report.host_page_size, 4_096);
        let in_vm = std::process::Command::new("sysctl")
            .args(["-n", "kern.hv_vmm_present"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim() == "1");
        if !in_vm {
            assert!(
                report.vz_supported,
                "VZVirtualMachine::isSupported() must be true on bare-metal Apple Silicon host"
            );
        }
        assert!(report.fskit_present, "FSKit.framework expected on macOS >= 15.4");
        assert!(report.file_provider_present);
        assert!(report.security_framework_present);
        assert!(report.apfs_fullfsync_ok);
        assert!(
            !report.utun_interfaces.is_empty(),
            "expected utun interfaces on macOS"
        );
    }

    #[cfg(target_os = "linux")]
    {
        assert!(!report.is_macos);
        assert_eq!(report.clock_source, ClockSourceKind::LinuxClockBoottime);
    }
}
