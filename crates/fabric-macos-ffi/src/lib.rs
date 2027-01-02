//! Isolated Tier B pure-Rust macOS host dataplane FFI & capability probe
//! (`objc2-virtualization`, `Virtualization.framework` / Rosetta 2, `Hypervisor.framework`,
//! `FSKit` / `FileProvider`, `Security.framework`, `utun*` / `bridge*`,
//! `CLOCK_MONOTONIC_RAW`, and APFS `F_FULLFSYNC`).

#[cfg(target_os = "macos")]
pub mod clock;
pub mod fsevents_watch;
pub mod hvf_driver;
pub mod hvf_vmm;
pub mod iokit_preempt;
pub mod network_path;
pub mod system_power;
#[cfg(target_os = "macos")]
pub mod vmm_sandbox;
pub mod vz_driver;

use std::path::Path;

use fabric_schema::clock::{BootTime, ClockSourceKind};
use serde::{Deserialize, Serialize};

/// Structured Spike S11 probe report for native macOS host dataplane readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacOsDataplaneReport {
    pub is_macos: bool,
    pub os_version: String,
    pub arch: String,
    pub host_page_size: u64,
    pub vz_supported: bool,
    pub rosetta_availability: String,
    pub hv_support: Option<u32>,
    pub fskit_present: bool,
    pub file_provider_present: bool,
    pub security_framework_present: bool,
    pub utun_interfaces: Vec<String>,
    pub bridge_interfaces: Vec<String>,
    pub clock_source: ClockSourceKind,
    pub clock_monotonic_ok: bool,
    pub apfs_fullfsync_ok: bool,
}

#[cfg(target_os = "macos")]
fn run_cmd_trimmed(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(target_os = "macos")]
fn test_apfs_fullfsync(scratch_dir: &Path) -> bool {
    use std::fs::OpenOptions;
    use std::io::Write;

    if std::fs::create_dir_all(scratch_dir).is_err() {
        return false;
    }
    let probe_path = scratch_dir.join(".s11-apfs-probe");
    let res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&probe_path)?;
        f.write_all(b"fabric-s11-apfs-fullfsync")?;
        match rustix::fs::fcntl_fullfsync(&f).map_err(std::io::Error::from) {
            Ok(()) => Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::Unsupported
                    || e.kind() == std::io::ErrorKind::InvalidInput =>
            {
                f.sync_all()
            }
            Err(e) => Err(e),
        }
    })();
    let _ = std::fs::remove_file(&probe_path);
    res.is_ok()
}

/// Probe native macOS host dataplane primitives (or return structured non-macOS report elsewhere).
pub fn probe_macos_dataplane(scratch_dir: &Path) -> MacOsDataplaneReport {
    let t1 = BootTime::now();
    let t2 = BootTime::now();
    let clock_monotonic_ok = t2 >= t1;
    let clock_source = ClockSourceKind::host_default();

    #[cfg(target_os = "macos")]
    {
        use objc2_virtualization::VZVirtualMachine;

        // SAFETY: Objective-C class-level capability query on Virtualization.framework
        // takes no pointers or shared state and returns a boolean support indicator.
        let vz_supported = unsafe { VZVirtualMachine::isSupported() };

        #[cfg(target_arch = "aarch64")]
        let rosetta_availability = {
            use objc2_virtualization::{VZLinuxRosettaAvailability, VZLinuxRosettaDirectoryShare};
            // SAFETY: Objective-C class-level capability query on Virtualization.framework
            // checks Rosetta translation availability for Linux guests without mutating state.
            match unsafe { VZLinuxRosettaDirectoryShare::availability() } {
                VZLinuxRosettaAvailability::NotSupported => "not-supported".to_string(),
                VZLinuxRosettaAvailability::NotInstalled => "not-installed".to_string(),
                VZLinuxRosettaAvailability::Installed => "installed".to_string(),
                other => format!("unknown({})", other.0),
            }
        };
        #[cfg(not(target_arch = "aarch64"))]
        let rosetta_availability = "not-supported".to_string();

        let os_version = run_cmd_trimmed("sw_vers", &["-productVersion"])
            .unwrap_or_else(|| "macos-unknown".to_string());
        let hv_support = run_cmd_trimmed("sysctl", &["-n", "kern.hv_support"])
            .and_then(|s| s.parse::<u32>().ok());
        let host_page_size = run_cmd_trimmed("sysctl", &["-n", "hw.pagesize"])
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(16_384);

        let ifaces = run_cmd_trimmed("ifconfig", &["-l"]).unwrap_or_default();
        let mut utun_interfaces = Vec::new();
        let mut bridge_interfaces = Vec::new();
        for tok in ifaces.split_whitespace() {
            if tok.starts_with("utun") {
                utun_interfaces.push(tok.to_string());
            } else if tok.starts_with("bridge") {
                bridge_interfaces.push(tok.to_string());
            }
        }

        let fw_dir = Path::new("/System/Library/Frameworks");
        let fskit_present = fw_dir.join("FSKit.framework").exists();
        let file_provider_present = fw_dir.join("FileProvider.framework").exists();
        let security_framework_present = fw_dir.join("Security.framework").exists();
        let apfs_fullfsync_ok = test_apfs_fullfsync(scratch_dir);

        MacOsDataplaneReport {
            is_macos: true,
            os_version,
            arch: std::env::consts::ARCH.to_string(),
            host_page_size,
            vz_supported,
            rosetta_availability,
            hv_support,
            fskit_present,
            file_provider_present,
            security_framework_present,
            utun_interfaces,
            bridge_interfaces,
            clock_source,
            clock_monotonic_ok,
            apfs_fullfsync_ok,
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = scratch_dir;
        MacOsDataplaneReport {
            is_macos: false,
            os_version: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            host_page_size: 4096,
            vz_supported: false,
            rosetta_availability: "not-macos".to_string(),
            hv_support: None,
            fskit_present: false,
            file_provider_present: false,
            security_framework_present: false,
            utun_interfaces: Vec::new(),
            bridge_interfaces: Vec::new(),
            clock_source,
            clock_monotonic_ok,
            apfs_fullfsync_ok: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_dataplane_probe_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let report = probe_macos_dataplane(dir.path());
        assert!(report.clock_monotonic_ok);
        #[cfg(target_os = "macos")]
        {
            assert!(report.is_macos);
            assert!(report.apfs_fullfsync_ok);
            assert_eq!(report.clock_source, ClockSourceKind::DarwinContinuousTime);
            assert!(report.security_framework_present);
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(!report.is_macos);
        }
    }
}
