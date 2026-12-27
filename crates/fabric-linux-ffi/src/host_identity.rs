//! What the kernel tells about its processors and itself in files. The process of a VMM reads it before it enters the jail, from which it reaches no path.

use std::fs;
use std::sync::OnceLock;

use fabric_schema::cpu_abi::silicon_of_midrs;

/// The part of [`fabric_schema::cpu_abi::Arm64HostCpu`] that comes from files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIdentity {
    pub silicon: String,
    pub os_version: String,
}

static IDENTITY: OnceLock<Result<HostIdentity, String>> = OnceLock::new();

/// The identity of this host, which is read once.
///
/// # Errors
///
/// Why it could not be read. A processor that is not ARM64 has none.
pub fn host_identity() -> Result<&'static HostIdentity, String> {
    IDENTITY.get_or_init(read).as_ref().map_err(Clone::clone)
}

fn read() -> Result<HostIdentity, String> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").map_err(|e| format!("read the release of the kernel: {e}"))?;
    Ok(HostIdentity { silicon: silicon_of_midrs(midrs()?), os_version: format!("linux {}", release.trim()) })
}

/// `MIDR_EL1` of every processor that is online, as the kernel shows them.
fn midrs() -> Result<Vec<u64>, String> {
    const CPUS: &str = "/sys/devices/system/cpu";
    let mut midrs = Vec::new();
    for entry in fs::read_dir(CPUS).map_err(|e| format!("read {CPUS}: {e}"))? {
        let path = entry.map_err(|e| format!("read {CPUS}: {e}"))?.path().join("regs/identification/midr_el1");
        // Only the directory of an online processor has the file.
        if !path.exists() {
            continue;
        }
        let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let midr = u64::from_str_radix(text.trim().trim_start_matches("0x"), 16)
            .map_err(|e| format!("{} holds {text:?}: {e}", path.display()))?;
        midrs.push(midr);
    }
    if midrs.is_empty() {
        return Err(format!("no processor in {CPUS} shows its MIDR_EL1"));
    }
    Ok(midrs)
}
