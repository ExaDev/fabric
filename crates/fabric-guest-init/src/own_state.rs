//! What a program that stands in for a guest command was started with, so that the command can be started the same way elsewhere.

use std::io;

use fabric_schema::exec::ProcessAttributes;

/// User, limits and signal state of the calling process.
///
/// The Rust runtime ignores `SIGPIPE` before `main`, which hides what the process was started with, so it is reported as not ignored.
///
/// Fails when `/proc` does not say, and with `Unsupported` on a system other than Linux.
#[cfg(target_os = "linux")]
pub fn own_process_attributes() -> io::Result<ProcessAttributes> {
    use fabric_schema::exec::{DroppedCapabilities, ResourceLimit, SignalState};
    use rustix::fs::Mode;
    use rustix::process::{Resource, getegid, geteuid, getgroups, getrlimit, umask};

    const RESOURCES: [Resource; 16] = [
        Resource::Cpu,
        Resource::Fsize,
        Resource::Data,
        Resource::Stack,
        Resource::Core,
        Resource::Rss,
        Resource::Nproc,
        Resource::Nofile,
        Resource::Memlock,
        Resource::As,
        Resource::Locks,
        Resource::Sigpending,
        Resource::Msgqueue,
        Resource::Nice,
        Resource::Rtprio,
        Resource::Rttime,
    ];
    const SIGPIPE: u32 = 13;

    let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, format!("no {what}"));
    let status = std::fs::read_to_string("/proc/self/status")?;
    let mask = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
            .ok_or_else(|| invalid(name))
    };
    let last_capability = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse::<u32>()
        .map_err(|_| invalid("last capability"))?;
    let known_capabilities = u64::MAX >> (u64::BITS - 1).saturating_sub(last_capability);

    // `umask` can only be read by setting it.
    let umask_bits = umask(Mode::empty());
    umask(umask_bits);

    Ok(ProcessAttributes {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
        groups: getgroups()?.iter().map(|group| group.as_raw()).collect(),
        umask: umask_bits.bits(),
        signals: SignalState {
            blocked: mask("SigBlk:")?,
            ignored: mask("SigIgn:")? & !(1 << (SIGPIPE - 1)),
        },
        rlimits: RESOURCES
            .into_iter()
            .map(|resource| {
                let limit = getrlimit(resource);
                ResourceLimit {
                    resource: resource as u32,
                    soft: limit.current.unwrap_or(u64::MAX),
                    hard: limit.maximum.unwrap_or(u64::MAX),
                }
            })
            .collect(),
        dropped_caps: DroppedCapabilities {
            bounding: known_capabilities & !mask("CapBnd:")?,
            inheritable: known_capabilities & !mask("CapInh:")?,
            ambient: known_capabilities & !mask("CapAmb:")?,
        },
    })
}

/// User, limits and signal state of the calling process, which only Linux reports.
#[cfg(not(target_os = "linux"))]
pub fn own_process_attributes() -> io::Result<ProcessAttributes> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "process attributes are read only on Linux",
    ))
}
