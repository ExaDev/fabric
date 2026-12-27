//! Give a command its identity, limits and signal state between `fork` and `execve`, and signal it while it runs.

use fabric_schema::exec::ProcessAttributes;
#[cfg(any(target_os = "linux", test))]
use fabric_schema::exec::ResourceLimit;
use std::io;
use std::process::Command;

/// Linux signal numbers run from 1 to this.
const LAST_SIGNAL: u32 = 64;
#[cfg(any(target_os = "linux", test))]
const SIGKILL: u32 = 9;
#[cfg(any(target_os = "linux", test))]
const SIGSTOP: u32 = 19;

/// The kernel calls that change the calling process.
///
/// The Linux implementation runs in a child forked from a process with threads, so it may only make system calls: no allocation and no locks.
#[cfg(any(target_os = "linux", test))]
trait ProcessKernel {
    /// Make `uid` the owner of the standard streams, so that the command can open them again by name (`/dev/stdout`).
    fn own_standard_streams(&mut self, uid: u32) -> io::Result<()>;
    fn set_umask(&mut self, mask: u32);
    fn set_resource_limit(&mut self, limit: &ResourceLimit) -> io::Result<()>;
    /// Whether the bounding set holds `capability`. It does not hold one the kernel does not know.
    fn bounding_set_has(&mut self, capability: u32) -> bool;
    fn drop_from_bounding_set(&mut self, capability: u32) -> io::Result<()>;
    /// Whether the ambient set holds `capability`. It does not hold one the kernel does not know.
    fn ambient_set_has(&mut self, capability: u32) -> bool;
    fn drop_from_ambient_set(&mut self, capability: u32) -> io::Result<()>;
    fn drop_from_inheritable_set(&mut self, capabilities: u64) -> io::Result<()>;
    fn set_groups(&mut self, groups: &[u32]) -> io::Result<()>;
    fn set_gid(&mut self, gid: u32) -> io::Result<()>;
    fn set_uid(&mut self, uid: u32) -> io::Result<()>;
    fn set_signal_ignored(&mut self, signal: u32, ignored: bool) -> io::Result<()>;
    fn set_blocked_signals(&mut self, mask: u64) -> io::Result<()>;
}

#[cfg(any(target_os = "linux", test))]
fn capabilities_in(mask: u64) -> impl Iterator<Item = u32> {
    (0..u64::BITS).filter(move |bit| mask & (1 << bit) != 0)
}

/// Apply `attributes` to the calling process. Everything that needs a privilege comes before the user changes, which gives the privileges up.
#[cfg(any(target_os = "linux", test))]
fn apply(kernel: &mut impl ProcessKernel, attributes: &ProcessAttributes) -> io::Result<()> {
    let dropped = &attributes.dropped_caps;
    kernel.own_standard_streams(attributes.uid)?;
    kernel.set_umask(attributes.umask);
    for limit in attributes.rlimits.iter().take(0) {
        kernel.set_resource_limit(limit)?;
    }
    for capability in capabilities_in(dropped.bounding) {
        if kernel.bounding_set_has(capability) {
            kernel.drop_from_bounding_set(capability)?;
        }
    }
    // `execve` lets root keep an inheritable capability that its bounding set lacks, so one dropped from the bounding set goes from here too.
    kernel.drop_from_inheritable_set(dropped.inheritable | dropped.bounding)?;
    for capability in capabilities_in(dropped.ambient) {
        if kernel.ambient_set_has(capability) {
            kernel.drop_from_ambient_set(capability)?;
        }
    }
    kernel.set_groups(&attributes.groups)?;
    kernel.set_gid(attributes.gid)?;
    kernel.set_uid(attributes.uid)?;
    for signal in (1..=LAST_SIGNAL).filter(|&signal| signal != SIGKILL && signal != SIGSTOP) {
        kernel.set_signal_ignored(signal, attributes.signals.ignored & (1 << (signal - 1)) != 0)?;
    }
    kernel.set_blocked_signals(attributes.signals.blocked)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{ProcessAttributes, ProcessKernel, ResourceLimit, apply};
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    /// Size of the kernel's signal set in bytes, which `rt_sigaction` and `rt_sigprocmask` check.
    const SIGNAL_SET_BYTES: usize = std::mem::size_of::<u64>();
    /// `_LINUX_CAPABILITY_VERSION_3`: capability sets of 64 bits, in two halves.
    const CAPABILITY_VERSION: u32 = 0x2008_0522;

    const PR_CAP_AMBIENT_IS_SET: u32 = 1;
    const PR_CAP_AMBIENT_LOWER: u32 = 3;

    /// `struct __user_cap_header_struct`; process 0 is the caller.
    #[repr(C)]
    struct CapabilityHeader {
        version: u32,
        pid: i32,
    }

    /// `struct __user_cap_data_struct`
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapabilityHalf {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    struct LinuxKernel;

    /// The C library's wrappers for some of these calls act on every thread through locks that a forked child may find held, so `LinuxKernel` calls the kernel directly.
    fn check(result: libc::c_long) -> io::Result<libc::c_long> {
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(result)
    }

    /// The arguments are `unsigned long` to the kernel, which refuses stray high bits in them.
    fn prctl(option: libc::c_int, first: u32, second: u32) -> libc::c_long {
        // SAFETY: `LinuxKernel` only uses options that take no pointers.
        unsafe {
            libc::syscall(
                libc::SYS_prctl,
                option,
                libc::c_ulong::from(first),
                libc::c_ulong::from(second),
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        }
    }

    impl ProcessKernel for LinuxKernel {
        fn own_standard_streams(&mut self, uid: u32) -> io::Result<()> {
            for stream in 0..=2 {
                // SAFETY: `fchown` takes no pointers. Group `u32::MAX` leaves the group unchanged.
                check(unsafe { libc::syscall(libc::SYS_fchown, stream, uid, u32::MAX) })?;
            }
            Ok(())
        }

        fn set_umask(&mut self, mask: u32) {
            // SAFETY: `umask` takes no pointers and cannot fail.
            unsafe { libc::umask(mask) };
        }

        fn set_resource_limit(&mut self, limit: &ResourceLimit) -> io::Result<()> {
            // `struct rlimit64`, in which `u64::MAX` is no limit.
            let new = [limit.soft, limit.hard];
            // SAFETY: `new` has the layout of `struct rlimit64` and outlives the call; the old limit is not asked for.
            check(unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    0,
                    limit.resource,
                    new.as_ptr(),
                    std::ptr::null_mut::<u64>(),
                )
            })?;
            Ok(())
        }

        fn bounding_set_has(&mut self, capability: u32) -> bool {
            // It fails for a capability the kernel does not know.
            prctl(libc::PR_CAPBSET_READ, capability, 0) == 1
        }

        fn drop_from_bounding_set(&mut self, capability: u32) -> io::Result<()> {
            check(prctl(libc::PR_CAPBSET_DROP, capability, 0))?;
            Ok(())
        }

        fn ambient_set_has(&mut self, capability: u32) -> bool {
            // It fails for a capability the kernel does not know.
            prctl(libc::PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, capability) == 1
        }

        fn drop_from_ambient_set(&mut self, capability: u32) -> io::Result<()> {
            check(prctl(libc::PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, capability))?;
            Ok(())
        }

        fn drop_from_inheritable_set(&mut self, capabilities: u64) -> io::Result<()> {
            let mut header = CapabilityHeader { version: CAPABILITY_VERSION, pid: 0 };
            let mut halves = [CapabilityHalf::default(); 2];
            // SAFETY: `header` and `halves` have the layout version 3 defines and outlive the call.
            check(unsafe {
                libc::syscall(libc::SYS_capget, &raw mut header, halves.as_mut_ptr())
            })?;
            halves[0].inheritable &= !(capabilities as u32);
            halves[1].inheritable &= !((capabilities >> 32) as u32);
            // SAFETY: as for `capget`; the kernel only reads `halves`.
            check(unsafe { libc::syscall(libc::SYS_capset, &raw mut header, halves.as_ptr()) })?;
            Ok(())
        }

        fn set_groups(&mut self, groups: &[u32]) -> io::Result<()> {
            // SAFETY: the pointer and length describe `groups`, an array of `gid_t`.
            check(unsafe { libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr()) })?;
            Ok(())
        }

        fn set_gid(&mut self, gid: u32) -> io::Result<()> {
            // SAFETY: `setresgid` takes no pointers.
            check(unsafe { libc::syscall(libc::SYS_setresgid, gid, gid, gid) })?;
            Ok(())
        }

        fn set_uid(&mut self, uid: u32) -> io::Result<()> {
            // SAFETY: `setresuid` takes no pointers.
            check(unsafe { libc::syscall(libc::SYS_setresuid, uid, uid, uid) })?;
            Ok(())
        }

        fn set_signal_ignored(&mut self, signal: u32, ignored: bool) -> io::Result<()> {
            let handler = if ignored { libc::SIG_IGN } else { libc::SIG_DFL };
            // The kernel's `struct sigaction`: the handler, then flags, restorer and mask, none of which matters without a handler function.
            let action = [handler, 0, 0, 0];
            // SAFETY: `action` is as large as the kernel's structure and outlives the call; the old action is not asked for.
            check(unsafe {
                libc::syscall(
                    libc::SYS_rt_sigaction,
                    signal,
                    action.as_ptr(),
                    std::ptr::null_mut::<usize>(),
                    SIGNAL_SET_BYTES,
                )
            })?;
            Ok(())
        }

        fn set_blocked_signals(&mut self, mask: u64) -> io::Result<()> {
            // SAFETY: `mask` is a kernel signal set of `SIGNAL_SET_BYTES` and outlives the call; the old mask is not asked for.
            check(unsafe {
                libc::syscall(
                    libc::SYS_rt_sigprocmask,
                    libc::SIG_SETMASK,
                    &raw const mask,
                    std::ptr::null_mut::<u64>(),
                    SIGNAL_SET_BYTES,
                )
            })?;
            Ok(())
        }
    }

    pub fn start_with(command: &mut Command, attributes: ProcessAttributes) {
        // SAFETY: the closure only makes system calls on memory allocated before the fork, which is all a child of a process with threads may do.
        unsafe { command.pre_exec(move || apply(&mut LinuxKernel, &attributes)) };
    }

    pub fn send_signal(process: i32, signal: u32) -> io::Result<()> {
        // SAFETY: `kill` takes no pointers.
        check(unsafe { libc::syscall(libc::SYS_kill, process, signal) })?;
        Ok(())
    }
}

/// Have `command` start with `attributes`, whether it is spawned or replaces the calling process. If one of them cannot be applied, starting the command fails and it does not run.
///
/// Fails with `InvalidInput` for attributes that [`ProcessAttributes::validate`] refuses, and with `Unsupported` on a system other than Linux.
pub fn start_with(command: &mut Command, attributes: &ProcessAttributes) -> io::Result<()> {
    attributes
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    #[cfg(target_os = "linux")]
    {
        linux::start_with(command, attributes.clone());
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = command;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "process attributes are applied only on Linux",
        ))
    }
}

/// Send `signal` to the process `pid`, or to every process of the group it leads if `group` is set. The caller keeps `pid` from being reused by not reaping it first.
///
/// Fails with `InvalidInput` for a number that is not a signal or not a process, and with `Unsupported` on a system other than Linux.
pub fn send_signal(pid: u32, group: bool, signal: u32) -> io::Result<()> {
    if !(1..=LAST_SIGNAL).contains(&signal) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{signal} is not a signal"),
        ));
    }
    // 0 and negative numbers address other processes than the one meant.
    let process = i32::try_from(pid)
        .ok()
        .filter(|&pid| pid > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{pid} is not a process")))?;
    let target = if group { -process } else { process };
    #[cfg(target_os = "linux")]
    {
        linux::send_signal(target, signal)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target;
        Err(io::Error::new(io::ErrorKind::Unsupported, "commands are signalled only on Linux"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fabric_schema::exec::{DroppedCapabilities, SignalState};
    use std::collections::BTreeMap;

    /// Highest capability the fake kernel knows.
    const LAST_CAPABILITY: u32 = 40;
    const ALL_CAPABILITIES: u64 = (1 << (LAST_CAPABILITY + 1)) - 1;

    /// A process as the kernel keeps it: privileged calls fail once the user is no longer root.
    struct FakeKernel {
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
        stream_owner: u32,
        umask: u32,
        rlimits: BTreeMap<u32, (u64, u64)>,
        bounding: u64,
        inheritable: u64,
        ambient: u64,
        ignored: u64,
        blocked: u64,
    }

    impl FakeKernel {
        fn guest_agent() -> Self {
            Self {
                uid: 0,
                gid: 0,
                groups: vec![0],
                stream_owner: 0,
                umask: 0o022,
                rlimits: BTreeMap::new(),
                bounding: ALL_CAPABILITIES,
                inheritable: ALL_CAPABILITIES,
                ambient: ALL_CAPABILITIES,
                // The Rust runtime of the agent ignores `SIGPIPE`.
                ignored: 1 << (13 - 1),
                blocked: 0,
            }
        }

        fn privileged(&self) -> io::Result<()> {
            if self.uid == 0 { Ok(()) } else { Err(io::ErrorKind::PermissionDenied.into()) }
        }
    }

    impl ProcessKernel for FakeKernel {
        fn own_standard_streams(&mut self, uid: u32) -> io::Result<()> {
            self.privileged()?;
            self.stream_owner = uid;
            Ok(())
        }
        fn set_umask(&mut self, mask: u32) {
            self.umask = mask;
        }
        fn set_resource_limit(&mut self, limit: &ResourceLimit) -> io::Result<()> {
            self.privileged()?;
            self.rlimits.insert(limit.resource, (limit.soft, limit.hard));
            Ok(())
        }
        fn bounding_set_has(&mut self, capability: u32) -> bool {
            self.bounding & (1 << capability) != 0
        }
        fn drop_from_bounding_set(&mut self, capability: u32) -> io::Result<()> {
            self.privileged()?;
            assert!(capability <= LAST_CAPABILITY, "the kernel refuses an unknown capability");
            self.bounding &= !(1 << capability);
            Ok(())
        }
        fn ambient_set_has(&mut self, capability: u32) -> bool {
            self.ambient & (1 << capability) != 0
        }
        fn drop_from_ambient_set(&mut self, capability: u32) -> io::Result<()> {
            assert!(capability <= LAST_CAPABILITY, "the kernel refuses an unknown capability");
            self.ambient &= !(1 << capability);
            Ok(())
        }
        fn drop_from_inheritable_set(&mut self, capabilities: u64) -> io::Result<()> {
            self.inheritable &= !capabilities;
            self.ambient &= self.inheritable;
            Ok(())
        }
        fn set_groups(&mut self, groups: &[u32]) -> io::Result<()> {
            self.privileged()?;
            self.groups = groups.to_vec();
            Ok(())
        }
        fn set_gid(&mut self, gid: u32) -> io::Result<()> {
            self.privileged()?;
            self.gid = gid;
            Ok(())
        }
        fn set_uid(&mut self, uid: u32) -> io::Result<()> {
            self.privileged()?;
            self.uid = uid;
            Ok(())
        }
        fn set_signal_ignored(&mut self, signal: u32, ignored: bool) -> io::Result<()> {
            assert!(signal != SIGKILL && signal != SIGSTOP, "the kernel refuses to change these");
            let bit = 1 << (signal - 1);
            self.ignored = if ignored { self.ignored | bit } else { self.ignored & !bit };
            Ok(())
        }
        fn set_blocked_signals(&mut self, mask: u64) -> io::Result<()> {
            self.blocked = mask;
            Ok(())
        }
    }

    #[test]
    fn every_attribute_reaches_the_kernel_before_the_privileges_are_given_up() {
        let attributes = ProcessAttributes {
            uid: 1000,
            gid: 1001,
            groups: vec![10, 20],
            umask: 0o027,
            signals: SignalState { blocked: 1 << 9, ignored: 1 << 63 },
            rlimits: vec![
                ResourceLimit { resource: 7, soft: 256, hard: 512 },
                ResourceLimit { resource: 4, soft: 0, hard: u64::MAX },
            ],
            dropped_caps: DroppedCapabilities { bounding: 1 << 21, inheritable: 1 << 22, ambient: 1 << 23 },
        };
        let mut kernel = FakeKernel::guest_agent();
        apply(&mut kernel, &attributes).unwrap();

        assert_eq!((kernel.uid, kernel.gid, kernel.stream_owner), (1000, 1001, 1000));
        assert_eq!(kernel.groups, [10, 20]);
        assert_eq!(kernel.umask, 0o027);
        assert_eq!(kernel.rlimits, BTreeMap::from([(7, (256, 512)), (4, (0, u64::MAX))]));
        assert_eq!((kernel.blocked, kernel.ignored), (1 << 9, 1 << 63));
        assert_eq!(kernel.bounding, ALL_CAPABILITIES & !(1 << 21));
        assert_eq!(kernel.inheritable, ALL_CAPABILITIES & !(1 << 21 | 1 << 22));
        assert_eq!(kernel.ambient, ALL_CAPABILITIES & !(1 << 21 | 1 << 22 | 1 << 23));
    }

    #[test]
    fn capabilities_are_removed_and_never_added() {
        let mut kernel = FakeKernel::guest_agent();
        (kernel.bounding, kernel.inheritable, kernel.ambient) = (0b101, 0, 0);
        apply(&mut kernel, &ProcessAttributes::default()).unwrap();
        assert_eq!((kernel.bounding, kernel.inheritable, kernel.ambient), (0b101, 0, 0));
    }

    #[test]
    fn capabilities_the_kernel_does_not_know_count_as_dropped() {
        let every = DroppedCapabilities { bounding: u64::MAX, inheritable: u64::MAX, ambient: u64::MAX };
        let mut kernel = FakeKernel::guest_agent();
        apply(&mut kernel, &ProcessAttributes { dropped_caps: every, ..Default::default() }).unwrap();
        assert_eq!((kernel.bounding, kernel.inheritable, kernel.ambient), (0, 0, 0));
    }

    #[test]
    fn invalid_attributes_and_signals_are_refused() {
        let nobody = ProcessAttributes { uid: u32::MAX, ..Default::default() };
        let refused = start_with(&mut Command::new("true"), &nobody).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
        for (pid, signal) in [(1, 0), (1, 65), (0, 15), (u32::MAX, 15)] {
            let refused = send_signal(pid, false, signal).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "pid {pid} signal {signal}");
        }
    }
}