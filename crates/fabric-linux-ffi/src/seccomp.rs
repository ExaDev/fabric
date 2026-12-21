//! Placeholder for M18 `seccomp_unotify` device-node interception wrappers.

/// Supported syscall metadata for `openat`/`openat2` trapping.
pub const fn trap_syscalls_supported() -> bool {
    cfg!(target_os = "linux")
}
