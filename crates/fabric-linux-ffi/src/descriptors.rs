//! The descriptors that a command inherits.

use std::process::Command;

/// Have `command` start with no descriptor above standard error, whatever the process that starts it has open without close-on-exec. The descriptors are marked and not closed, so they still work until the program runs.
#[cfg(target_os = "linux")]
pub fn start_with_standard_streams_only(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    const FIRST: libc::c_uint = 3;
    let mark = || {
        // SAFETY: `close_range` takes no pointers, and with this flag it closes nothing.
        let result = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                FIRST,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        };
        if result < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    // SAFETY: the closure only makes a system call, which a child of a process with threads may do.
    unsafe { command.pre_exec(mark) };
}

/// Only a Linux guest has the exec hook that asks for this.
#[cfg(not(target_os = "linux"))]
pub fn start_with_standard_streams_only(_command: &mut Command) {}
