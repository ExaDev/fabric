//! Take the signals of the calling process as data, for a program that passes them on.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};

use crate::process_state::send_signal;

/// Size of the kernel's signal set in bytes, which the calls below check.
const SIGNAL_SET_BYTES: usize = std::mem::size_of::<u64>();
/// Size of `struct signalfd_siginfo`.
const RECORD_BYTES: usize = 128;
/// `si_code` of a signal that the kernel sends by itself, such as that of a key on a terminal.
const SI_KERNEL: i32 = 0x80;

fn check(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

const fn bit(signal: u32) -> u64 {
    1 << (signal - 1)
}

/// Change the blocked signals of the calling thread, and return those from before.
fn change_mask(how: libc::c_int, signals: u64) -> io::Result<u64> {
    let mut before = 0u64;
    // SAFETY: both sets are kernel signal sets of `SIGNAL_SET_BYTES` and outlive the call.
    check(unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            how,
            &raw const signals,
            &raw mut before,
            SIGNAL_SET_BYTES,
        )
    })?;
    Ok(before)
}

/// A signal that arrived while it was held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldSignal {
    /// Linux signal number.
    pub number: u32,
    /// Whether the kernel sent it, and not a process. A key on a terminal signals the whole foreground process group.
    pub from_kernel: bool,
}

/// Signals of a process with a single thread that wait to be read instead of acting on it. Dropping this lets those that are still unread act.
///
/// The descriptor is readable while a signal waits.
#[derive(Debug)]
pub struct HeldSignals {
    queue: File,
    blocked_before: u64,
}

impl HeldSignals {
    /// Hold `signals`, a set with signal `n` as bit `n - 1`. `SIGKILL` and `SIGSTOP` act whether they are in it or not.
    pub fn hold(signals: u64) -> io::Result<Self> {
        // SAFETY: `signals` is a kernel signal set of `SIGNAL_SET_BYTES` and outlives the call.
        let queue = check(unsafe {
            libc::syscall(
                libc::SYS_signalfd4,
                -1,
                &raw const signals,
                SIGNAL_SET_BYTES,
                libc::SFD_CLOEXEC | libc::SFD_NONBLOCK,
            )
        })?;
        let queue = i32::try_from(queue).map_err(io::Error::other)?;
        // SAFETY: the kernel just returned this descriptor, and nothing else owns it.
        let queue = File::from(unsafe { OwnedFd::from_raw_fd(queue) });
        let blocked_before = change_mask(libc::SIG_BLOCK, signals)?;
        Ok(Self { queue, blocked_before })
    }

    /// The next signal that waits, or `None`.
    pub fn read(&mut self) -> io::Result<Option<HeldSignal>> {
        let mut record = [0u8; RECORD_BYTES];
        match self.queue.read_exact(&mut record) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        }
        let [n0, n1, n2, n3, _, _, _, _, c0, c1, c2, c3, ..] = record;
        Ok(Some(HeldSignal {
            number: u32::from_ne_bytes([n0, n1, n2, n3]),
            from_kernel: i32::from_ne_bytes([c0, c1, c2, c3]) == SI_KERNEL,
        }))
    }

    /// Let `signal` act on this process as it does while it is not held. A process that ignored or blocked it before goes on.
    pub fn act_on(&self, signal: u32) -> io::Result<()> {
        if self.blocked_before & bit(signal) != 0 {
            return Ok(());
        }
        send_signal(std::process::id(), false, signal)?;
        // The signal acts before the first of these calls returns.
        change_mask(libc::SIG_UNBLOCK, bit(signal))?;
        change_mask(libc::SIG_BLOCK, bit(signal))?;
        Ok(())
    }
}

impl AsFd for HeldSignals {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.queue.as_fd()
    }
}

impl Drop for HeldSignals {
    fn drop(&mut self) {
        // It cannot fail with a mask that the kernel returned.
        let _ = change_mask(libc::SIG_SETMASK, self.blocked_before);
    }
}
