//! A connection that stays open for as long as a command runs, whatever the command does with the descriptors that it inherits.

/// First argument that makes this program run [`hold`].
pub const HOLD_ARG: &str = "__hold-connection";

#[cfg(target_os = "linux")]
pub use linux::hold;
#[cfg(target_os = "linux")]
pub(crate) use linux::keep_open;

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Read};
    use std::os::fd::{BorrowedFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_setfd, retry_on_intr};
    use rustix::process::{PidfdFlags, getpid, pidfd_open};

    use super::HOLD_ARG;

    /// Lowest descriptor that a command can inherit the connection as. A script picks lower ones for itself, and would close the connection if it had one of those.
    const INHERITED_FROM: i32 = 100;

    /// What the first [`hold`] says once the second one runs.
    const HELD: &str = "held";

    /// Keep `connection` open until this process has ended, and everything that inherits the returned descriptor has ended too. This process can become another program in between.
    ///
    /// The descriptor counts what the program leaves behind. A process outside the program counts the program itself, which may close every descriptor that it did not open, as `sudo` does.
    pub(crate) fn keep_open(connection: BorrowedFd<'_>) -> io::Result<OwnedFd> {
        let this_process = pidfd_open(getpid(), PidfdFlags::empty())?;
        let mut holder = Command::new("/proc/self/exe")
            .arg(HOLD_ARG)
            .current_dir("/")
            // A key of the terminal signals the group of the command.
            .process_group(0)
            .stdin(this_process)
            .stdout(connection.try_clone_to_owned()?)
            .stderr(Stdio::piped())
            .spawn()?;
        let mut said = String::new();
        if let Some(mut stderr) = holder.stderr.take() {
            stderr.read_to_string(&mut said)?;
        }
        // Without this the program would find a child that it did not start. The wait fails where this process ignores the end of its children, and leaves none behind either.
        let _ = holder.wait();
        if said != HELD {
            return Err(io::Error::other(format!("hold the connection to the host: {said}")));
        }
        let inherited = fcntl_dupfd_cloexec(connection, INHERITED_FROM)?;
        fcntl_setfd(&inherited, FdFlags::empty())?;
        Ok(inherited)
    }

    /// Hold the connection on standard output until the process that standard input is a pidfd of has ended. Returns the exit code.
    ///
    /// The first call only starts a second one with an argument more and ends, so that the second is no child of that process.
    pub fn hold(args: &[String]) -> i32 {
        if args.is_empty() {
            let started = Command::new("/proc/self/exe").args([HOLD_ARG, "detached"]).stderr(Stdio::null()).spawn();
            return match started {
                Ok(_) => {
                    eprint!("{HELD}");
                    0
                }
                Err(e) => {
                    eprint!("{e}");
                    1
                }
            };
        }
        let process = io::stdin();
        let ended = retry_on_intr(|| poll(&mut [PollFd::new(&process, PollFlags::IN)], None));
        i32::from(ended.is_err())
    }
}

/// Only a guest gets a device, and guests run Linux.
#[cfg(not(target_os = "linux"))]
pub(crate) fn keep_open(_connection: std::os::fd::BorrowedFd<'_>) -> std::io::Result<std::os::fd::OwnedFd> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "a connection is held for a command only on Linux"))
}

#[cfg(not(target_os = "linux"))]
pub fn hold(_args: &[String]) -> i32 {
    1
}
