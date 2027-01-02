//! Start a program in a network namespace that exists already, as `ip netns exec` does, and move a thread into a new one.

use std::io;
use std::path::Path;
use std::process::Command;

/// A network namespace, which exists for as long as this is held, whatever becomes of its path.
#[derive(Debug, Clone)]
pub struct NetworkNamespace {
    #[cfg(target_os = "linux")]
    file: std::sync::Arc<std::fs::File>,
    #[cfg(not(target_os = "linux"))]
    never: std::convert::Infallible,
}

impl NetworkNamespace {
    /// The one at `path`, such as `/run/netns/name` or `/proc/<pid>/ns/net`. A path to something else is found out only when a program is started. Fails with `Unsupported` on a system other than Linux.
    pub fn open(path: &Path) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self { file: std::sync::Arc::new(std::fs::File::open(path)?) })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            Err(io::Error::new(io::ErrorKind::Unsupported, "network namespaces exist only on Linux"))
        }
    }

    /// Whether it is the one of the calling thread.
    pub fn is_own(&self) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;

            let (this, own) = (self.file.metadata()?, std::fs::metadata("/proc/thread-self/ns/net")?);
            Ok((this.dev(), this.ino()) == (own.dev(), own.ino()))
        }
        #[cfg(not(target_os = "linux"))]
        match self.never {}
    }

    /// Have `command` start in this namespace, with a `/sys` that shows the interfaces of it. It gets a mount namespace for that, which takes the later mounts of the caller. If any of it fails, starting the command fails and it does not run. It takes `CAP_SYS_ADMIN`.
    pub fn start_in(&self, command: &mut Command) {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;

            let file = std::sync::Arc::clone(&self.file);
            // SAFETY: the closure only makes system calls on memory allocated before the fork, which is all a child of a process with threads may do.
            unsafe { command.pre_exec(move || enter(&file)) };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = command;
            match self.never {}
        }
    }
}

/// Move the calling process into the namespace of `file`. It runs in a child forked from a process with threads, so it may only make system calls: no allocation and no locks.
#[cfg(target_os = "linux")]
fn enter(file: &std::fs::File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::ptr;

    let check = |result: libc::c_int| if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) };
    // SAFETY: `setns` takes no pointers, and `file` is open during the call.
    check(unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) })?;
    // SAFETY: `unshare` takes no pointers.
    check(unsafe { libc::unshare(libc::CLONE_NEWNS) })?;
    // SAFETY: the target is a C string, and the other pointers are not used with these flags.
    check(unsafe {
        libc::mount(ptr::null(), c"/".as_ptr(), ptr::null(), libc::MS_REC | libc::MS_SLAVE, ptr::null())
    })?;
    let kind = c"sysfs".as_ptr();
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    // A `sysfs` shows the interfaces of the network namespace that it is mounted from.
    // SAFETY: the strings are C strings, and `sysfs` needs no data.
    check(unsafe { libc::mount(kind, c"/sys".as_ptr(), kind, flags, ptr::null()) })
}

/// Moves the calling thread into a new network namespace, and returns the id of the thread, by which `ip` finds the namespace. The other threads stay where they are. A thread or process that the calling one starts later begins in the new namespace.
///
/// Nothing else refers to the namespace, so the kernel deletes it and the devices in it when the last thread in it ends, even when the process is killed.
///
/// # Errors
///
/// When the process may not create a namespace.
#[cfg(target_os = "linux")]
pub fn enter_new_network_namespace() -> io::Result<i32> {
    // SAFETY: neither call takes a pointer, and `CLONE_NEWNET` changes nothing that memory safety depends on.
    let (entered, thread) = unsafe { (libc::unshare(libc::CLONE_NEWNET), libc::gettid()) };
    if entered != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(thread)
}
