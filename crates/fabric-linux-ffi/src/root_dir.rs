//! Start a command inside a directory of the caller's root, as a container starts in its image.

use std::io;
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CStr, CString};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;
    use std::ptr;

    /// What a command needs of the system it runs on, which an image has only the mount points of.
    const SYSTEM_DIRS: [&CStr; 3] = [c"/proc", c"/dev", c"/sys"];

    fn check(result: libc::c_int) -> io::Result<()> {
        if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    /// The file system that holds `path`.
    fn device(path: &CStr) -> io::Result<libc::dev_t> {
        // SAFETY: all zeroes is a valid `struct stat`.
        let mut found: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `path` is a C string and `found` is writable; both outlive the call.
        check(unsafe { libc::stat(path.as_ptr(), &raw mut found) })?;
        Ok(found.st_dev)
    }

    fn mount(source: Option<&CStr>, target: &CStr, flags: libc::c_ulong) -> io::Result<()> {
        // SAFETY: the paths are C strings that outlive the call; neither a file system type nor data is used with these flags.
        check(unsafe {
            libc::mount(
                source.map_or(ptr::null(), CStr::as_ptr),
                target.as_ptr(),
                ptr::null(),
                flags,
                ptr::null(),
            )
        })
    }

    struct RootDir {
        root: CString,
        cwd: CString,
        /// The places of `SYSTEM_DIRS` below `root`.
        system_dirs: [CString; 3],
    }

    impl RootDir {
        /// Move the calling process into the directory. It runs in a child forked from a process with threads, so it may only make system calls: no allocation and no locks.
        fn enter(&self) -> io::Result<()> {
            // The mounts below are for this command alone and end with it, while those the guest makes later still reach it.
            // SAFETY: `unshare` takes no pointers.
            check(unsafe { libc::unshare(libc::CLONE_NEWNS) })?;
            mount(None, c"/", libc::MS_REC | libc::MS_SLAVE)?;
            let root_device = device(&self.root)?;
            for (source, target) in SYSTEM_DIRS.into_iter().zip(&self.system_dirs) {
                // SAFETY: `target` is a C string that outlives the call.
                if let Err(e) = check(unsafe { libc::mkdir(target.as_ptr(), 0o755) }) {
                    if e.raw_os_error() != Some(libc::EEXIST) {
                        return Err(e);
                    }
                }
                // Whoever prepared the directory may have mounted its own already.
                if device(target)? == root_device {
                    mount(Some(source), target, libc::MS_BIND | libc::MS_REC)?;
                }
            }
            // SAFETY: the paths are C strings that outlive the calls. The working directory has to be moved into the new root before a path relative to it can be resolved there.
            unsafe {
                check(libc::chroot(self.root.as_ptr()))?;
                check(libc::chdir(c"/".as_ptr()))?;
                check(libc::chdir(self.cwd.as_ptr()))
            }
        }
    }

    pub fn start_in(command: &mut Command, root: &Path, cwd: &Path) -> io::Result<()> {
        let c_string = |bytes: &[u8]| CString::new(bytes).map_err(io::Error::from);
        let root = root.as_os_str().as_bytes();
        let below = |dir: &CStr| c_string(&[root, dir.to_bytes()].concat());
        let [proc, dev, sys] = SYSTEM_DIRS;
        let dir = RootDir {
            root: c_string(root)?,
            cwd: c_string(cwd.as_os_str().as_bytes())?,
            system_dirs: [below(proc)?, below(dev)?, below(sys)?],
        };
        // SAFETY: the closure only makes system calls on memory allocated before the fork, which is all a child of a process with threads may do.
        unsafe { command.pre_exec(move || dir.enter()) };
        Ok(())
    }
}

/// Have `command` start with the directory `root` as its root and in the directory `cwd` inside that, whether it is spawned or replaces the calling process. The program is looked up inside `root` too. `/proc`, `/dev` and `/sys` of the caller are there, unless something is mounted on them already; their mount points are created if they are missing. If any of it fails, starting the command fails and it does not run.
///
/// It takes privileges that [`crate::process_state::start_with`] may give up, so call this first: the two apply in the order they are called. `command` must not have a working directory of its own.
///
/// Fails with `InvalidInput` for a `root` that is not an absolute path to a directory, or a path with a NUL, and with `Unsupported` on a system other than Linux.
pub fn start_in(command: &mut Command, root: &Path, cwd: &Path) -> io::Result<()> {
    check_root(root)?;
    #[cfg(target_os = "linux")]
    {
        linux::start_in(command, root, cwd)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (command, cwd);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a command is given another root only on Linux",
        ))
    }
}

/// Fails with `InvalidInput` unless `root` is an absolute path to a directory.
pub fn check_root(root: &Path) -> io::Result<()> {
    if root.is_absolute() && root.is_dir() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is not an absolute path to a directory", root.display()),
    ))
}
