//! Start a command inside a directory of the caller's root and in a PID namespace of its own or of another process, as a container starts in its image and as a command starts in a container that is running.

use std::io;
use std::path::Path;
use std::process::{Child, Command};

use serde::{Deserialize, Serialize};

/// The PID namespace that a command starts in and that its `/proc` shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandPids {
    /// One of its own: the command is the first process of it.
    Own,
    /// That of another process.
    Joined(NamespaceId),
}

/// What tells a namespace from every other one that exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceId {
    device: u64,
    inode: u64,
}

/// The PID namespace of a process. It is the same one for as long as this is held, whatever becomes of the process.
#[derive(Debug)]
pub struct PidNamespace {
    #[cfg(target_os = "linux")]
    file: std::fs::File,
    id: NamespaceId,
}

impl PidNamespace {
    /// That of the process `pid`, which must not be reaped during the call: another process could be given its number. Fails with `Unsupported` on a system other than Linux.
    pub fn of(pid: u32) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;

            let file = std::fs::File::open(format!("/proc/{pid}/ns/pid"))?;
            let found = file.metadata()?;
            Ok(Self { file, id: NamespaceId { device: found.dev(), inode: found.ino() } })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            Err(io::Error::new(io::ErrorKind::Unsupported, "PID namespaces exist only on Linux"))
        }
    }

    pub const fn id(&self) -> NamespaceId {
        self.id
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CStr, CString};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command};
    use std::ptr;

    use super::{CommandPids, NamespaceId, PidNamespace};

    /// What a command needs of the system it runs on, which an image has only the mount points of.
    const SYSTEM_DIRS: [&CStr; 3] = [c"/proc", c"/dev", c"/sys"];

    fn check(result: libc::c_int) -> io::Result<()> {
        if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    /// The file system that holds `path`, and the place of `path` there.
    fn identity(path: &CStr) -> io::Result<NamespaceId> {
        // SAFETY: all zeroes is a valid `struct stat`.
        let mut found: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `path` is a C string and `found` is writable; both outlive the call.
        check(unsafe { libc::stat(path.as_ptr(), &raw mut found) })?;
        Ok(NamespaceId { device: found.st_dev, inode: found.st_ino })
    }

    /// The file system that holds `path`.
    fn device(path: &CStr) -> io::Result<u64> {
        Ok(identity(path)?.device)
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

    /// Mount a `/proc` on `target` that shows the PID namespace of the calling process, which has to be `pids`.
    fn mount_proc(target: &CStr, pids: CommandPids) -> io::Result<()> {
        // In any other namespace `/proc` would show processes that the command is not to see.
        let is_there = match pids {
            // SAFETY: `getpid` cannot fail.
            CommandPids::Own => unsafe { libc::getpid() == 1 },
            CommandPids::Joined(namespace) => identity(c"/proc/self/ns/pid")? == namespace,
        };
        if !is_there {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        let kind = c"proc".as_ptr();
        // SAFETY: the strings are C strings that outlive the call, and `proc` needs no data.
        check(unsafe {
            libc::mount(
                kind,
                target.as_ptr(),
                kind,
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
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

    struct Surroundings {
        root: Option<RootDir>,
        /// `None` for the PID namespace and the `/proc` of the caller.
        pids: Option<CommandPids>,
    }

    impl Surroundings {
        /// Move the calling process into them. It runs in a child forked from a process with threads, so it may only make system calls: no allocation and no locks.
        fn enter(&self) -> io::Result<()> {
            // The mounts below are for this command alone and end with it, while those the guest makes later still reach it.
            // SAFETY: `unshare` takes no pointers.
            check(unsafe { libc::unshare(libc::CLONE_NEWNS) })?;
            mount(None, c"/", libc::MS_REC | libc::MS_SLAVE)?;
            let Some(dir) = &self.root else {
                return match self.pids {
                    Some(CommandPids::Own) => mount_proc(c"/proc", CommandPids::Own),
                    _ => Ok(()),
                };
            };
            let root_device = device(&dir.root)?;
            for (source, target) in SYSTEM_DIRS.into_iter().zip(&dir.system_dirs) {
                // SAFETY: `target` is a C string that outlives the call.
                if let Err(e) = check(unsafe { libc::mkdir(target.as_ptr(), 0o755) }) {
                    if e.raw_os_error() != Some(libc::EEXIST) {
                        return Err(e);
                    }
                }
                if let (Some(pids @ CommandPids::Own), true) = (self.pids, source == c"/proc") {
                    mount_proc(target, pids)?;
                    continue;
                }
                // Whoever prepared the directory may have mounted its own already.
                if device(target)? == root_device {
                    mount(Some(source), target, libc::MS_BIND | libc::MS_REC)?;
                }
            }
            // SAFETY: the paths are C strings that outlive the calls. The working directory has to be moved into the new root before a path relative to it can be resolved there.
            unsafe {
                check(libc::chroot(dir.root.as_ptr()))?;
                check(libc::chdir(c"/".as_ptr()))?;
                check(libc::chdir(dir.cwd.as_ptr()))
            }
        }
    }

    fn root_dir(root: &Path, cwd: &Path) -> io::Result<RootDir> {
        let c_string = |bytes: &[u8]| CString::new(bytes).map_err(io::Error::from);
        let root = root.as_os_str().as_bytes();
        let below = |dir: &CStr| c_string(&[root, dir.to_bytes()].concat());
        let [proc, dev, sys] = SYSTEM_DIRS;
        Ok(RootDir {
            root: c_string(root)?,
            cwd: c_string(cwd.as_os_str().as_bytes())?,
            system_dirs: [below(proc)?, below(dev)?, below(sys)?],
        })
    }

    pub fn start_in(
        command: &mut Command,
        root: Option<(&Path, &Path)>,
        pids: Option<CommandPids>,
    ) -> io::Result<()> {
        let root = root.map(|(root, cwd)| root_dir(root, cwd)).transpose()?;
        let surroundings = Surroundings { root, pids };
        // SAFETY: the closure only makes system calls on memory allocated before the fork, which is all a child of a process with threads may do.
        unsafe { command.pre_exec(move || surroundings.enter()) };
        Ok(())
    }

    /// Spawn `command` from a thread that has called `enter`, which changes the PID namespace of the later children of that thread. The thread is there for this command only, so no other lands there.
    fn spawn_after(
        command: &mut Command,
        enter: impl FnOnce() -> io::Result<()> + Send,
    ) -> io::Result<Child> {
        std::thread::scope(|scope| {
            let spawned = std::thread::Builder::new().spawn_scoped(scope, || {
                enter()?;
                command.spawn()
            })?;
            spawned.join().map_err(|_| io::Error::other("the thread that starts the command panicked"))?
        })
    }

    pub fn spawn_with_own_pids(command: &mut Command) -> io::Result<Child> {
        // SAFETY: `unshare` takes no pointers.
        spawn_after(command, || check(unsafe { libc::unshare(libc::CLONE_NEWPID) }))
    }

    pub fn spawn_with_pids_of(
        command: &mut Command,
        namespace: &PidNamespace,
    ) -> io::Result<Option<Child>> {
        let file = namespace.file.as_raw_fd();
        // SAFETY: `setns` takes no pointers, and `namespace` keeps the file open during the call.
        let spawned = spawn_after(command, || check(unsafe { libc::setns(file, libc::CLONE_NEWPID) }));
        match spawned {
            // What `fork` reports for a namespace whose first process has ended, apart from a lack of memory.
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => Ok(None),
            started => started.map(Some),
        }
    }
}

/// Have `command` start with a directory as its root and in another inside that, the two paths of `root`, whether it is spawned or replaces the calling process. The program is looked up inside the root too. `/proc`, `/dev` and `/sys` of the caller are there, unless something is mounted on them already; their mount points are created if they are missing. If any of it fails, starting the command fails and it does not run.
///
/// It takes privileges that [`crate::process_state::start_with`] may give up, so call this first: the two apply in the order they are called. A `command` with a `root` must not have a working directory of its own.
///
/// With `pids`, a new `/proc` shows only the PID namespace of the command. It has to be started there, or to replace a program that was: [`spawn_with_own_pids`] does that for [`CommandPids::Own`] and [`spawn_with_pids_of`] for [`CommandPids::Joined`]. Anywhere else, starting it fails.
///
/// Fails with `InvalidInput` for a root that is not an absolute path to a directory, or a path with a NUL, and with `Unsupported` on a system other than Linux.
pub fn start_in(
    command: &mut Command,
    root: Option<(&Path, &Path)>,
    pids: Option<CommandPids>,
) -> io::Result<()> {
    if let Some((root, _)) = root {
        check_root(root)?;
    }
    #[cfg(target_os = "linux")]
    {
        linux::start_in(command, root, pids)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (command, pids);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a command is given another root only on Linux",
        ))
    }
}

/// Spawn `command` as the first process of a PID namespace. When it ends, the kernel kills everything it started, wherever that went. The kernel protects such a process from signals it does not handle, except `SIGKILL` and `SIGSTOP` from outside its namespace.
///
/// Fails with `Unsupported` on a system other than Linux.
pub fn spawn_with_own_pids(command: &mut Command) -> io::Result<Child> {
    #[cfg(target_os = "linux")]
    {
        linux::spawn_with_own_pids(command)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = command;
        Err(io::Error::new(io::ErrorKind::Unsupported, "PID namespaces exist only on Linux"))
    }
}

/// Spawn `command` in the PID namespace `namespace`. It is not the first process there, so signals have their usual effect on it, and the kernel kills it when that first process ends.
///
/// The end of that first process is complete only once every process of the namespace has been reaped, so the caller must not delay the reaping of this one.
///
/// Returns `None` if the namespace takes no other process because its first one has ended, or if there is no memory for one, which the kernel reports the same way. Fails with `Unsupported` on a system other than Linux.
pub fn spawn_with_pids_of(
    command: &mut Command,
    namespace: &PidNamespace,
) -> io::Result<Option<Child>> {
    #[cfg(target_os = "linux")]
    {
        linux::spawn_with_pids_of(command, namespace)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (command, namespace);
        Err(io::Error::new(io::ErrorKind::Unsupported, "PID namespaces exist only on Linux"))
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
