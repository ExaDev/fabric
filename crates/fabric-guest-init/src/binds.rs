//! Files and directories of the host that it binds to a running guest, each mounted where the host asks.

/// Directory with a mount point for each virtio-fs device that has something to bind, named after its tag.
pub const DEVICES_DIR: &str = "/run/fabric/binds";

/// Mount what `bind` names. The directories above the target are made, and the target too. Symbolic links on the way to it lead to where they do for a process with the root directory of `bind`.
#[cfg(not(target_os = "linux"))]
pub fn attach(_bind: &fabric_schema::guest_rpc::GuestBind) -> std::io::Result<()> {
    use std::io;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "a bind needs the mounts of a Linux guest",
    ))
}

#[cfg(target_os = "linux")]
pub use linux::attach;

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::path::{Component, Path, PathBuf};
    use std::sync::{Mutex, PoisonError};
    use std::time::Duration;

    use fabric_schema::guest_rpc::GuestBind;
    use rustix::fs::{mkdirat, mknodat, open, openat2, FileType, Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;
    use rustix::mount::{mount, mount_bind, mount_remount, unmount, MountFlags, UnmountFlags};

    use super::DEVICES_DIR;
    use crate::secrets::is_mount_point;

    /// Mount what `bind` names. The directories above the target are made, and the target too. Symbolic links on the way to it lead to where they do for a process with the root directory of `bind`.
    pub fn attach(bind: &GuestBind) -> io::Result<()> {
        static ATTACH: Mutex<()> = Mutex::new(());
        let _one_at_a_time = ATTACH.lock().unwrap_or_else(PoisonError::into_inner);
        let source = mounted_device(&bind.tag)?.join(below(&bind.entry)?);
        let is_directory = fs::symlink_metadata(&source)?.is_dir();
        let root = bind.root.as_deref().unwrap_or("/");
        let target = make_target(Path::new(root), Path::new(&bind.target), is_directory)?;
        // The descriptor stays on the place that was checked, whatever becomes of the path.
        let target = format!("/proc/self/fd/{}", target.as_raw_fd());
        if !bind.read_only {
            return Ok(mount_bind(&source, target)?);
        }
        // Read-only before it is at the target: a bind can only be given that once it is mounted, and a copy of it keeps it.
        mount_bind(&source, &source)?;
        let mounted = mount_remount(&source, MountFlags::BIND | MountFlags::RDONLY, "")
            .and_then(|()| mount_bind(&source, target));
        unmount(&source, UnmountFlags::DETACH)?;
        Ok(mounted?)
    }

    fn invalid(why: String) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, why)
    }

    /// `text` as a path that stays below the directory it starts in. An empty one is that directory.
    fn below(text: &str) -> io::Result<&Path> {
        let path = Path::new(text);
        if path.components().all(|component| matches!(component, Component::Normal(_))) {
            return Ok(path);
        }
        Err(invalid(format!("{text:?} is not a path below a directory")))
    }

    /// Where the virtio-fs device `tag` is mounted, which is done if it is not yet.
    fn mounted_device(tag: &str) -> io::Result<PathBuf> {
        /// How often to look for a device that was plugged in just now, and how long to wait in between.
        const TRIES: u32 = 100;
        const PAUSE: Duration = Duration::from_millis(50);
        if tag.is_empty() || tag.contains('/') {
            return Err(invalid(format!("{tag:?} is not the tag of a virtio-fs device")));
        }
        let dir = Path::new(DEVICES_DIR).join(below(tag)?);
        fs::create_dir_all(&dir)?;
        if is_mount_point(&dir)? {
            return Ok(dir);
        }
        let mut tries = 1;
        loop {
            match mount(tag, &dir, "virtiofs", MountFlags::empty(), None) {
                Ok(()) => return Ok(dir),
                // What the kernel says of a tag that no device has.
                Err(Errno::INVAL) if tries < TRIES => {
                    tries += 1;
                    std::thread::sleep(PAUSE);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Open `target` in the root file system `root`, after making what is missing of it.
    fn make_target(root: &Path, target: &Path, is_directory: bool) -> io::Result<OwnedFd> {
        const NEW_DIRECTORY: Mode = Mode::from_raw_mode(0o755);
        const NEW_FILE: Mode = Mode::from_raw_mode(0o644);
        let mut components = target.components();
        if !root.is_absolute() || components.next() != Some(Component::RootDir) {
            return Err(invalid(format!("{} in {} is not an absolute path", target.display(), root.display())));
        }
        let root = open(root, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
        let within = |path: &Path| {
            let flags = OFlags::PATH | OFlags::CLOEXEC;
            openat2(&root, path, flags, Mode::empty(), ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS)
        };

        let mut path = PathBuf::from("/");
        let mut place = within(&path)?;
        let mut components = components.peekable();
        if components.peek().is_none() {
            return Err(invalid("a bind cannot replace the root directory".into()));
        }
        while let Some(component) = components.next() {
            let Component::Normal(name) = component else {
                return Err(invalid(format!("{} leaves a directory again", target.display())));
            };
            path.push(name);
            place = match within(&path) {
                Err(Errno::NOENT) => {
                    if is_directory || components.peek().is_some() {
                        mkdirat(&place, name, NEW_DIRECTORY)?;
                    } else {
                        mknodat(&place, name, FileType::RegularFile, NEW_FILE, 0)?;
                    }
                    within(&path)?
                }
                found => found?,
            };
        }
        Ok(place)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        use std::os::unix::fs::symlink;

        fn resolved(place: &OwnedFd) -> PathBuf {
            fs::read_link(format!("/proc/self/fd/{}", place.as_raw_fd())).unwrap()
        }

        #[test]
        fn a_target_is_made_where_a_process_with_that_root_finds_it() {
            let dir = tempfile::tempdir().unwrap();
            let top = dir.path().canonicalize().unwrap();
            let root = top.join("root");
            fs::create_dir_all(root.join("var")).unwrap();
            fs::create_dir(top.join("outside")).unwrap();
            // From the guest it is another directory than from that root.
            symlink(top.join("outside"), root.join("absolute")).unwrap();
            symlink("../../../var", root.join("relative")).unwrap();

            let make = |target: &str, is_directory| make_target(&root, Path::new(target), is_directory);
            assert_eq!(resolved(&make("/data/new", true).unwrap()), root.join("data/new"));
            assert!(root.join("data/new").is_dir());
            assert_eq!(resolved(&make("/etc/conf/hosts", false).unwrap()), root.join("etc/conf/hosts"));
            assert!(root.join("etc/conf/hosts").is_file());
            assert_eq!(resolved(&make("/relative/log", true).unwrap()), root.join("var/log"));
            // The link names a directory that is not in the root, so nothing can be made there.
            assert!(make("/absolute/x", true).is_err());
            assert_eq!(fs::read_dir(top.join("outside")).unwrap().count(), 0);

            for refused in ["/", "relative", "", "/var/../../outside/x"] {
                assert!(make(refused, true).is_err(), "{refused}");
            }
            assert!(make_target(Path::new("root"), Path::new("/x"), true).is_err());
        }

        #[test]
        fn an_entry_is_below_the_device_and_a_tag_names_one_directory() {
            for allowed in ["", "bind0", "bind0/file"] {
                assert!(below(allowed).is_ok(), "{allowed}");
            }
            for refused in [".", "..", "/", "/x", "x/../..", "./x"] {
                assert!(below(refused).is_err(), "{refused}");
            }
            for refused in ["", ".", "..", "a/b", "/"] {
                assert_eq!(mounted_device(refused).unwrap_err().kind(), io::ErrorKind::InvalidInput, "{refused}");
            }
        }
    }
}
