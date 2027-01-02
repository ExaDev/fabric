//! Files and directories of the host that it binds to a running guest, each mounted where the host asks.

/// Directory with a mount point for each virtio-fs device that has something to bind, named after its tag.
pub const DEVICES_DIR: &str = "/run/fabric/binds";

/// Mount what `bind` names. The directories above the target are made, and the target too. Symbolic links on the way to it lead to where they do for a process with the root directory of `bind`.
///
/// A command that runs already sees it too, unless it runs in the root directory of `bind` and the target is below `/dev` or `/sys` there. A target in the `/proc` of such a root is refused, because each command has a new one.
#[cfg(not(target_os = "linux"))]
pub fn attach(_bind: &fabric_schema::guest_rpc::GuestBind) -> std::io::Result<()> {
    Err(unsupported())
}

/// Take away what [`attach`] mounted last at `target` in `root`. Fails with `NotFound` if there is nothing of it.
#[cfg(not(target_os = "linux"))]
pub fn detach(_target: &str, _root: Option<&str>) -> std::io::Result<()> {
    Err(unsupported())
}

#[cfg(not(target_os = "linux"))]
fn unsupported() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Unsupported, "a bind needs the mounts of a Linux guest")
}

#[cfg(target_os = "linux")]
pub use linux::{attach, detach};

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::path::{Component, Path, PathBuf};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    use fabric_schema::guest_rpc::GuestBind;
    use rustix::fs::{fstat, mkdirat, mknodat, open, openat2, FileType, Mode, OFlags, ResolveFlags, CWD};
    use rustix::io::Errno;
    use rustix::mount::{
        mount, mount_bind, mount_change, mount_remount, move_mount, open_tree, unmount, MountFlags,
        MountPropagationFlags, MoveMountFlags, OpenTreeFlags, UnmountFlags,
    };

    use super::DEVICES_DIR;
    use crate::secrets::is_mount_point;

    /// What is mounted for the host. A mount is held by its descriptor, so that it is that one which is taken away again, whatever a container did to the path.
    #[derive(Default)]
    struct Binds {
        /// In the order in which they were attached.
        attached: Vec<Attached>,
        /// The `/dev` and `/sys` that were mounted in a root directory for the binds in it.
        system_dirs: BTreeMap<String, Vec<OwnedFd>>,
    }

    struct Attached {
        tag: String,
        target: String,
        root: Option<String>,
        mount: OwnedFd,
    }

    fn binds() -> MutexGuard<'static, Binds> {
        static BINDS: Mutex<Binds> = Mutex::new(Binds { attached: Vec::new(), system_dirs: BTreeMap::new() });
        BINDS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Mount what `bind` names. The directories above the target are made, and the target too. Symbolic links on the way to it lead to where they do for a process with the root directory of `bind`.
    ///
    /// A command that runs already sees it too, unless it runs in the root directory of `bind` and the target is below `/dev` or `/sys` there. A target in the `/proc` of such a root is refused, because each command has a new one.
    pub fn attach(bind: &GuestBind) -> io::Result<()> {
        let mut binds = binds();
        let attached = binds.mount(bind);
        if attached.is_err() {
            if let Err(e) = binds.release(&bind.tag, bind.root.as_deref()) {
                eprintln!("fabric-guest-init: what was mounted for a bind that failed is still there: {e}");
            }
        }
        attached
    }

    /// Take away what [`attach`] mounted last at `target` in `root`. Fails with `NotFound` if there is nothing of it.
    pub fn detach(target: &str, root: Option<&str>) -> io::Result<()> {
        let mut binds = binds();
        let is_it = |bind: &Attached| bind.target == target && bind.root.as_deref() == root;
        let last = binds.attached.iter().rposition(is_it).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("nothing of the host is bound to {target}"))
        })?;
        take_away(&binds.attached[last].mount)?;
        let bind = binds.attached.remove(last);
        let released = binds.release(&bind.tag, root);
        if released.is_err() {
            // The host asks again.
            binds.attached.push(bind);
        }
        released
    }

    impl Binds {
        fn mount(&mut self, bind: &GuestBind) -> io::Result<()> {
            let target = Path::new(&bind.target);
            if let Some(root) = &bind.root {
                if target.starts_with("/proc") {
                    return Err(invalid(format!("each command in {root} has a new /proc, without {}", bind.target)));
                }
                self.show_system_dirs(root)?;
            }
            let source = mounted_device(&bind.tag)?.join(below(&bind.entry)?);
            let is_directory = fs::symlink_metadata(&source)?.is_dir();
            let root = Path::new(bind.root.as_deref().unwrap_or("/"));
            let place = make_target(root, target, is_directory)?;
            let mount = if bind.read_only {
                // Read-only before it is at the target: a bind can only be given that once it is mounted, and a copy of it keeps it.
                mount_bind(&source, &source)?;
                let mounted = mount_remount(&source, MountFlags::BIND | MountFlags::RDONLY, "")
                    .map_err(io::Error::from)
                    .and_then(|()| bind_to(&source, &place, OpenTreeFlags::empty()));
                unmount(&source, UnmountFlags::DETACH)?;
                mounted?
            } else {
                bind_to(&source, &place, OpenTreeFlags::empty())?
            };
            self.attached.push(Attached {
                tag: bind.tag.clone(),
                target: bind.target.clone(),
                root: bind.root.clone(),
                mount,
            });
            Ok(())
        }

        /// Mount the `/dev` and `/sys` of the guest in `root`, unless its preparer mounted others there. A command that starts in `root` mounts them otherwise, over whatever is bound below them.
        fn show_system_dirs(&mut self, root: &str) -> io::Result<()> {
            if self.system_dirs.contains_key(root) {
                return Ok(());
            }
            let shown = self.system_dirs.entry(root.to_owned()).or_default();
            for dir in ["/dev", "/sys"] {
                let place = make_target(Path::new(root), Path::new(dir), true)?;
                if fstat(&place)?.st_dev != rustix::fs::stat(root)?.st_dev {
                    continue;
                }
                shown.push(bind_to(Path::new(dir), &place, OpenTreeFlags::AT_RECURSIVE)?);
                let mounted = path_of(&shown[shown.len() - 1]);
                // As a peer of the mount it was copied from it would pass on what is mounted below it, to the guest and to every other root.
                mount_change(&mounted, MountPropagationFlags::PRIVATE | MountPropagationFlags::REC)?;
                mount_change(&mounted, MountPropagationFlags::SHARED | MountPropagationFlags::REC)?;
            }
            Ok(())
        }

        /// Unmount what is there only for binds of the device `tag` and for those in `root`, for each of the two that has none left.
        fn release(&mut self, tag: &str, root: Option<&str>) -> io::Result<()> {
            if let Some(root) = root {
                if !self.attached.iter().any(|bind| bind.root.as_deref() == Some(root)) {
                    for dir in self.system_dirs.get(root).into_iter().flatten() {
                        take_away(dir)?;
                    }
                    self.system_dirs.remove(root);
                }
            }
            if self.attached.iter().any(|bind| bind.tag == tag) {
                return Ok(());
            }
            let device = device_dir(tag)?;
            if device.exists() && is_mount_point(&device)? {
                unmount(&device, UnmountFlags::DETACH)?;
            }
            Ok(())
        }
    }

    /// The path that leads to what `file` was opened at, whatever is there now.
    fn path_of(file: &OwnedFd) -> String {
        format!("/proc/self/fd/{}", file.as_raw_fd())
    }

    /// Mount `source` at `place`, and return the mount.
    fn bind_to(source: &Path, place: &OwnedFd, flags: OpenTreeFlags) -> io::Result<OwnedFd> {
        let flags = flags | OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
        let mount = open_tree(CWD, source, flags)?;
        let both_are_descriptors = MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH;
        move_mount(&mount, "", place, "", both_are_descriptors)?;
        Ok(mount)
    }

    /// Unmount `mount` from its place, for every program that sees it there.
    fn take_away(mount: &OwnedFd) -> io::Result<()> {
        match unmount(path_of(mount), UnmountFlags::DETACH) {
            // It went with the directory that it was mounted on, which a container or the host can remove.
            Ok(()) | Err(Errno::INVAL) => Ok(()),
            Err(e) => Err(e.into()),
        }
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

    /// The mount point of the virtio-fs device `tag`.
    fn device_dir(tag: &str) -> io::Result<PathBuf> {
        if tag.is_empty() || tag.contains('/') {
            return Err(invalid(format!("{tag:?} is not the tag of a virtio-fs device")));
        }
        Ok(Path::new(DEVICES_DIR).join(below(tag)?))
    }

    /// Where the virtio-fs device `tag` is mounted, which is done if it is not yet. Its binds are no peers of that mount, so what is mounted on it for a moment is not passed on to them.
    fn mounted_device(tag: &str) -> io::Result<PathBuf> {
        let dir = device_dir(tag)?;
        mount_device(tag, &dir)?;
        mount_change(&dir, MountPropagationFlags::PRIVATE)?;
        Ok(dir)
    }

    fn mount_device(tag: &str, dir: &Path) -> io::Result<()> {
        /// How often to look for a device that was plugged in just now, and how long to wait in between.
        const TRIES: u32 = 100;
        const PAUSE: Duration = Duration::from_millis(50);
        fs::create_dir_all(dir)?;
        if is_mount_point(dir)? {
            return Ok(());
        }
        let mut tries = 1;
        loop {
            match mount(tag, dir, "virtiofs", MountFlags::empty(), None) {
                Ok(()) => return Ok(()),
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
