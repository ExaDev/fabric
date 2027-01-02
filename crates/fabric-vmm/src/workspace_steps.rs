//! The changes of a workspace as steps that make them again on another host.
//!
//! [`WorkspaceReader`] reads what the marked paths lead to now, and [`WorkspaceWriter`] applies the steps in their order. A step says what is to be there and not what was done, so applying all of them again changes nothing.
//!
//! The owner of the host can change the workspace too, and nobody marks that. [`WorkspaceScan`] looks at all of it, and [`WorkspaceReader::compare`] finds what differs from what the reader has read and is in no mark.
//!
//! A guest chooses the names, and may put a link where a directory was. So neither of them follows a link, and the writer refuses a path that could lead out of the workspace.

use minicbor::{Decode, Encode};

use crate::guest_owner::GuestOwner;

#[cfg(not(unix))]
pub use other::{WorkspaceReader, WorkspaceScan, WorkspaceSeen, WorkspaceWriter};
#[cfg(unix)]
pub use unix::{WorkspaceReader, WorkspaceScan, WorkspaceSeen, WorkspaceWriter};

/// Bytes of a file in one step.
pub const DATA_PER_STEP: usize = 1024 * 1024;

/// What a file has besides its content.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct StepAttributes {
    /// The permission bits. A symbolic link has none.
    #[n(0)]
    pub mode: Option<u32>,
    /// `None` if this host stores none for the file.
    #[n(1)]
    pub owner: Option<GuestOwner>,
    /// Seconds and nanoseconds of the last change of the content.
    #[n(2)]
    pub modified: (i64, u32),
}

/// One thing to do. Every path is relative to the workspace, which is itself the empty path.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum WorkspaceStep {
    /// Have nothing at the path, and nothing in the workspace if it is the path of that.
    #[n(0)]
    Remove {
        #[cbor(n(0), with = "minicbor::bytes")]
        path: Vec<u8>,
    },
    #[n(1)]
    Directory {
        #[cbor(n(0), with = "minicbor::bytes")]
        path: Vec<u8>,
    },
    /// Have a regular file of this size there. Bytes that it gets by this are zero.
    #[n(2)]
    File {
        #[cbor(n(0), with = "minicbor::bytes")]
        path: Vec<u8>,
        #[n(1)]
        size: u64,
    },
    #[n(3)]
    Data {
        #[cbor(n(0), with = "minicbor::bytes")]
        path: Vec<u8>,
        #[n(1)]
        offset: u64,
        #[cbor(n(2), with = "minicbor::bytes")]
        data: Vec<u8>,
    },
    #[n(4)]
    SymbolicLink {
        #[cbor(n(0), with = "minicbor::bytes")]
        path: Vec<u8>,
        #[cbor(n(1), with = "minicbor::bytes")]
        target: Vec<u8>,
    },
    /// Have the path be a further name of the file at `existing`.
    #[n(5)]
    HardLink {
        #[cbor(n(0), with = "minicbor::bytes")]
        path: Vec<u8>,
        #[cbor(n(1), with = "minicbor::bytes")]
        existing: Vec<u8>,
    },
    /// Have a pipe, a socket or the device with the number zero there, as the type bits of `kind` say.
    #[n(6)]
    Special {
        #[cbor(n(0), with = "minicbor::bytes")]
        path: Vec<u8>,
        #[n(1)]
        kind: u32,
    },
    #[n(7)]
    Attributes {
        #[cbor(n(0), with = "minicbor::bytes")]
        path: Vec<u8>,
        #[n(1)]
        attributes: StepAttributes,
    },
}

impl WorkspaceStep {
    /// About how many bytes it takes in a message, and at least as many as its paths and its data.
    pub fn size(&self) -> usize {
        const REST: usize = 64;
        REST + match self {
            Self::Remove { path }
            | Self::Directory { path }
            | Self::File { path, .. }
            | Self::Special { path, .. }
            | Self::Attributes { path, .. } => path.len(),
            Self::Data { path, data, .. } => path.len() + data.len(),
            Self::SymbolicLink { path, target } => path.len() + target.len(),
            Self::HardLink { path, existing } => path.len() + existing.len(),
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::FileExt;
    use std::path::Path;

    use rustix::fs::{AtFlags, Dir, FileType, Gid, Mode, OFlags, RawMode, SeekFrom, Stat, Timespec, Timestamps, Uid};
    use rustix::io::Errno;

    use super::{DATA_PER_STEP, StepAttributes, WorkspaceStep};
    use crate::guest_owner::{GuestOwner, OwnerStore, owner_of_open_file, set_owner_of_open_file};
    use crate::workspace_changes::{ByteRange, WorkspaceChange, WorkspaceMarks, is_within};

    /// How a directory on the way to a file is opened. Linux needs no permission to list it.
    #[cfg(target_os = "linux")]
    const STEP_ACCESS: OFlags = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    const STEP_ACCESS: OFlags = OFlags::RDONLY;

    /// The permission bits of a mode.
    const PERMISSIONS: u32 = 0o7777;

    /// Device and inode number, which are the same for all names of a file.
    type Identity = (u64, u64);

    fn identity_of(stat: &Stat) -> Identity {
        (wide(stat.st_dev), wide(stat.st_ino))
    }

    /// What tells that something else is at a path, or that somebody wrote to it, without reading it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Stamp {
        identity: Identity,
        mode: u32,
        owner: (u32, u32),
        /// The size and the last change of the content. Those of a directory follow from the paths in it.
        content: Option<(u64, i64, u32)>,
    }

    impl Stamp {
        fn of(stat: &Stat) -> Self {
            let is_directory = kind_of(stat) == FileType::Directory;
            Self {
                identity: identity_of(stat),
                mode: mode_of(stat),
                owner: (stat.st_uid, stat.st_gid),
                content: (!is_directory).then(|| {
                    let (seconds, nanoseconds) = modified(stat);
                    (wide(stat.st_size), seconds, nanoseconds)
                }),
            }
        }
    }

    fn modified(stat: &Stat) -> (i64, u32) {
        (wide(stat.st_mtime).cast_signed(), wide(stat.st_mtime_nsec) as u32)
    }

    /// The width of the fields of [`Stat`] differs between systems.
    fn wide(value: impl Into<i128>) -> u64 {
        value.into() as u64
    }

    fn mode_of(stat: &Stat) -> u32 {
        wide(stat.st_mode) as u32
    }

    fn kind_of(stat: &Stat) -> FileType {
        FileType::from_raw_mode(stat.st_mode)
    }

    fn mode(bits: u32) -> Mode {
        Mode::from_raw_mode((bits & PERMISSIONS) as RawMode)
    }

    fn invalid(what: &str, path: &[u8]) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, format!("{}: {what}", Path::new(OsStr::from_bytes(path)).display()))
    }

    /// The path of `name` in the directory `dir`.
    fn child(dir: &[u8], name: &[u8]) -> Vec<u8> {
        if dir.is_empty() { name.to_vec() } else { [dir, b"/", name].concat() }
    }

    /// The directory of `path` and its name there. The workspace is its own `.`.
    fn split(path: &[u8]) -> (&[u8], &OsStr) {
        if path.is_empty() {
            return (path, OsStr::new("."));
        }
        let slash = path.iter().rposition(|&byte| byte == b'/');
        let name = slash.map_or(path, |slash| &path[slash + 1..]);
        (&path[..slash.unwrap_or(0)], OsStr::from_bytes(name))
    }

    /// What `result` is of, or `None` if that is not there.
    fn if_there<T>(result: io::Result<T>) -> io::Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(e) => match Errno::from_io_error(&e) {
                // With the last two, something took the place of a directory on the way to it.
                Some(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
                _ => Err(e),
            },
        }
    }

    /// The directory that a guest sees as its workspace.
    #[derive(Debug)]
    struct Workspace {
        root: OwnedFd,
        owners: OwnerStore,
    }

    impl Workspace {
        fn open(root: &Path, owners: OwnerStore) -> io::Result<Self> {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            Ok(Self { root: rustix::fs::open(root, flags, Mode::empty())?, owners })
        }

        /// The directory at `path`, reached without following a link.
        fn directory(&self, path: &[u8]) -> io::Result<OwnedFd> {
            let flags = STEP_ACCESS | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mut dir = self.root.try_clone()?;
            for name in path.split(|&byte| byte == b'/').filter(|name| !name.is_empty()) {
                dir = rustix::fs::openat(&dir, OsStr::from_bytes(name), flags, Mode::empty())?;
            }
            Ok(dir)
        }

        /// Run `op` with the directory of `path` and its name there. If a mode that the guest set denies that to this process, run it again with modes that do not, and restore them.
        ///
        /// The modes bind the users of the guest and not whoever has to copy its files.
        fn at<T>(&self, path: &[u8], mut op: impl FnMut(BorrowedFd<'_>, &OsStr) -> io::Result<T>) -> io::Result<T> {
            let (parent, name) = split(path);
            let mut run = || op(self.directory(parent)?.as_fd(), name);
            let denied = match run() {
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => e,
                done => return done,
            };
            let ends = (0..path.len()).filter(|&at| path[at] == b'/').chain([path.len()]);
            let mut opened: Vec<(&[u8], u32)> = Vec::new();
            for way in std::iter::once(&path[..0]).chain(ends.map(|end| &path[..end])) {
                let Some(stat) = if_there(self.stat(way))? else { break };
                let needed = match kind_of(&stat) {
                    FileType::Directory => 0o700,
                    FileType::RegularFile => 0o600,
                    _ => break,
                };
                let before = mode_of(&stat) & PERMISSIONS;
                if before & needed != needed && self.set_mode(way, before | needed).is_ok() {
                    opened.push((way, before));
                }
            }
            if opened.is_empty() {
                return Err(denied);
            }
            let done = run();
            for (way, before) in opened.into_iter().rev() {
                // The operation may have been to remove it.
                if_there(self.set_mode(way, before))?;
            }
            done
        }

        fn stat(&self, path: &[u8]) -> io::Result<Stat> {
            let (parent, name) = split(path);
            Ok(rustix::fs::statat(self.directory(parent)?, name, AtFlags::SYMLINK_NOFOLLOW)?)
        }

        /// What is at `path`, if anything is.
        fn look(&self, path: &[u8]) -> io::Result<Option<Stat>> {
            if_there(self.at(path, |dir, name| Ok(rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?)))
        }

        /// Set the permission bits of what is at `path`, which is no link.
        #[cfg(target_os = "linux")]
        fn set_mode(&self, path: &[u8], bits: u32) -> io::Result<()> {
            use std::os::fd::AsRawFd;
            let (parent, name) = split(path);
            let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let file = rustix::fs::openat(self.directory(parent)?, name, flags, Mode::empty())?;
            // fchmod(2) takes no descriptor opened with O_PATH, and fchmodat(2) no flag. This name leads to the open file itself.
            Ok(rustix::fs::chmod(format!("/proc/self/fd/{}", file.as_raw_fd()), mode(bits))?)
        }

        /// Set the permission bits of what is at `path`, which is no link.
        #[cfg(not(target_os = "linux"))]
        fn set_mode(&self, path: &[u8], bits: u32) -> io::Result<()> {
            let (parent, name) = split(path);
            Ok(rustix::fs::chmodat(self.directory(parent)?, name, mode(bits), AtFlags::SYMLINK_NOFOLLOW)?)
        }

        /// Open the file or directory at `path`. A pipe that took its place holds nobody up.
        fn open_at(&self, path: &[u8], flags: OFlags) -> io::Result<File> {
            self.with_open(path, flags, Ok)
        }

        /// Open the file or directory at `path` and run `op` with it, while its mode lets this process at it.
        fn with_open<T>(&self, path: &[u8], flags: OFlags, mut op: impl FnMut(File) -> io::Result<T>) -> io::Result<T> {
            let flags = flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            self.at(path, |dir, name| op(rustix::fs::openat(dir, name, flags, Mode::from_raw_mode(0o600))?.into()))
        }

        /// The names in the directory at `path`, in order.
        fn list(&self, path: &[u8]) -> io::Result<Vec<Vec<u8>>> {
            Self::names_in(self.open_at(path, OFlags::RDONLY | OFlags::DIRECTORY)?.into())
        }

        /// The same, if its mode and those of the directories above it allow that.
        fn list_as_it_is(&self, path: &[u8]) -> io::Result<Vec<Vec<u8>>> {
            let (parent, name) = split(path);
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            Self::names_in(rustix::fs::openat(self.directory(parent)?, name, flags, Mode::empty())?)
        }

        fn names_in(dir: OwnedFd) -> io::Result<Vec<Vec<u8>>> {
            let mut names = Vec::new();
            for entry in Dir::new(dir)? {
                let name = entry?.file_name().to_bytes().to_vec();
                if name != b"." && name != b".." {
                    names.push(name);
                }
            }
            names.sort();
            Ok(names)
        }

        fn owner(&self, path: &[u8], stat: &Stat) -> io::Result<Option<GuestOwner>> {
            match (self.owners, kind_of(stat)) {
                (OwnerStore::Host, _) => Ok(Some(GuestOwner { uid: stat.st_uid, gid: stat.st_gid })),
                (OwnerStore::Recorded, FileType::RegularFile | FileType::Directory) => {
                    // Linux checks the mode again for each access to an extended attribute, even of an open file.
                    self.with_open(path, OFlags::RDONLY, |file| owner_of_open_file(file.as_fd()))
                }
                (OwnerStore::Recorded | OwnerStore::Fixed, _) => Ok(None),
            }
        }

        fn set_owner(&self, path: &[u8], owner: GuestOwner) -> io::Result<()> {
            match self.owners {
                OwnerStore::Host => self.at(path, |dir, name| {
                    let (uid, gid) = (Uid::from_raw(owner.uid), Gid::from_raw(owner.gid));
                    Ok(rustix::fs::chownat(dir, name, Some(uid), Some(gid), AtFlags::SYMLINK_NOFOLLOW)?)
                }),
                OwnerStore::Recorded => match self.look(path)?.as_ref().map(kind_of) {
                    Some(FileType::RegularFile | FileType::Directory) => {
                        self.with_open(path, OFlags::RDONLY, |file| set_owner_of_open_file(file.as_fd(), owner))
                    }
                    // The guest is shown the owner on the host for these.
                    _ => Ok(()),
                },
                OwnerStore::Fixed => Ok(()),
            }
        }
    }

    /// Reads the changes of the workspace of a VM on this host.
    #[derive(Debug)]
    pub struct WorkspaceReader {
        workspace: Workspace,
        /// The names of each file with hard links, as of the last time that one of them was read.
        links: BTreeMap<Identity, BTreeSet<Vec<u8>>>,
        /// What was at each path when it was last read.
        stamps: BTreeMap<Vec<u8>, Stamp>,
        /// The paths at which [`Self::compare`] found something else, and what it was.
        edited: BTreeMap<Vec<u8>, Option<Identity>>,
    }

    /// Looks at all of the workspace of a VM on this host.
    #[derive(Debug)]
    pub struct WorkspaceScan(Workspace);

    /// What a [`WorkspaceScan`] found.
    #[derive(Debug, Default)]
    pub struct WorkspaceSeen {
        stamps: BTreeMap<Vec<u8>, Stamp>,
        /// The directories that this process may not list as they are.
        unlisted: Vec<Vec<u8>>,
    }

    impl WorkspaceScan {
        /// Look at the workspace at `root`.
        ///
        /// # Errors
        ///
        /// If `root` is no directory that this process may list.
        pub fn open(root: &Path) -> io::Result<Self> {
            Ok(Self(Workspace::open(root, OwnerStore::Fixed)?))
        }

        /// Look at everything once. Reads no file, and changes no mode, since the guest may run.
        ///
        /// # Errors
        ///
        /// If a directory cannot be read for another reason than its mode.
        pub fn look(&self) -> io::Result<WorkspaceSeen> {
            let mut seen = WorkspaceSeen::default();
            let mut left = vec![Vec::new()];
            while let Some(path) = left.pop() {
                let stat = match if_there(self.0.stat(&path)) {
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        seen.unlisted.push(path);
                        continue;
                    }
                    stat => stat?,
                };
                let Some(stat) = stat else { continue };
                if kind_of(&stat) == FileType::Directory {
                    match if_there(self.0.list_as_it_is(&path)) {
                        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => seen.unlisted.push(path.clone()),
                        names => left.extend(names?.unwrap_or_default().iter().map(|name| child(&path, name))),
                    }
                }
                seen.stamps.insert(path, Stamp::of(&stat));
            }
            Ok(seen)
        }
    }

    /// Takes the steps of a read in their order. An error from it ends the read.
    type Sink<'a> = &'a mut dyn FnMut(WorkspaceStep) -> io::Result<()>;

    /// The steps of one read.
    struct Steps<'a> {
        sink: Sink<'a>,
        /// Applied last and in the opposite order, because a mode may forbid what is still to be done in a directory, and doing it changes the times of that.
        attributes: BTreeMap<Vec<u8>, StepAttributes>,
    }

    impl Steps<'_> {
        fn push(&mut self, step: WorkspaceStep) -> io::Result<()> {
            (self.sink)(step)
        }
    }

    /// Remove `tree` and what is below it. This looks at nothing else, since a guest is stopped while it runs.
    fn forget_within(stamps: &mut BTreeMap<Vec<u8>, Stamp>, tree: &[u8]) {
        if tree.is_empty() {
            stamps.clear();
            return;
        }
        // The byte after the slash that ends the name of a directory is the zero.
        let below = [tree, b"/"].concat()..[tree, b"0"].concat();
        let paths: Vec<_> = stamps.range(below).map(|(path, _)| path.clone()).collect();
        for path in paths {
            stamps.remove(&path);
        }
        stamps.remove(tree);
    }

    impl WorkspaceReader {
        /// Read the workspace at `root`, whose owners `owners` has.
        ///
        /// # Errors
        ///
        /// If `root` is no directory that this process may list.
        pub fn open(root: &Path, owners: OwnerStore) -> io::Result<Self> {
            let workspace = Workspace::open(root, owners)?;
            Ok(Self { workspace, links: BTreeMap::new(), stamps: BTreeMap::new(), edited: BTreeMap::new() })
        }

        /// Find what differs between `seen` and what was read. The next read has it, unless the marks of that say who changed it.
        ///
        /// If somebody else writes to a file in the same moments in which the guest does, only what the guest wrote is found.
        ///
        /// # Errors
        ///
        /// If one of the paths that differ cannot be looked at for another reason than a mode.
        pub fn compare(&mut self, seen: &WorkspaceSeen) -> io::Result<()> {
            let is_hidden = |path: &[u8]| seen.unlisted.iter().any(|hidden| path != hidden && is_within(path, hidden));
            let changed = seen.stamps.iter().filter(|(path, stamp)| self.stamps.get(*path) != Some(*stamp)).map(|(path, _)| path);
            let gone = self.stamps.keys().filter(|path| !seen.stamps.contains_key(*path) && !is_hidden(path));
            for path in changed.chain(gone) {
                // It may have been read since.
                let now = match if_there(self.workspace.stat(path)) {
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
                    now => now?.map(|stat| Stamp::of(&stat)),
                };
                if now.as_ref() != self.stamps.get(path) {
                    self.edited.insert(path.clone(), now.map(|stamp| stamp.identity));
                }
            }
            Ok(())
        }

        /// `marks` with what [`Self::compare`] found and they do not explain.
        fn with_edits(&mut self, mut marks: WorkspaceMarks) -> WorkspaceMarks {
            // A write to one name of a file shows at all of them.
            let touched: BTreeSet<Identity> = marks.touched().filter_map(|path| Some(self.stamps.get(path)?.identity)).collect();
            for (path, identity) in std::mem::take(&mut self.edited) {
                if !marks.cover(&path) && !identity.is_some_and(|identity| touched.contains(&identity)) {
                    marks.note(Path::new(OsStr::from_bytes(&path)), WorkspaceChange::Name);
                }
            }
            marks
        }

        /// What `marks` lead to now.
        ///
        /// The first call has to be about everything, since later ones know files with hard links from it. If anything changes the workspace meanwhile, what is returned is right only together with the steps for the marks of that.
        ///
        /// # Errors
        ///
        /// If something cannot be read, or is a device. The marks have to be read again then.
        pub fn read(&mut self, marks: WorkspaceMarks) -> io::Result<Vec<WorkspaceStep>> {
            let mut steps = Vec::new();
            self.read_into(marks, &mut |step| {
                steps.push(step);
                Ok(())
            })?;
            Ok(steps)
        }

        /// The same, with each step going to `sink` as soon as it is read, so that a workspace need not fit in memory.
        ///
        /// # Errors
        ///
        /// Those of [`Self::read`] and of `sink`.
        pub fn read_into(&mut self, marks: WorkspaceMarks, sink: Sink<'_>) -> io::Result<()> {
            let mut found = Steps { sink, attributes: BTreeMap::new() };
            let marks = self.with_edits(marks);
            let (trees, files): (Vec<_>, Vec<_>) = marks.into_paths().into_iter().partition(|mark| mark.ranges.is_none());
            for tree in &trees {
                self.forget_names(&tree.path);
            }
            // These are the same files as before, so what is new can be a further name of one.
            for file in files {
                self.read_file(file.path, &file.ranges.unwrap_or_default(), &mut found)?;
            }
            for tree in &trees {
                found.push(WorkspaceStep::Remove { path: tree.path.clone() })?;
            }
            for tree in trees {
                if !tree.path.is_empty() {
                    // Making something in a directory changes the times of that.
                    self.read_attributes(split(&tree.path).0, &mut found)?;
                }
                self.read_tree(tree.path, &mut found)?;
            }
            let Steps { sink, attributes } = found;
            attributes.into_iter().rev().try_for_each(|(path, attributes)| sink(WorkspaceStep::Attributes { path, attributes }))
        }

        fn forget_names(&mut self, tree: &[u8]) {
            forget_within(&mut self.stamps, tree);
            self.links.retain(|_, names| {
                names.retain(|name| !is_within(name, tree));
                !names.is_empty()
            });
        }

        fn read_attributes(&mut self, path: &[u8], found: &mut Steps<'_>) -> io::Result<()> {
            if let Some(stat) = self.workspace.look(path)? {
                self.note_attributes(path, &stat, found)?;
            }
            Ok(())
        }

        fn note_attributes(&mut self, path: &[u8], stat: &Stat, found: &mut Steps<'_>) -> io::Result<()> {
            self.stamps.insert(path.to_vec(), Stamp::of(stat));
            let is_link = kind_of(stat) == FileType::Symlink;
            // Whoever removed it meanwhile has marked it.
            let Some(owner) = if_there(self.workspace.owner(path, stat))? else { return Ok(()) };
            let attributes = StepAttributes {
                mode: (!is_link).then_some(mode_of(stat) & PERMISSIONS),
                owner,
                modified: modified(stat),
            };
            found.attributes.insert(path.to_vec(), attributes);
            Ok(())
        }

        /// The ranges `ranges` of the file at `path`, which was there before.
        fn read_file(&mut self, path: Vec<u8>, ranges: &[ByteRange], found: &mut Steps<'_>) -> io::Result<()> {
            let Some(stat) = self.workspace.look(&path)? else {
                self.stamps.remove(&path);
                found.push(WorkspaceStep::Remove { path })?;
                return Ok(());
            };
            if kind_of(&stat) == FileType::RegularFile {
                self.name_of(&stat, &path);
                for name in self.links.get(&identity_of(&stat)).into_iter().flatten() {
                    self.stamps.insert(name.clone(), Stamp::of(&stat));
                }
                let size = wide(stat.st_size);
                if let Some(cut) = ranges.iter().find(|range| range.is_open() && range.start < size) {
                    found.push(WorkspaceStep::File { path: path.clone(), size: cut.start })?;
                }
                if !ranges.is_empty() {
                    found.push(WorkspaceStep::File { path: path.clone(), size })?;
                }
                if_there(self.read_ranges(&path, ranges, found))?;
            }
            self.note_attributes(&path, &stat, found)
        }

        /// Note that `path` leads to the file that `stat` is of. Returns another name of it if one is known.
        fn name_of(&mut self, stat: &Stat, path: &[u8]) -> Option<Vec<u8>> {
            if wide(stat.st_nlink) < 2 {
                return None;
            }
            let names = self.links.entry(identity_of(stat)).or_default();
            let workspace = &self.workspace;
            let leads_there = |name: &&Vec<u8>| {
                name.as_slice() != path && matches!(workspace.look(name), Ok(Some(other)) if identity_of(&other) == identity_of(stat))
            };
            let other = names.iter().find(leads_there).cloned();
            names.insert(path.to_vec());
            other
        }

        /// What is in the ranges of the file at `path`. Holes are left out of those that reach the end.
        fn read_ranges(&self, path: &[u8], ranges: &[ByteRange], found: &mut Steps<'_>) -> io::Result<()> {
            if ranges.is_empty() {
                return Ok(());
            }
            let file = self.workspace.open_at(path, OFlags::RDONLY)?;
            for range in ranges {
                let mut at = range.start;
                loop {
                    let mut end = range.end;
                    if range.is_open() {
                        let Some((start, until)) = next_data(&file, at)? else { break };
                        (at, end) = (start, until);
                    }
                    let (read, is_at_end) = read_range(&file, path, at, end, found)?;
                    at = read;
                    if is_at_end || at >= range.end {
                        break;
                    }
                }
            }
            Ok(())
        }

        /// All that is at `path` and below it.
        fn read_tree(&mut self, path: Vec<u8>, found: &mut Steps<'_>) -> io::Result<()> {
            let mut left = vec![path];
            while let Some(path) = left.pop() {
                let Some(stat) = self.workspace.look(&path)? else { continue };
                match kind_of(&stat) {
                    FileType::Directory => {
                        // A directory that is gone again is in the marks of whoever removed it.
                        let Some(names) = if_there(self.workspace.list(&path))? else { continue };
                        found.push(WorkspaceStep::Directory { path: path.clone() })?;
                        left.extend(names.iter().rev().map(|name| child(&path, name)));
                    }
                    FileType::RegularFile => {
                        if let Some(existing) = self.name_of(&stat, &path) {
                            self.stamps.insert(path.clone(), Stamp::of(&stat));
                            found.push(WorkspaceStep::HardLink { path, existing })?;
                            continue;
                        }
                        let all = ByteRange { start: 0, end: u64::MAX };
                        found.push(WorkspaceStep::File { path: path.clone(), size: wide(stat.st_size) })?;
                        if if_there(self.read_ranges(&path, &[all], found))?.is_none() {
                            continue;
                        }
                    }
                    FileType::Symlink => {
                        let target = self.workspace.at(&path, |dir, name| Ok(rustix::fs::readlinkat(dir, name, Vec::new())?));
                        let Some(target) = if_there(target)? else { continue };
                        found.push(WorkspaceStep::SymbolicLink { path: path.clone(), target: target.into_bytes() })?;
                    }
                    kind @ (FileType::Fifo | FileType::Socket | FileType::CharacterDevice)
                        if kind != FileType::CharacterDevice || wide(stat.st_rdev) == 0 =>
                    {
                        let kind = mode_of(&stat) & !PERMISSIONS;
                        found.push(WorkspaceStep::Special { path: path.clone(), kind })?;
                    }
                    _ => return Err(invalid("a device cannot be copied to another host", &path)),
                }
                self.note_attributes(&path, &stat, found)?;
            }
            Ok(())
        }
    }

    /// The next part of `file` from `at` on that is no hole, `None` if there is none.
    fn next_data(file: &File, at: u64) -> io::Result<Option<(u64, u64)>> {
        let start = match rustix::fs::seek(file, SeekFrom::Data(at)) {
            Ok(start) => start,
            Err(Errno::NXIO) => return Ok(None),
            // This file system does not say where it has holes.
            Err(Errno::INVAL | Errno::NOTSUP) => return Ok(Some((at, u64::MAX))),
            Err(e) => return Err(e.into()),
        };
        // The hole at its end is one too. A file that was cut off meanwhile has nothing left here.
        match rustix::fs::seek(file, SeekFrom::Hole(start)) {
            Ok(end) => Ok(Some((start, end))),
            Err(Errno::NXIO) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Read `file` from `at` to `end` or to its own end. Returns how far that was, and whether it was the end of the file.
    fn read_range(
        file: &File,
        path: &[u8],
        mut at: u64,
        end: u64,
        found: &mut Steps<'_>,
    ) -> io::Result<(u64, bool)> {
        while at < end {
            let wanted = usize::try_from(end - at).map_or(DATA_PER_STEP, |left| left.min(DATA_PER_STEP));
            let mut data = vec![0; wanted];
            let mut filled = 0;
            while filled < wanted {
                match file.read_at(&mut data[filled..], at + filled as u64) {
                    Ok(0) => break,
                    Ok(read) => filled += read,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            data.truncate(filled);
            if filled > 0 {
                found.push(WorkspaceStep::Data { path: path.to_vec(), offset: at, data })?;
            }
            at += filled as u64;
            if filled < wanted {
                return Ok((at, true));
            }
        }
        Ok((at, false))
    }

    /// Makes the changes in the copy of the workspace that this host has.
    #[derive(Debug)]
    pub struct WorkspaceWriter(Workspace);

    /// Fail if `path` could lead out of the workspace.
    fn check(path: &[u8]) -> io::Result<()> {
        let is_name = |name: &[u8]| !matches!(name, b"" | b"." | b"..") && !name.contains(&0);
        if path.is_empty() || path.split(|&byte| byte == b'/').all(is_name) {
            return Ok(());
        }
        Err(invalid("not a path in a workspace", path))
    }

    impl WorkspaceWriter {
        /// Write to the workspace at `root`, where `owners` has the owners.
        ///
        /// # Errors
        ///
        /// If `root` is no directory that this process may list.
        pub fn open(root: &Path, owners: OwnerStore) -> io::Result<Self> {
            Ok(Self(Workspace::open(root, owners)?))
        }

        /// Do `step`.
        ///
        /// # Errors
        ///
        /// If it cannot be done, or its path could lead out of the workspace. The workspace is not the one of any moment then, until all steps are applied again.
        pub fn apply(&self, step: &WorkspaceStep) -> io::Result<()> {
            let workspace = &self.0;
            match step {
                WorkspaceStep::Remove { path } => {
                    check(path)?;
                    self.remove(path)
                }
                WorkspaceStep::Directory { path } => {
                    check(path)?;
                    let made = workspace.at(path, |dir, name| Ok(rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(0o700))?));
                    match made {
                        // The workspace itself is always there.
                        Err(e) if path.is_empty() && e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                        made => made,
                    }
                }
                WorkspaceStep::File { path, size } => {
                    check(path)?;
                    let file = workspace.open_at(path, OFlags::RDWR | OFlags::CREATE)?;
                    file.set_len(*size)
                }
                WorkspaceStep::Data { path, offset, data } => {
                    check(path)?;
                    workspace.open_at(path, OFlags::RDWR)?.write_all_at(data, *offset)
                }
                WorkspaceStep::SymbolicLink { path, target } => {
                    check(path)?;
                    workspace.at(path, |dir, name| Ok(rustix::fs::symlinkat(OsStr::from_bytes(target), dir, name)?))
                }
                WorkspaceStep::HardLink { path, existing } => {
                    check(path)?;
                    check(existing)?;
                    workspace.at(existing, |from, old_name| {
                        workspace.at(path, |dir, name| Ok(rustix::fs::linkat(from, old_name, dir, name, AtFlags::empty())?))
                    })
                }
                WorkspaceStep::Special { path, kind } => {
                    check(path)?;
                    self.make_special(path, *kind)
                }
                WorkspaceStep::Attributes { path, attributes } => {
                    check(path)?;
                    self.set_attributes(path, attributes)
                }
            }
        }

        fn remove(&self, path: &[u8]) -> io::Result<()> {
            let workspace = &self.0;
            let unlink = |path: &[u8], flags| workspace.at(path, |dir, name| Ok(rustix::fs::unlinkat(dir, name, flags)?));
            // A directory is there twice: for what is in it, and once that is gone for itself.
            let mut left = vec![(path.to_vec(), false)];
            while let Some((path, is_empty)) = left.pop() {
                let Some(stat) = workspace.look(&path)? else { continue };
                if kind_of(&stat) != FileType::Directory {
                    unlink(&path, AtFlags::empty())?;
                } else if is_empty {
                    if !path.is_empty() {
                        unlink(&path, AtFlags::REMOVEDIR)?;
                    }
                } else {
                    let names = workspace.list(&path)?;
                    left.push((path.clone(), true));
                    left.extend(names.iter().map(|name| (child(&path, name), false)));
                }
            }
            Ok(())
        }

        #[cfg(target_os = "linux")]
        fn make_special(&self, path: &[u8], kind: u32) -> io::Result<()> {
            let kind = FileType::from_raw_mode(kind);
            if !matches!(kind, FileType::Fifo | FileType::Socket | FileType::CharacterDevice) {
                return Err(invalid("not a kind of special file that a workspace can have", path));
            }
            self.0.at(path, |dir, name| Ok(rustix::fs::mknodat(dir, name, kind, Mode::from_raw_mode(0o600), 0)?))
        }

        /// Only root can make a pipe or a socket by its name on this system, and `fabricd` runs as a user there.
        #[cfg(not(target_os = "linux"))]
        fn make_special(&self, path: &[u8], _kind: u32) -> io::Result<()> {
            let what = "this system cannot make a special file";
            Err(io::Error::new(io::ErrorKind::Unsupported, invalid(what, path).to_string()))
        }

        fn set_attributes(&self, path: &[u8], attributes: &StepAttributes) -> io::Result<()> {
            let workspace = &self.0;
            if let Some(owner) = attributes.owner {
                workspace.set_owner(path, owner)?;
            }
            // A new owner takes bits of the mode away, so that comes after it.
            let (tv_sec, nanoseconds) = attributes.modified;
            let times = Timestamps {
                last_access: Timespec { tv_sec: 0, tv_nsec: rustix::fs::UTIME_OMIT },
                last_modification: Timespec { tv_sec, tv_nsec: nanoseconds.into() },
            };
            workspace.at(path, |dir, name| Ok(rustix::fs::utimensat(dir, name, &times, AtFlags::SYMLINK_NOFOLLOW)?))?;
            // What its directory denies is lifted meanwhile, and not what the file itself does: that mode is the one to set.
            attributes.mode.map_or(Ok(()), |bits| workspace.at(split(path).0, |_, _| workspace.set_mode(path, bits)))
        }
    }
}

/// This system has no microVM that a directory is shared with.
#[cfg(not(unix))]
mod other {
    use std::io;
    use std::path::Path;

    use super::WorkspaceStep;
    use crate::guest_owner::OwnerStore;
    use crate::workspace_changes::WorkspaceMarks;

    /// See the module. There is never one here.
    #[derive(Debug)]
    pub enum WorkspaceReader {}

    impl WorkspaceReader {
        /// Always fails.
        pub fn open(_root: &Path, _owners: OwnerStore) -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub fn read(&mut self, _marks: WorkspaceMarks) -> io::Result<Vec<WorkspaceStep>> {
            match *self {}
        }

        pub fn read_into(
            &mut self,
            _marks: WorkspaceMarks,
            _sink: &mut dyn FnMut(WorkspaceStep) -> io::Result<()>,
        ) -> io::Result<()> {
            match *self {}
        }

        pub fn compare(&mut self, _seen: &WorkspaceSeen) -> io::Result<()> {
            match *self {}
        }
    }

    /// See the module. There is never one here, since there is no scan.
    #[derive(Debug)]
    pub struct WorkspaceSeen;

    /// See the module. There is never one here.
    #[derive(Debug)]
    pub enum WorkspaceScan {}

    impl WorkspaceScan {
        /// Always fails.
        pub fn open(_root: &Path) -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub fn look(&self) -> io::Result<WorkspaceSeen> {
            match *self {}
        }
    }

    /// See the module. There is never one here.
    #[derive(Debug)]
    pub enum WorkspaceWriter {}

    impl WorkspaceWriter {
        /// Always fails.
        pub fn open(_root: &Path, _owners: OwnerStore) -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub fn apply(&self, _step: &WorkspaceStep) -> io::Result<()> {
            match *self {}
        }
    }
}

#[cfg(all(test, unix))]
#[path = "workspace_steps_tests.rs"]
mod tests;
