//! A file or a directory of the host that a guest sees through virtio-fs.
//!
//! On Unix the server has only an open descriptor of it, which another process may have opened. So it can serve what it has no path to, and a path that a guest asks for is looked up below that descriptor. Paths are relative to the root, and the empty path is the root itself.

use std::io;
use std::path::Path;

use crate::guest_owner::GuestOwner;

#[cfg(not(unix))]
pub use other::HostTree;
#[cfg(not(unix))]
pub(super) use other::path_from_bytes;
#[cfg(unix)]
pub use unix::HostTree;
#[cfg(unix)]
pub(super) use unix::path_from_bytes;

/// What tells a file from every other that exists at the same time: its file system and its number there.
pub(super) type FileIdentity = (u64, u64);

/// What a file is, as far as a directory listing says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostFileKind {
    Directory,
    Symlink,
    Other,
}

/// The attributes of a file that FUSE passes on.
#[derive(Debug, Clone, Copy)]
pub(super) struct HostAttributes {
    /// The type and the permissions, as in `st_mode`.
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub blocks: u64,
    /// Seconds and nanoseconds of the last access, change of the content, and change of the attributes.
    pub times: [(u64, u32); 3],
    pub kind: HostFileKind,
}

impl HostTree {
    /// What is recorded as the owner of the file at `path`, together with its attributes.
    pub(super) fn attributes_and_owner(&self, path: &Path) -> io::Result<(HostAttributes, Option<GuestOwner>)> {
        Ok((self.attributes(path)?, self.owner(path)?))
    }

    pub(super) fn is_symlink(&self, path: &Path) -> bool {
        self.attributes(path).is_ok_and(|found| found.kind == HostFileKind::Symlink)
    }

    /// Whether a directory on the way to `path` is a link, which could lead out of the root.
    pub(super) fn is_behind_symlink(&self, path: &Path) -> bool {
        path.ancestors().skip(1).filter(|above| !above.as_os_str().is_empty()).any(|above| self.is_symlink(above))
    }
}

#[cfg(unix)]
mod unix {
    use std::fs::{self, File};
    use std::io;
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
    use rustix::io::Errno;

    use super::{FileIdentity, HostAttributes, HostFileKind};
    use crate::guest_owner::{
        GuestOwner, owner_of_open_file, set_owner_of_open_file, with_access, with_owner_access,
    };

    /// See the module.
    #[derive(Debug)]
    pub struct HostTree {
        root: File,
        kind: FileType,
        /// What lets a process in a sandbox reach the files, for as long as the tree is there.
        #[cfg(target_os = "macos")]
        _access: Option<fabric_macos_ffi::vmm_sandbox::FileAccess>,
    }

    impl HostTree {
        /// Open what is at `path`. A tree that is `read_only` has no descriptor that a file can be written with, if it is a single file.
        ///
        /// # Errors
        ///
        /// If nothing is at `path`, or this process may not read it.
        pub fn open(path: &Path, read_only: bool) -> io::Result<Self> {
            // The access to a file is changed at the end of a link.
            let path = path.canonicalize()?;
            let kind = fs::metadata(&path)?.file_type();
            let open = |flags: OFlags| {
                with_owner_access(&path, || Ok(rustix::fs::open(&path, flags | OFlags::CLOEXEC, Mode::empty())?))
            };
            let root = if kind.is_dir() {
                open(OFlags::RDONLY | OFlags::DIRECTORY)?
            } else if kind.is_file() {
                let writable = if read_only { None } else { open(OFlags::RDWR).ok() };
                match writable {
                    Some(root) => root,
                    None => open(OFlags::RDONLY)?,
                }
            } else {
                Self::open_special(&path)?
            };
            Self::from_fd(root)
        }

        /// A guest sees that there is a socket, a device or a pipe, and cannot use it.
        #[cfg(target_os = "linux")]
        fn open_special(path: &Path) -> io::Result<OwnedFd> {
            Ok(rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?)
        }

        /// No descriptor of this system names a file without opening it.
        #[cfg(not(target_os = "linux"))]
        fn open_special(_path: &Path) -> io::Result<OwnedFd> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "it is neither a file nor a directory"))
        }

        /// The tree whose root `root` is, as [`HostTree::open`] opened it in this process or in another.
        pub fn from_fd(root: OwnedFd) -> io::Result<Self> {
            let kind = FileType::from_raw_mode(rustix::fs::fstat(&root)?.st_mode);
            Ok(Self {
                root: root.into(),
                kind,
                #[cfg(target_os = "macos")]
                _access: None,
            })
        }

        /// [`HostTree::from_fd`] for a process in a sandbox, to which `token` gives access to the files below `root`.
        #[cfg(target_os = "macos")]
        pub(in crate::core_vmm) fn from_fd_with_access(root: OwnedFd, token: &str) -> io::Result<Self> {
            let access = fabric_macos_ffi::vmm_sandbox::FileAccess::take(token)?;
            Ok(Self { _access: Some(access), ..Self::from_fd(root)? })
        }

        pub fn as_fd(&self) -> BorrowedFd<'_> {
            self.root.as_fd()
        }

        pub(in crate::core_vmm) fn is_dir(&self) -> bool {
            self.kind == FileType::Directory
        }

        /// Whether `path` is the root, and that is one file. No call that takes a path below a directory reaches it.
        fn is_file_root(&self, path: &Path) -> bool {
            path.as_os_str().is_empty() && !self.is_dir()
        }

        /// `path` as the calls that take a path below a directory name it.
        fn below_root(path: &Path) -> &Path {
            if path.as_os_str().is_empty() { Path::new(".") } else { path }
        }

        fn stat(&self, path: &Path) -> io::Result<Stat> {
            Ok(if self.is_file_root(path) {
                rustix::fs::fstat(&self.root)?
            } else {
                rustix::fs::statat(&self.root, Self::below_root(path), AtFlags::SYMLINK_NOFOLLOW)?
            })
        }

        pub(in crate::core_vmm) fn attributes(&self, path: &Path) -> io::Result<HostAttributes> {
            Ok(attributes_in(&self.stat(path)?))
        }

        pub(in crate::core_vmm) fn attributes_of_open(file: &File) -> io::Result<HostAttributes> {
            Ok(attributes_in(&rustix::fs::fstat(file)?))
        }

        pub(in crate::core_vmm) fn identity_of_open(file: &File) -> io::Result<FileIdentity> {
            Ok(identity_in(&rustix::fs::fstat(file)?))
        }

        /// The identity of what is at `path`, if anything is.
        pub(in crate::core_vmm) fn identity(&self, path: &Path) -> io::Result<Option<FileIdentity>> {
            match self.stat(path) {
                Ok(stat) => Ok(Some(identity_in(&stat))),
                Err(e) => match Errno::from_io_error(&e) {
                    // With the last two, something took the place of a directory on the way to it.
                    Some(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
                    _ => Err(e),
                },
            }
        }

        /// The target of the symbolic link at `path`.
        pub(in crate::core_vmm) fn read_link(&self, path: &Path) -> io::Result<Vec<u8>> {
            Ok(rustix::fs::readlinkat(&self.root, Self::below_root(path), Vec::new())?.into_bytes())
        }

        /// Run `op` on the file at `path` as [`with_owner_access`] does.
        fn with_access<T>(&self, path: &Path, op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
            let mode = || {
                let found = self.attributes(path)?;
                Ok((found.kind != HostFileKind::Symlink).then_some(found.mode & 0o7777))
            };
            with_access(mode, |mode| self.set_mode(path, mode), op)
        }

        /// The same for an open file. Its mode still says who may read and write its extended attributes.
        fn with_access_to_open<T>(file: &File, op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
            let mode = || Ok(Some(Self::attributes_of_open(file)?.mode & 0o7777));
            with_access(mode, |mode| Self::set_mode_of_open(file, mode), op)
        }

        fn open_below(&self, path: &Path, flags: OFlags) -> io::Result<File> {
            let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let opened = rustix::fs::openat(&self.root, Self::below_root(path), flags, Mode::from_raw_mode(0o666))?;
            Ok(opened.into())
        }

        /// Open the file at `path`, and not what a link there leads to. It can be read in any case, so that its content is not lost if it is deleted.
        pub(in crate::core_vmm) fn open_file(&self, path: &Path, write: bool) -> io::Result<File> {
            if self.is_file_root(path) {
                let access = rustix::fs::fcntl_getfl(&self.root)? & OFlags::ACCMODE;
                if self.kind != FileType::RegularFile || write && access != OFlags::RDWR {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                return self.root.try_clone();
            }
            let flags = if write { OFlags::RDWR } else { OFlags::RDONLY };
            self.with_access(path, || self.open_below(path, flags))
        }

        /// Open the file at `path` for reading and writing and make it empty, if there is none make it.
        pub(in crate::core_vmm) fn create_file(&self, path: &Path) -> io::Result<File> {
            self.open_below(path, OFlags::RDWR | OFlags::CREATE | OFlags::TRUNC)
        }

        /// Make an empty file that has no name, on the file system of the directory that is the root.
        pub(in crate::core_vmm) fn create_nameless(&self) -> io::Result<File> {
            let root = Path::new("");
            let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL;
            let mut number = 0u32;
            loop {
                let name = PathBuf::from(format!(".fabric-nameless-{number}"));
                match self.with_access(root, || self.open_below(&name, flags)) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => number += 1,
                    Err(e) => return Err(e),
                    Ok(file) => {
                        self.with_access(root, || self.remove_file(&name))?;
                        return Ok(file);
                    }
                }
            }
        }

        pub(in crate::core_vmm) fn set_mode_of_open(file: &File, mode: u32) -> io::Result<()> {
            Ok(rustix::fs::fchmod(file, Mode::from_raw_mode(twelve_bits(mode)))?)
        }

        /// Give the file at `path` the permissions `mode`. Follows a link, which the caller has ruled out.
        pub(in crate::core_vmm) fn set_mode(&self, path: &Path, mode: u32) -> io::Result<()> {
            let mode = Mode::from_raw_mode(twelve_bits(mode));
            if self.is_file_root(path) {
                rustix::fs::fchmod(&self.root, mode)?;
            } else {
                rustix::fs::chmodat(&self.root, Self::below_root(path), mode, AtFlags::empty())?;
            }
            Ok(())
        }

        pub(in crate::core_vmm) fn create_dir(&self, path: &Path) -> io::Result<()> {
            Ok(rustix::fs::mkdirat(&self.root, path, Mode::from_raw_mode(0o777))?)
        }

        pub(in crate::core_vmm) fn remove_dir(&self, path: &Path) -> io::Result<()> {
            Ok(rustix::fs::unlinkat(&self.root, path, AtFlags::REMOVEDIR)?)
        }

        pub(in crate::core_vmm) fn remove_file(&self, path: &Path) -> io::Result<()> {
            Ok(rustix::fs::unlinkat(&self.root, path, AtFlags::empty())?)
        }

        pub(in crate::core_vmm) fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            Ok(rustix::fs::renameat(&self.root, from, &self.root, to)?)
        }

        /// The name and the kind of everything in the directory at `path`.
        pub(in crate::core_vmm) fn list(&self, path: &Path) -> io::Result<Vec<(std::ffi::OsString, HostFileKind)>> {
            let opened = self.open_below(path, OFlags::RDONLY | OFlags::DIRECTORY)?;
            let mut found = Vec::new();
            for entry in Dir::new(opened)? {
                let entry = entry?;
                let name = std::ffi::OsStr::from_bytes(entry.file_name().to_bytes());
                if name == "." || name == ".." {
                    continue;
                }
                let kind = match entry.file_type() {
                    // Not every file system says it here. The file may be gone by now.
                    FileType::Unknown => match self.attributes(&path.join(name)) {
                        Ok(found) => found.kind,
                        Err(_) => continue,
                    },
                    known => kind_of(known),
                };
                found.push((name.to_owned(), kind));
            }
            Ok(found)
        }

        /// Run `op` with the file at `path` open, if it is of a kind that can have a recorded owner.
        fn with_owned_file<T>(
            &self,
            path: &Path,
            mut op: impl FnMut(BorrowedFd<'_>) -> io::Result<T>,
        ) -> io::Result<Option<T>> {
            match FileType::from_raw_mode(self.stat(path)?.st_mode) {
                FileType::RegularFile | FileType::Directory => {}
                _ => return Ok(None),
            }
            if self.is_file_root(path) {
                return self.with_access(path, || op(self.root.as_fd())).map(Some);
            }
            self.with_access(path, || op(self.open_below(path, OFlags::RDONLY)?.as_fd())).map(Some)
        }

        /// The recorded owner of the file at `path`. A link has none.
        pub(in crate::core_vmm) fn owner(&self, path: &Path) -> io::Result<Option<GuestOwner>> {
            Ok(self.with_owned_file(path, owner_of_open_file)?.flatten())
        }

        pub(in crate::core_vmm) fn owner_of_open(file: &File) -> io::Result<Option<GuestOwner>> {
            Self::with_access_to_open(file, || owner_of_open_file(file.as_fd()))
        }

        pub(in crate::core_vmm) fn set_owner_of_open(file: &File, owner: GuestOwner) -> io::Result<()> {
            Self::with_access_to_open(file, || set_owner_of_open_file(file.as_fd(), owner))
        }

        /// Record `owner` as the one of the file at `path`.
        pub(in crate::core_vmm) fn set_owner(&self, path: &Path, owner: GuestOwner) -> io::Result<()> {
            let recorded = self.with_owned_file(path, |file| set_owner_of_open_file(file, owner))?;
            recorded.ok_or_else(|| Errno::PERM.into())
        }
    }

    impl From<HostTree> for OwnedFd {
        fn from(tree: HostTree) -> Self {
            tree.root.into()
        }
    }

    /// The path that `bytes` are, as a guest or this host chose them.
    pub(in crate::core_vmm) fn path_from_bytes(bytes: &[u8]) -> io::Result<PathBuf> {
        Ok(std::ffi::OsStr::from_bytes(bytes).into())
    }

    fn identity_in(stat: &Stat) -> FileIdentity {
        (wide(stat.st_dev), wide(stat.st_ino))
    }

    fn attributes_in(stat: &Stat) -> HostAttributes {
        HostAttributes {
            mode: u32::from(Bits(stat.st_mode)),
            nlink: wide(stat.st_nlink) as u32,
            uid: stat.st_uid,
            gid: stat.st_gid,
            size: wide(stat.st_size),
            blocks: wide(stat.st_blocks),
            times: [
                (wide(stat.st_atime), wide(stat.st_atime_nsec) as u32),
                (wide(stat.st_mtime), wide(stat.st_mtime_nsec) as u32),
                (wide(stat.st_ctime), wide(stat.st_ctime_nsec) as u32),
            ],
            kind: kind_of(FileType::from_raw_mode(stat.st_mode)),
        }
    }

    fn kind_of(kind: FileType) -> HostFileKind {
        match kind {
            FileType::Directory => HostFileKind::Directory,
            FileType::Symlink => HostFileKind::Symlink,
            _ => HostFileKind::Other,
        }
    }

    /// The width of the fields of [`Stat`] differs between systems.
    fn wide(value: impl Into<i128>) -> u64 {
        value.into() as u64
    }

    struct Bits<T>(T);

    impl<T: Into<u64>> From<Bits<T>> for u32 {
        fn from(bits: Bits<T>) -> Self {
            bits.0.into() as Self
        }
    }

    fn twelve_bits<T: TryFrom<u32>>(mode: u32) -> T {
        T::try_from(mode & 0o7777).unwrap_or_else(|_| unreachable!("a mode has at least 16 bits"))
    }
}

/// This system has no descriptors to pass on, and no microVM that a file is shared with.
#[cfg(not(unix))]
mod other {
    use std::ffi::OsString;
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::path::{Path, PathBuf};

    use super::{FileIdentity, HostAttributes, HostFileKind};
    use crate::guest_owner::{GuestOwner, OwnerStore};

    /// See the module.
    #[derive(Debug)]
    pub struct HostTree {
        root: PathBuf,
    }

    impl HostTree {
        /// The tree at `path`.
        ///
        /// # Errors
        ///
        /// If nothing is at `path`.
        pub fn open(path: &Path, _read_only: bool) -> io::Result<Self> {
            Ok(Self { root: path.canonicalize()? })
        }

        fn at(&self, path: &Path) -> PathBuf {
            if path.as_os_str().is_empty() { self.root.clone() } else { self.root.join(path) }
        }

        pub(in crate::core_vmm) fn is_dir(&self) -> bool {
            self.root.is_dir()
        }

        pub(in crate::core_vmm) fn attributes(&self, path: &Path) -> io::Result<HostAttributes> {
            Ok(attributes_in(&fs::symlink_metadata(self.at(path))?))
        }

        pub(in crate::core_vmm) fn attributes_of_open(file: &File) -> io::Result<HostAttributes> {
            Ok(attributes_in(&file.metadata()?))
        }

        /// The standard library does not say it here.
        pub(in crate::core_vmm) fn identity_of_open(_file: &File) -> io::Result<FileIdentity> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub(in crate::core_vmm) fn identity(&self, _path: &Path) -> io::Result<Option<FileIdentity>> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub(in crate::core_vmm) fn read_link(&self, path: &Path) -> io::Result<Vec<u8>> {
            Ok(fs::read_link(self.at(path))?.into_os_string().into_encoded_bytes())
        }

        pub(in crate::core_vmm) fn open_file(&self, path: &Path, write: bool) -> io::Result<File> {
            OpenOptions::new().read(true).write(write).open(self.at(path))
        }

        pub(in crate::core_vmm) fn create_file(&self, path: &Path) -> io::Result<File> {
            OpenOptions::new().read(true).write(true).create(true).truncate(true).open(self.at(path))
        }

        /// Not every system lets a file that is open lose its name.
        pub(in crate::core_vmm) fn create_nameless(&self) -> io::Result<File> {
            Err(io::ErrorKind::Unsupported.into())
        }

        /// Without modes there is nothing to set.
        pub(in crate::core_vmm) fn set_mode_of_open(_file: &File, _mode: u32) -> io::Result<()> {
            Ok(())
        }

        /// Without modes there is nothing to set.
        pub(in crate::core_vmm) fn set_mode(&self, _path: &Path, _mode: u32) -> io::Result<()> {
            Ok(())
        }

        pub(in crate::core_vmm) fn create_dir(&self, path: &Path) -> io::Result<()> {
            fs::create_dir(self.at(path))
        }

        pub(in crate::core_vmm) fn remove_dir(&self, path: &Path) -> io::Result<()> {
            fs::remove_dir(self.at(path))
        }

        pub(in crate::core_vmm) fn remove_file(&self, path: &Path) -> io::Result<()> {
            fs::remove_file(self.at(path))
        }

        pub(in crate::core_vmm) fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            fs::rename(self.at(from), self.at(to))
        }

        pub(in crate::core_vmm) fn list(&self, path: &Path) -> io::Result<Vec<(OsString, HostFileKind)>> {
            let mut found = Vec::new();
            for entry in fs::read_dir(self.at(path))? {
                let entry = entry?;
                found.push((entry.file_name(), kind_of(entry.file_type()?)));
            }
            Ok(found)
        }

        pub(in crate::core_vmm) fn owner(&self, path: &Path) -> io::Result<Option<GuestOwner>> {
            OwnerStore::Recorded.get(&self.at(path))
        }

        pub(in crate::core_vmm) fn set_owner(&self, path: &Path, owner: GuestOwner) -> io::Result<()> {
            OwnerStore::Recorded.set(&self.at(path), owner)
        }

        /// No owner is recorded here.
        pub(in crate::core_vmm) fn owner_of_open(_file: &File) -> io::Result<Option<GuestOwner>> {
            Ok(None)
        }

        pub(in crate::core_vmm) fn set_owner_of_open(_file: &File, owner: GuestOwner) -> io::Result<()> {
            // The guest sees root in any case.
            if owner == GuestOwner::ROOT { Ok(()) } else { Err(io::ErrorKind::Unsupported.into()) }
        }
    }

    pub(in crate::core_vmm) fn path_from_bytes(bytes: &[u8]) -> io::Result<PathBuf> {
        let text = std::str::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(text.into())
    }

    fn attributes_in(found: &fs::Metadata) -> HostAttributes {
        let kind = kind_of(found.file_type());
        HostAttributes {
            mode: if kind == HostFileKind::Directory { 0o040_755 } else { 0o100_644 },
            nlink: 1,
            uid: 0,
            gid: 0,
            size: found.len(),
            blocks: 0,
            times: [(0, 0); 3],
            kind,
        }
    }

    fn kind_of(kind: fs::FileType) -> HostFileKind {
        if kind.is_dir() {
            HostFileKind::Directory
        } else if kind.is_symlink() {
            HostFileKind::Symlink
        } else {
            HostFileKind::Other
        }
    }
}
