//! The owner that a guest sees for a file of its workspace.
//!
//! It is not the owner on the host: fabricd may not be allowed to give a file away, and a user id of one host means nothing on another.

use std::io;
use std::path::Path;

use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

/// A user and a group of a guest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestOwner {
    #[n(0)]
    pub uid: u32,
    #[n(1)]
    pub gid: u32,
}

impl GuestOwner {
    pub const ROOT: Self = Self { uid: 0, gid: 0 };
}

/// Where the server that shares a workspace with the guest finds the owner of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerStore {
    /// An extended attribute of the file on the host, which the server of the core VMM reads. The guest sees root for a file without it.
    Recorded,
    /// The owner of the file on the host, which `virtiofsd` passes on.
    Host,
    /// Nowhere that fabricd can write. No file has a known owner, and setting one does nothing.
    Fixed,
}

impl OwnerStore {
    /// The store for a workspace that `virtiofsd` shares. Only root can give files to the users of a guest.
    pub fn of_virtiofsd() -> Self {
        #[cfg(unix)]
        if rustix::process::geteuid().is_root() {
            return Self::Host;
        }
        Self::Fixed
    }

    /// The owner of `path`, if one is stored. Does not follow a symbolic link.
    pub fn get(self, path: &Path) -> io::Result<Option<GuestOwner>> {
        match self {
            Self::Recorded => recorded::get(path),
            #[cfg(unix)]
            Self::Host => {
                use std::os::unix::fs::MetadataExt;
                let meta = std::fs::symlink_metadata(path)?;
                Ok(Some(GuestOwner { uid: meta.uid(), gid: meta.gid() }))
            }
            #[cfg(not(unix))]
            Self::Host => Ok(None),
            Self::Fixed => Ok(None),
        }
    }

    /// Make `owner` the owner of `path`. Does not follow a symbolic link.
    pub fn set(self, path: &Path, owner: GuestOwner) -> io::Result<()> {
        match self {
            Self::Recorded => recorded::set(path, owner),
            #[cfg(unix)]
            Self::Host => std::os::unix::fs::lchown(path, Some(owner.uid), Some(owner.gid)),
            #[cfg(not(unix))]
            Self::Host => Err(io::ErrorKind::Unsupported.into()),
            Self::Fixed => Ok(()),
        }
    }
}

/// Run `op`, which accesses the file at `path`. If the mode of the file denies that to its owner, who fabricd is, run it again with a mode that does not, and restore the mode.
///
/// The mode is the one that the guest gave the file. It binds the users of the guest and not fabricd, which has to serve and copy the file whatever its mode.
#[cfg(unix)]
pub fn with_owner_access<T>(path: &Path, op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let mode = || {
        let found = fs::symlink_metadata(path)?;
        Ok((!found.is_symlink()).then(|| found.permissions().mode() & 0o7777))
    };
    with_access(mode, |mode| fs::set_permissions(path, fs::Permissions::from_mode(mode)), op)
}

/// [`with_owner_access`] for a file whose mode `mode` reads and `set_mode` sets. `mode` has none for a symbolic link.
#[cfg(unix)]
pub(crate) fn with_access<T>(
    mode: impl FnOnce() -> io::Result<Option<u32>>,
    set_mode: impl Fn(u32) -> io::Result<()>,
    mut op: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let denied = match op() {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => e,
        done => return done,
    };
    let Ok(Some(mode)) = mode() else {
        return Err(denied);
    };
    if mode & 0o600 == 0o600 || set_mode(mode | 0o600).is_err() {
        return Err(denied);
    }
    let done = op();
    set_mode(mode)?;
    done
}

/// Run `op`. Only Unix has modes that could deny it.
#[cfg(not(unix))]
pub fn with_owner_access<T>(_path: &Path, mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    op()
}

#[cfg(unix)]
pub(crate) use recorded::{get_open as owner_of_open_file, set_open as set_owner_of_open_file};

#[cfg(unix)]
mod recorded {
    use super::{GuestOwner, with_owner_access};
    use rustix::fs::{XattrFlags, fgetxattr, fsetxattr, lgetxattr, lsetxattr};
    use rustix::io::Errno;
    use std::io;
    use std::os::fd::BorrowedFd;
    use std::path::Path;

    /// The user id and the group id, each as four bytes with the lowest first. Linux gives only the namespace `user` to processes without privileges.
    const ATTRIBUTE: &str = "user.fabric.owner";

    #[cfg(target_os = "linux")]
    const NO_ATTRIBUTE: Errno = Errno::NODATA;
    #[cfg(not(target_os = "linux"))]
    const NO_ATTRIBUTE: Errno = Errno::NOATTR;

    fn decode(value: [u8; 8], read: rustix::io::Result<usize>) -> io::Result<Option<GuestOwner>> {
        match read {
            Ok(8) => {
                let [u0, u1, u2, u3, g0, g1, g2, g3] = value;
                Ok(Some(GuestOwner {
                    uid: u32::from_le_bytes([u0, u1, u2, u3]),
                    gid: u32::from_le_bytes([g0, g1, g2, g3]),
                }))
            }
            Ok(_) => Err(io::ErrorKind::InvalidData.into()),
            Err(NO_ATTRIBUTE | Errno::NOTSUP) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn encode(owner: GuestOwner) -> [u8; 8] {
        let mut value = [0u8; 8];
        value[..4].copy_from_slice(&owner.uid.to_le_bytes());
        value[4..].copy_from_slice(&owner.gid.to_le_bytes());
        value
    }

    fn written(owner: GuestOwner, done: rustix::io::Result<()>) -> io::Result<()> {
        match done {
            // The guest sees root in any case.
            Err(Errno::NOTSUP) if owner == GuestOwner::ROOT => Ok(()),
            done => Ok(done?),
        }
    }

    pub(super) fn get(path: &Path) -> io::Result<Option<GuestOwner>> {
        with_owner_access(path, || {
            let mut value = [0u8; 8];
            let read = lgetxattr(path, ATTRIBUTE, &mut value);
            decode(value, read)
        })
    }

    pub(super) fn set(path: &Path, owner: GuestOwner) -> io::Result<()> {
        with_owner_access(path, || {
            written(owner, lsetxattr(path, ATTRIBUTE, &encode(owner), XattrFlags::empty()))
        })
    }

    /// The owner that is recorded for the open file `file`.
    pub(crate) fn get_open(file: BorrowedFd<'_>) -> io::Result<Option<GuestOwner>> {
        let mut value = [0u8; 8];
        let read = fgetxattr(file, ATTRIBUTE, &mut value);
        decode(value, read)
    }

    /// Record `owner` for the open file `file`.
    pub(crate) fn set_open(file: BorrowedFd<'_>, owner: GuestOwner) -> io::Result<()> {
        written(owner, fsetxattr(file, ATTRIBUTE, &encode(owner), XattrFlags::empty()))
    }
}

#[cfg(not(unix))]
mod recorded {
    use super::GuestOwner;
    use std::io;
    use std::path::Path;

    pub(super) fn get(_path: &Path) -> io::Result<Option<GuestOwner>> {
        Ok(None)
    }

    pub(super) fn set(_path: &Path, owner: GuestOwner) -> io::Result<()> {
        // The guest sees root in any case.
        if owner == GuestOwner::ROOT { Ok(()) } else { Err(io::ErrorKind::Unsupported.into()) }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    const USER: GuestOwner = GuestOwner { uid: 1000, gid: 1001 };

    #[test]
    fn a_recorded_owner_stays_with_the_file_whatever_its_mode() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o644, 0o444, 0o200, 0o000] {
            let file = dir.path().join(format!("{mode:o}"));
            fs::write(&file, b"x").unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(OwnerStore::Recorded.get(&file).unwrap(), None);

            OwnerStore::Recorded.set(&file, USER).unwrap();
            let moved = dir.path().join(format!("{mode:o}-moved"));
            fs::rename(&file, &moved).unwrap();
            assert_eq!(OwnerStore::Recorded.get(&moved).unwrap(), Some(USER));
            assert_eq!(fs::metadata(&moved).unwrap().mode() & 0o7777, mode);
        }
        OwnerStore::Recorded.set(dir.path(), USER).unwrap();
        assert_eq!(OwnerStore::Recorded.get(dir.path()).unwrap(), Some(USER));
    }

    #[test]
    fn the_target_of_a_symbolic_link_keeps_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        let (file, link) = (dir.path().join("file"), dir.path().join("link"));
        fs::write(&file, b"x").unwrap();
        symlink(&file, &link).unwrap();
        let _ = OwnerStore::Recorded.set(&link, USER);
        assert_eq!(OwnerStore::Recorded.get(&file).unwrap(), None);
    }

    #[test]
    fn the_other_stores_answer_with_the_owner_on_the_host_or_none() {
        let dir = tempfile::tempdir().unwrap();
        let meta = fs::metadata(dir.path()).unwrap();
        let host = GuestOwner { uid: meta.uid(), gid: meta.gid() };
        assert_eq!(OwnerStore::Host.get(dir.path()).unwrap(), Some(host));
        OwnerStore::Host.set(dir.path(), host).unwrap();
        OwnerStore::Fixed.set(dir.path(), USER).unwrap();
        assert_eq!(OwnerStore::Fixed.get(dir.path()).unwrap(), None);

        let root = rustix::process::geteuid().is_root();
        assert_eq!(OwnerStore::of_virtiofsd(), if root { OwnerStore::Host } else { OwnerStore::Fixed });
    }

    #[test]
    #[ignore = "needs root, to give a file away"]
    fn root_gives_files_on_the_host_to_users_of_the_guest() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(OwnerStore::of_virtiofsd(), OwnerStore::Host);
        OwnerStore::Host.set(dir.path(), USER).unwrap();
        assert_eq!(OwnerStore::Host.get(dir.path()).unwrap(), Some(USER));
    }
}
