//! A virtio-fs device whose root has one entry for each file or directory of the host that a running VM was given.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::core_vmm::host_tree::HostTree;
use crate::core_vmm::memory::CoreVmmMemory;
use crate::core_vmm::virtio::{
    encode_dir, fuse_init, fuse_statfs, read_fs_config, serve_fuse_queue, VirtQueue, VirtioDeviceBackend, VirtioFsDevice, DT_DIR, DT_REG,
    EINVAL, ENOENT, EROFS, EXDEV, FUSE_ACCESS, FUSE_FORGET, FUSE_FSYNCDIR, FUSE_GETATTR, FUSE_INIT, FUSE_LOOKUP,
    FUSE_OPENDIR, FUSE_READDIR, FUSE_RELEASEDIR, FUSE_RENAME, FUSE_STATFS, SHARE_SHIFT,
};

struct Share {
    number: u16,
    server: VirtioFsDevice,
}

#[derive(Default)]
struct Table {
    /// Number of the last share. None is used twice, so that a node id of a share that is gone names nothing.
    last: u16,
    shares: BTreeMap<String, Share>,
}

/// The shares of one VM. A clone has the same ones, so what one of them adds is in the device that serves another.
#[derive(Clone, Default)]
pub struct HostShares(Arc<Mutex<Table>>);

impl HostShares {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Show `source` as `name`. Fails if there is a share of that name.
    pub fn attach(&self, name: &str, source: HostTree, read_only: bool) -> Result<(), String> {
        let mut table = self.table();
        if table.shares.contains_key(name) {
            return Err(format!("there is a share {name} already"));
        }
        let number = table.last.checked_add(1).ok_or("the VM was given too many shares")?;
        table.last = number;
        let server = VirtioFsDevice::share(number, source, read_only);
        table.shares.insert(name.to_owned(), Share { number, server });
        Ok(())
    }

    /// Stop to show the share `name`.
    pub fn detach(&self, name: &str) -> Result<(), String> {
        match self.table().shares.remove(name) {
            Some(_) => Ok(()),
            None => Err(format!("there is no share {name}")),
        }
    }

    /// Answer the FUSE request `req`, header included. `None` if it wants no answer.
    fn handle_fuse(&self, req: &[u8]) -> Option<Vec<u8>> {
        let (header, payload) = req.split_at_checked(40)?;
        let opcode = u32::from_le_bytes(header[4..8].try_into().ok()?);
        let unique = u64::from_le_bytes(header[8..16].try_into().ok()?);
        let node = u64::from_le_bytes(header[16..24].try_into().ok()?);
        let fail = |error| Some(VirtioFsDevice::reply(unique, error, &[]));
        let mut table = self.table();

        let share_of = |node: u64| node >> SHARE_SHIFT;
        if share_of(node) != 0 {
            let same_share = |target: &[u8; 8]| share_of(u64::from_le_bytes(*target)) == share_of(node);
            if opcode == FUSE_RENAME && !payload.first_chunk().is_some_and(same_share) {
                return fail(EXDEV);
            }
            let share = table.shares.values_mut().find(|share| u64::from(share.number) == share_of(node));
            return match share {
                Some(share) => share.server.handle_fuse(req),
                None if opcode == FUSE_FORGET => None,
                None => fail(ENOENT),
            };
        }
        match opcode {
            FUSE_LOOKUP => {
                let name = payload.split(|&byte| byte == 0).next().unwrap_or(payload);
                let share = std::str::from_utf8(name).ok().and_then(|name| table.shares.get(name));
                match share.ok_or(ENOENT).and_then(|share| share.server.root_entry()) {
                    Ok(entry) => Some(VirtioFsDevice::reply(unique, 0, &entry)),
                    Err(error) => fail(error),
                }
            }
            FUSE_GETATTR => {
                let mut body = vec![0; 16];
                body.extend_from_slice(&root_attributes());
                Some(VirtioFsDevice::reply(unique, 0, &body))
            }
            FUSE_READDIR => {
                let Some(&[_, _, _, _, _, _, _, _, ref at @ ..]) = payload.first_chunk::<20>() else {
                    return fail(EINVAL);
                };
                let offset = u64::from_le_bytes(at[..8].try_into().ok()?);
                let size = u32::from_le_bytes(at[8..].try_into().ok()?);
                let mut items = vec![(1, DT_DIR, ".".to_owned()), (1, DT_DIR, "..".to_owned())];
                for (name, share) in &table.shares {
                    let kind = if share.server.serves_directory() { DT_DIR } else { DT_REG };
                    items.push((u64::from(share.number) << SHARE_SHIFT | 1, kind, name.clone()));
                }
                let entries = encode_dir(&items, usize::try_from(offset).ok()?, size as usize);
                Some(VirtioFsDevice::reply(unique, 0, &entries))
            }
            FUSE_FORGET => None,
            FUSE_INIT => Some(VirtioFsDevice::reply(unique, 0, &fuse_init())),
            FUSE_STATFS => Some(VirtioFsDevice::reply(unique, 0, &fuse_statfs())),
            // `fuse_open_out`. The requests that follow name the directory, so its handle says nothing.
            FUSE_OPENDIR => Some(VirtioFsDevice::reply(unique, 0, &[0; 16])),
            FUSE_RELEASEDIR | FUSE_FSYNCDIR | FUSE_ACCESS => Some(VirtioFsDevice::reply(unique, 0, &[])),
            _ => fail(EROFS),
        }
    }
}

/// `fuse_attr` of the directory with the shares, which root owns and nobody can write.
fn root_attributes() -> [u8; 88] {
    const DIRECTORY: u32 = 0o040_555;
    let mut attributes = [0; 88];
    attributes[0..8].copy_from_slice(&1u64.to_le_bytes());
    attributes[60..64].copy_from_slice(&DIRECTORY.to_le_bytes());
    attributes[64..68].copy_from_slice(&2u32.to_le_bytes()); // nlink
    attributes[80..84].copy_from_slice(&4096u32.to_le_bytes()); // blksize
    attributes
}

/// The device with the tag `tag` that shows a guest its [`HostShares`].
pub struct HostSharesDevice {
    tag: [u8; 36],
    shares: HostShares,
}

impl HostSharesDevice {
    #[must_use]
    pub fn new(tag: &str, shares: HostShares) -> Self {
        let mut padded = [0; 36];
        padded[..tag.len()].copy_from_slice(tag.as_bytes());
        Self { tag: padded, shares }
    }
}

impl VirtioDeviceBackend for HostSharesDevice {
    fn device_id(&self) -> u32 {
        26
    }

    fn device_features(&self) -> u64 {
        0
    }

    fn queue_count(&self) -> usize {
        2
    }

    fn read_config(&self, off: u64, out: &mut [u8]) {
        read_fs_config(&self.tag, off, out);
    }

    fn handle_queue_notify(&mut self, queue_idx: usize, queues: &mut [VirtQueue], mem: &CoreVmmMemory) -> bool {
        serve_fuse_queue(queues.get_mut(queue_idx), mem, |raw| self.shares.handle_fuse(raw))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    use std::fs;
    use std::os::unix::fs::{symlink, MetadataExt};
    use std::path::Path;

    use crate::core_vmm::virtio::{FUSE_CREATE, FUSE_OPEN, FUSE_READ, FUSE_READLINK, FUSE_WRITE};

    fn tree(path: &Path) -> HostTree {
        HostTree::open(path, false).unwrap()
    }

    fn ask(shares: &HostShares, opcode: u32, node: u64, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut req = vec![0; 40];
        req[4..8].copy_from_slice(&opcode.to_le_bytes());
        req[16..24].copy_from_slice(&node.to_le_bytes());
        req.extend_from_slice(payload);
        let reply = shares.handle_fuse(&req).unwrap();
        match i32::from_le_bytes(reply[4..8].try_into().unwrap()) {
            0 => Ok(reply[16..].to_vec()),
            error => Err(error),
        }
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    /// Node id of `name` in the directory `parent`.
    fn look_up(shares: &HostShares, parent: u64, name: &str) -> Result<u64, i32> {
        let entry = ask(shares, FUSE_LOOKUP, parent, format!("{name}\0").as_bytes())?;
        Ok(u64_at(&entry, 0))
    }

    fn open(shares: &HostShares, node: u64, flags: u32) -> Result<u64, i32> {
        let mut payload = flags.to_le_bytes().to_vec();
        payload.extend_from_slice(&[0; 4]);
        Ok(u64_at(&ask(shares, FUSE_OPEN, node, &payload)?, 0))
    }

    fn read(shares: &HostShares, node: u64) -> Result<Vec<u8>, i32> {
        let mut payload = open(shares, node, 0)?.to_le_bytes().to_vec();
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&4096u32.to_le_bytes());
        ask(shares, FUSE_READ, node, &payload)
    }

    fn write(shares: &HostShares, node: u64, data: &[u8]) -> Result<(), i32> {
        let mut payload = open(shares, node, 1)?.to_le_bytes().to_vec();
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        payload.resize(40, 0);
        payload.extend_from_slice(data);
        ask(shares, FUSE_WRITE, node, &payload).map(drop)
    }

    fn create(shares: &HostShares, parent: u64, name: &str) -> Result<(), i32> {
        let mut payload = vec![0; 16];
        payload.extend_from_slice(format!("{name}\0").as_bytes());
        ask(shares, FUSE_CREATE, parent, &payload).map(drop)
    }

    /// The node id, the type and the name of what is in the directory `node`.
    fn list(shares: &HostShares, node: u64) -> Vec<(u64, u32, String)> {
        let mut payload = vec![0; 16];
        payload.extend_from_slice(&4096u32.to_le_bytes());
        let mut bytes = &ask(shares, FUSE_READDIR, node, &payload).unwrap()[..];
        let mut entries = Vec::new();
        while !bytes.is_empty() {
            let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            let length = word(16) as usize;
            let name = String::from_utf8(bytes[24..24 + length].to_vec()).unwrap();
            entries.push((u64_at(bytes, 0), word(20), name));
            bytes = &bytes[(24 + length + 7) & !7..];
        }
        entries.retain(|(.., name)| name != "." && name != "..");
        entries
    }

    #[test]
    fn a_share_is_there_from_the_moment_it_is_attached_to_the_one_it_is_detached() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("inside"), "one").unwrap();
        let shares = HostShares::default();
        assert_eq!(look_up(&shares, 1, "0"), Err(ENOENT));
        assert_eq!(list(&shares, 1), []);

        shares.attach("0", tree(dir.path()), false).unwrap();
        let root = look_up(&shares, 1, "0").unwrap();
        assert_eq!(list(&shares, 1), [(root, DT_DIR, "0".to_owned())]);
        let inside = look_up(&shares, root, "inside").unwrap();
        assert_eq!(read(&shares, inside).unwrap(), b"one");
        write(&shares, inside, b"two").unwrap();
        assert_eq!(fs::read(dir.path().join("inside")).unwrap(), b"two");

        assert!(shares.attach("0", tree(dir.path()), false).is_err(), "the name is in use");
        shares.detach("0").unwrap();
        assert_eq!(look_up(&shares, 1, "0"), Err(ENOENT));
        shares.attach("0", tree(dir.path()), false).unwrap();
        assert_eq!(read(&shares, inside), Err(ENOENT), "a node of the first share is one of the second");
        assert!(shares.detach("1").is_err());
    }

    #[test]
    fn a_shared_file_does_not_show_the_files_next_to_it() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("shared"), "yes").unwrap();
        fs::write(dir.path().join("private"), "no").unwrap();
        let shares = HostShares::default();
        shares.attach("0", tree(&dir.path().join("shared")), false).unwrap();

        let file = look_up(&shares, 1, "0").unwrap();
        assert_eq!(list(&shares, 1), [(file, DT_REG, "0".to_owned())]);
        assert_eq!(read(&shares, file).unwrap(), b"yes");
        for name in ["private", "..", "../private"] {
            assert!(look_up(&shares, file, name).is_err(), "{name}");
        }
    }

    #[test]
    fn a_read_only_share_refuses_every_change_and_another_of_the_same_directory_does_not() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("file"), "kept").unwrap();
        let shares = HostShares::default();
        shares.attach("ro", tree(dir.path()), true).unwrap();
        shares.attach("rw", tree(dir.path()), false).unwrap();

        let root = look_up(&shares, 1, "ro").unwrap();
        let file = look_up(&shares, root, "file").unwrap();
        assert_eq!(read(&shares, file).unwrap(), b"kept");
        assert_eq!(write(&shares, file, b"gone"), Err(EROFS));
        assert_eq!(create(&shares, root, "new"), Err(EROFS));
        const SETATTR: u32 = 4;
        const MKDIR: u32 = 9;
        const UNLINK: u32 = 10;
        const RMDIR: u32 = 11;
        for (opcode, node) in [(SETATTR, file), (MKDIR, root), (UNLINK, root), (RMDIR, root)] {
            assert_eq!(ask(&shares, opcode, node, b"file\0"), Err(EROFS), "{opcode}");
        }
        let mut rename = root.to_le_bytes().to_vec();
        rename.extend_from_slice(b"file\0other\0");
        assert_eq!(ask(&shares, FUSE_RENAME, root, &rename), Err(EROFS));
        assert_eq!(fs::read(dir.path().join("file")).unwrap(), b"kept");

        let writable = look_up(&shares, 1, "rw").unwrap();
        assert_eq!(ask(&shares, FUSE_RENAME, writable, &rename), Err(EXDEV), "into the other share");
        create(&shares, writable, "new").unwrap();
        assert!(dir.path().join("new").exists());
        assert_eq!(create(&shares, 1, "beside the shares"), Err(EROFS));
    }

    /// Kubernetes updates a volume by changing a link, so a guest has to be able to read them.
    #[test]
    fn the_guest_reads_a_link_and_the_host_never_follows_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("private"), "no").unwrap();
        symlink(outside.path(), dir.path().join("directory")).unwrap();
        symlink(outside.path().join("private"), dir.path().join("file")).unwrap();
        let shares = HostShares::default();
        shares.attach("0", tree(dir.path()), false).unwrap();

        let root = look_up(&shares, 1, "0").unwrap();
        let directory = look_up(&shares, root, "directory").unwrap();
        let target = ask(&shares, FUSE_READLINK, directory, &[]).unwrap();
        assert_eq!(target, outside.path().as_os_str().as_encoded_bytes());
        assert_eq!(look_up(&shares, directory, "private"), Err(ENOENT));
        let file = look_up(&shares, root, "file").unwrap();
        assert!(read(&shares, file).is_err());
        assert!(create(&shares, root, "file").is_err());
        assert_eq!(fs::read(outside.path().join("private")).unwrap(), b"no");
    }

    #[test]
    fn a_file_of_the_host_shows_the_owner_that_it_has_there() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("file"), "").unwrap();
        let owner = fs::metadata(dir.path().join("file")).unwrap();
        let shares = HostShares::default();
        shares.attach("0", tree(dir.path()), false).unwrap();
        let root = look_up(&shares, 1, "0").unwrap();
        let entry = ask(&shares, FUSE_LOOKUP, root, b"file\0").unwrap();
        let word = |at: usize| u32::from_le_bytes(entry[40 + at..][..4].try_into().unwrap());
        assert_eq!((word(68), word(72)), (owner.uid(), owner.gid()));
    }
}
