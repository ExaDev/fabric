//! The disk of a VM under `shadow_live`, as it was when the memory of the same epoch was. The VM is stopped only for a moment and writes to the disk again while an epoch is read, so the epoch needs a copy of that moment.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};

use crate::daemon_m20::read_dirty_disk_blocks;
use crate::shadow_epoch::Unacknowledged;
use crate::shadow_lease::VmStopped;

/// The longest tick of a kernel, at `CONFIG_HZ=100`. Two writes within one tick can leave the same modification time.
const LONGEST_TICK: Duration = Duration::from_millis(10);

/// The size and the modification time of a file.
type Stamp = (u64, SystemTime);

pub(crate) struct EpochDisk {
    path: PathBuf,
    /// The digests of the blocks that the shadow has or that wait for it.
    digests: Vec<Digest32>,
    /// The stamp of the disk that `digests` are of. `None` when a later write could have the same one.
    stamp: Option<Stamp>,
}

/// A copy of the disk that no longer changes.
pub(crate) struct FrozenDisk {
    copy: File,
    stamp: Option<Stamp>,
}

impl EpochDisk {
    /// The shadow has blocks with `digests` of the disk at `path`.
    pub(crate) fn new(path: PathBuf, digests: Vec<Digest32>) -> Self {
        Self { path, digests, stamp: None }
    }

    /// Keep the disk as it is now, while the VM is stopped. `None` when nothing is left to read: either the disk has not changed, or its filesystem cannot copy it at once, in which case it is read here and what changed goes to `changes`.
    ///
    /// # Errors
    ///
    /// When the disk cannot be read.
    pub(crate) async fn freeze(&mut self, _: &VmStopped, changes: &mut Unacknowledged) -> FabricResult<Option<FrozenDisk>> {
        let (path, known) = (self.path.clone(), self.stamp);
        let found = in_background(move || {
            let disk = File::open(&path)?;
            let meta = disk.metadata()?;
            let stamp = (meta.len(), meta.modified()?);
            if known == Some(stamp) {
                return Ok(None);
            }
            let is_settled = is_settled(stamp.1, SystemTime::now());
            let copy = copy_at_once(&disk, &path);
            Ok(Some((disk, copy, is_settled.then_some(stamp))))
        });
        match found.await? {
            None => Ok(None),
            Some((_, Some(copy), stamp)) => Ok(Some(FrozenDisk { copy, stamp })),
            Some((disk, None, stamp)) => {
                self.read(FrozenDisk { copy: disk, stamp }, changes).await?;
                Ok(None)
            }
        }
    }

    /// Add the blocks that changed to `changes`. The VM may run again.
    ///
    /// # Errors
    ///
    /// When the copy cannot be read. The next epoch then carries the whole disk.
    pub(crate) async fn read(&mut self, frozen: FrozenDisk, changes: &mut Unacknowledged) -> FabricResult<()> {
        self.stamp = None;
        let mut digests = std::mem::take(&mut self.digests);
        let (blocks, digests) =
            in_background(move || read_dirty_disk_blocks(frozen.copy, &mut digests).map(|blocks| (blocks, digests))).await?;
        self.digests = digests;
        self.stamp = frozen.stamp;
        changes.add_disk_blocks(blocks);
        Ok(())
    }
}

/// Whether every write after `now` gives a file that was `modified` then another modification time.
fn is_settled(modified: SystemTime, now: SystemTime) -> bool {
    now.duration_since(modified).is_ok_and(|age| age > LONGEST_TICK)
}

async fn in_background<T: Send + 'static>(work: impl FnOnce() -> std::io::Result<T> + Send + 'static) -> FabricResult<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| FabricError::Transport(format!("join the reader of an epoch disk: {e}")))?
        .map_err(|e| FabricError::Transport(format!("read the disk of an epoch: {e}")))
}

/// A copy of `disk`, which is at `path`, that shares its blocks until either of them is written. `None` on a filesystem that cannot do that. The copy has no name, so it goes when it is closed.
fn copy_at_once(disk: &File, path: &Path) -> Option<File> {
    let mut name = path.as_os_str().to_owned();
    name.push(".epoch");
    let name = PathBuf::from(name);
    // A daemon that was killed can have left one.
    let _ = fs::remove_file(&name);
    let copy = clone_file(disk, &name);
    let _ = fs::remove_file(&name);
    copy
}

#[cfg(target_os = "linux")]
fn clone_file(from: &File, to: &Path) -> Option<File> {
    let copy = File::options().read(true).write(true).create_new(true).open(to).ok()?;
    rustix::fs::ioctl_ficlone(&copy, from).ok()?;
    Some(copy)
}

#[cfg(target_os = "macos")]
fn clone_file(from: &File, to: &Path) -> Option<File> {
    rustix::fs::fclonefileat(from, rustix::fs::CWD, to, rustix::fs::CloneFlags::empty()).ok()?;
    File::open(to).ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn clone_file(_: &File, _: &Path) -> Option<File> {
    None
}

#[cfg(test)]
mod tests {
    use std::io::{Seek, SeekFrom, Write};

    use super::*;

    const BLOCK: usize = 1 << 20;

    fn write(path: &Path, block: u64, contents: u8) {
        let mut disk = File::options().write(true).open(path).unwrap();
        disk.seek(SeekFrom::Start(block * BLOCK as u64)).unwrap();
        disk.write_all(&vec![contents; BLOCK]).unwrap();
    }

    /// The blocks of an epoch, with the first byte of each, while `meanwhile` runs after the VM was started again.
    async fn epoch(disk: &mut EpochDisk, meanwhile: impl FnOnce()) -> Vec<(u64, u8)> {
        let mut changes = Unacknowledged::default();
        let frozen = disk.freeze(&VmStopped::for_test(), &mut changes).await.unwrap();
        meanwhile();
        if let Some(frozen) = frozen {
            disk.read(frozen, &mut changes).await.unwrap();
        }
        let blocks = changes.frames(1).flat_map(|part| part.disk_blocks);
        blocks.map(|block| (block.block_index, block.data[0])).collect()
    }

    #[tokio::test]
    async fn an_epoch_has_no_write_from_after_its_snapshot_and_the_next_one_has_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.ext4");
        fs::write(&path, vec![1; 3 * BLOCK]).unwrap();
        let mut disk = EpochDisk::new(path.clone(), Vec::new());
        assert_eq!(epoch(&mut disk, || write(&path, 1, 2)).await, [(0, 1), (1, 1), (2, 1)]);
        assert_eq!(epoch(&mut disk, || write(&path, 0, 3)).await, [(1, 2)]);
        assert_eq!(epoch(&mut disk, || ()).await, [(0, 3)]);
        assert_eq!(epoch(&mut disk, || ()).await, []);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "a copy was left behind");
    }

    #[tokio::test]
    async fn a_write_in_the_tick_of_the_one_before_is_seen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.ext4");
        fs::write(&path, vec![1; BLOCK]).unwrap();
        // However long this takes, the tick is not over.
        let tick = SystemTime::now() + Duration::from_secs(3600);
        let set_time = || File::options().write(true).open(&path).unwrap().set_modified(tick).unwrap();
        set_time();
        let mut disk = EpochDisk::new(path.clone(), Vec::new());
        assert_eq!(epoch(&mut disk, || ()).await, [(0, 1)]);
        write(&path, 0, 2);
        set_time();
        assert_eq!(epoch(&mut disk, || ()).await, [(0, 2)]);
    }

    #[test]
    fn a_time_is_settled_once_its_tick_is_over() {
        let modified = SystemTime::now();
        assert!(!is_settled(modified, modified - Duration::from_secs(1)));
        assert!(!is_settled(modified, modified));
        assert!(!is_settled(modified, modified + LONGEST_TICK));
        assert!(is_settled(modified, modified + LONGEST_TICK + Duration::from_millis(1)));
    }

    #[tokio::test]
    async fn a_disk_that_has_not_changed_is_not_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.ext4");
        fs::write(&path, vec![1; BLOCK]).unwrap();
        let long_ago = SystemTime::now() - Duration::from_secs(60);
        let set_time = || File::options().write(true).open(&path).unwrap().set_modified(long_ago).unwrap();
        set_time();
        let mut disk = EpochDisk::new(path.clone(), Vec::new());
        assert_eq!(epoch(&mut disk, || ()).await, [(0, 1)]);
        // Only the time tells whether it changed, so this goes unseen.
        write(&path, 0, 2);
        set_time();
        assert_eq!(epoch(&mut disk, || ()).await, []);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_disk_is_copied_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.ext4");
        fs::write(&path, vec![1; BLOCK]).unwrap();
        assert!(copy_at_once(&File::open(&path).unwrap(), &path).is_some());
    }
}
