//! The root file system that the commands of another microVM get in this one.
//!
//! It is a snapshot of the disk of that microVM. The guest agent serves it to the kernel over FUSE and reads its blocks from the host, so that a later snapshot takes the place of an earlier one without a restart. [`crate::agent`] puts an overlay over the mount for each command.
//!
//! A mount that no command uses moves on with [`RootfsView::advance`], which has the kernel drop all that it knows of the earlier snapshot. That would fail the lookups of a running command with `ESTALE`, because an overlay does not accept that a name below it is renewed. So a command keeps its mount, and the later ones get a new one.

mod image;
mod server;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use fabric_schema::lease::Digest32;
use remexec::barrier::RootfsView;
use remexec::peer::RootfsSnapshot;
use rustix::mount::{UnmountFlags, unmount};

pub use image::{Image, RemoteImage};
use server::{Notifier, Switcher};

/// Where the snapshots are mounted, each in a directory of its own.
const MOUNTS: &str = "/run/fabric/rootfs";

/// Opens the disk of the snapshot with this epoch.
pub type OpenImage = Box<dyn Fn(u64) -> io::Result<Image> + Send + Sync>;

static IMAGES: OnceLock<OpenImage> = OnceLock::new();

static CURRENT: Mutex<Current> = Mutex::new(Current { mounted: None, mounts: 0, is_offered: false });

/// Have the snapshots come from `open` instead of the host.
///
/// # Panics
///
/// When the source is set already, by an earlier call or by the first snapshot.
pub fn serve_images_from(open: OpenImage) {
    assert!(IMAGES.set(open).is_ok(), "the snapshots have a source already");
}

fn open_image(epoch: u64) -> io::Result<Image> {
    IMAGES.get_or_init(|| Box::new(|epoch| Ok(Box::new(RemoteImage::of_host(epoch)?))))(epoch)
}

#[derive(Debug)]
struct Current {
    mounted: Option<Mounted>,
    /// Whether the host has offered a snapshot, also one that could not be mounted.
    is_offered: bool,
    /// Number of mounts so far.
    mounts: u64,
}

#[derive(Debug)]
struct Mounted {
    /// Every command that uses the mount has a clone.
    point: Arc<MountPoint>,
    view: RootfsView<Switcher, Notifier>,
    /// Epoch that a command sees there, or `None` after an advance that failed half way.
    visible: Option<u64>,
}

/// The mount that a command uses. The command must have ended, or have its overlay, when this is dropped.
#[derive(Debug)]
pub(crate) struct InUse(Arc<MountPoint>);

impl InUse {
    pub(crate) fn dir(&self) -> &Path {
        &self.0.0
    }
}

/// A directory with a snapshot on it, which is unmounted once neither a command nor [`CURRENT`] refers to it. What a command left behind keeps the snapshot below its overlay.
#[derive(Debug)]
struct MountPoint(PathBuf);

impl Drop for MountPoint {
    fn drop(&mut self) {
        let unmounted = unmount(&self.0, UnmountFlags::DETACH).map_err(io::Error::from);
        if let Err(e) = unmounted.and_then(|()| fs::remove_dir(&self.0)) {
            eprintln!("unmount {}: {e}", self.0.display());
        }
    }
}

fn current() -> MutexGuard<'static, Current> {
    // Each change of it is one assignment, so a panic leaves nothing half done.
    CURRENT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The mount for a command that has to see at least `epoch`, or `None` if the host has offered none and the root file system of this microVM is the one to use.
pub(crate) fn for_command(epoch: u64) -> io::Result<Option<InUse>> {
    let current = current();
    if !current.is_offered {
        return Ok(None);
    }
    let mounted = current.mounted.as_ref();
    match mounted.and_then(|mounted| Some((mounted.visible?, mounted))) {
        Some((visible, mounted)) if visible >= epoch => Ok(Some(InUse(Arc::clone(&mounted.point)))),
        there => Err(io::Error::other(format!(
            "the command needs epoch {epoch} of its root file system, and here is {:?}",
            there.map(|(visible, _)| visible)
        ))),
    }
}

/// Make the snapshot `digest` with `epoch` the root file system of the commands that start from now on, and return the epoch that they see. That is a later one if there is one already.
///
/// # Errors
///
/// The step that failed. No command may start then, and [`for_command`] sees to that for the epoch asked for.
pub(crate) fn advance(epoch: u64, digest: Digest32) -> io::Result<u64> {
    let snapshot = RootfsSnapshot { digest, epoch };
    let mut current = current();
    current.is_offered = true;
    if let Some(mounted) = &mut current.mounted {
        let is_new = mounted.visible.is_none_or(|visible| epoch > visible);
        if !is_new || !mounted.is_in_use()? {
            return mounted.advance(&snapshot);
        }
    }
    let dir = Path::new(MOUNTS).join(current.mounts.to_string());
    fs::create_dir_all(&dir)?;
    let served = server::mount(&dir, &snapshot);
    if served.is_err() {
        fs::remove_dir(&dir)?;
    }
    let (switcher, notifier) = served?;
    current.mounts += 1;
    let mounted = Mounted {
        point: Arc::new(MountPoint(dir)),
        view: RootfsView::new(switcher, notifier, snapshot),
        visible: Some(epoch),
    };
    current.mounted = Some(mounted);
    Ok(epoch)
}

impl Mounted {
    fn advance(&mut self, snapshot: &RootfsSnapshot) -> io::Result<u64> {
        let before = self.visible.take();
        // Nothing in it waits for another task: the server answers from a thread of its own.
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        match runtime.block_on(self.view.advance(snapshot)) {
            Ok(epoch) => {
                self.visible = Some(epoch);
                Ok(epoch)
            }
            Err(error) => {
                // One that asked for what cannot be has changed nothing.
                if matches!(error, fabric_traits::FabricError::InvalidState(_)) {
                    self.visible = before;
                }
                Err(io::Error::other(error))
            }
        }
    }

    /// Whether a command runs on the mount, or something that a command left behind.
    fn is_in_use(&self) -> io::Result<bool> {
        if Arc::strong_count(&self.point) > 1 {
            return Ok(true);
        }
        for process in fs::read_dir("/proc")? {
            let process = process?;
            let is_number = |name: &str| name.bytes().all(|byte| byte.is_ascii_digit());
            if !process.file_name().to_str().is_some_and(is_number) {
                continue;
            }
            // A process that has ended has no mounts.
            let Ok(mounts) = fs::read_to_string(process.path().join("mountinfo")) else {
                continue;
            };
            if has_overlay_over(&mounts, &self.point.0) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Whether one of the mounts in `mountinfo` is an overlay over `dir`.
fn has_overlay_over(mountinfo: &str, dir: &Path) -> bool {
    mountinfo.lines().filter_map(|line| line.split_once(" - overlay ")).any(|(_, rest)| {
        rest.split([' ', ','])
            .filter_map(|option| option.strip_prefix("lowerdir="))
            .any(|lower| Path::new(lower) == dir)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_overlay_over_a_snapshot_is_found_by_its_lower_directory() {
        let mounts = "90 1 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/run/fabric/rootfs/1,upperdir=/tmp/upper,workdir=/tmp/work\n\
                      91 90 0:5 / /dev rw - devtmpfs devtmpfs rw\n";
        assert!(has_overlay_over(mounts, Path::new("/run/fabric/rootfs/1")));
        assert!(!has_overlay_over(mounts, Path::new("/run/fabric/rootfs/10")));
        assert!(!has_overlay_over(mounts, Path::new("/run/fabric/rootfs")));
        assert!(!has_overlay_over("1 1 0:2 / /run/fabric/rootfs/1 rw - fuse fabric rw\n", Path::new("/run/fabric/rootfs/1")));
    }
}
