//! The mount through which a guest of Cloud Hypervisor has its workspace.
//!
//! `virtiofsd` shares the mount and not the directory below it. So this process does every change that the guest makes and can note it, which an epoch of a shadow needs. The rest of this process uses the directory and never the mount, because whoever waits for a mount that its own process serves can wait for ever.

#[cfg(target_os = "linux")]
pub(crate) use linux::{WorkspaceMount, detach_left_behind};
#[cfg(not(target_os = "linux"))]
pub(crate) use elsewhere::{WorkspaceMount, detach_left_behind};

#[cfg(target_os = "linux")]
mod linux {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;
    use std::{fs, io};

    use cascade_presenter_fuse::host_tree::{HostTree, HostTreeOptions};
    use cascade_presenter_fuse::mount::{Audience, FuseMount, MountPlan, detach};
    use cascade_presenter_fuse::tree_changes::{Change, ChangeObserver};
    use fabric_vmm::guest_owner::OwnerStore;
    use fabric_vmm::workspace_changes::{WorkspaceChange, WorkspaceLog};

    /// The source that the table of mounts shows.
    const NAME: &str = "fabric-workspace";

    #[derive(Debug)]
    struct Notes(Arc<WorkspaceLog>);

    impl ChangeObserver for Notes {
        fn changed(&self, path: &Path, change: Change) {
            let change = match change {
                Change::Content { offset, length } => WorkspaceChange::Content { offset, length },
                Change::Attributes => WorkspaceChange::Attributes,
                Change::Name => WorkspaceChange::Name,
            };
            self.0.note(path, change);
        }
    }

    #[derive(Debug)]
    pub(crate) struct WorkspaceMount {
        point: PathBuf,
        mount: FuseMount,
    }

    impl WorkspaceMount {
        /// Mount the workspace `dir` at `point`, which is made, and note in `log` what is changed through that.
        ///
        /// # Errors
        ///
        /// If this host has no FUSE, or this process may not mount.
        pub(crate) fn new(dir: &Path, point: PathBuf, log: Arc<WorkspaceLog>) -> io::Result<Self> {
            // This process changes the directory too, so the kernel may keep nothing that it learned.
            let options = HostTreeOptions { time_to_live: Duration::ZERO, symlinks: true };
            let tree = HostTree::open(dir, options)?.observed_by(Arc::new(Notes(log)));
            fs::create_dir_all(&point)?;
            // `virtiofsd` acts as the users of the guest where it can, which are others than the one that mounts.
            let audience = match OwnerStore::of_virtiofsd() {
                OwnerStore::Host => Audience::EveryUser,
                OwnerStore::Recorded | OwnerStore::Fixed => Audience::OwnUser,
            };
            let plan = MountPlan {
                mount_point: point.clone(),
                name: NAME.to_owned(),
                read_only: false,
                audience,
                io_uring: true,
                passthrough: false,
            };
            match FuseMount::new(&plan, Arc::new(tree)) {
                Ok(mount) => Ok(Self { point, mount }),
                Err(e) => {
                    fs::remove_dir(&point)?;
                    Err(e)
                }
            }
        }

        pub(crate) fn point(&self) -> &Path {
            &self.point
        }

        /// Unmount it. Whoever still has a file open there gets errors.
        ///
        /// # Errors
        ///
        /// If something could not be written, or it is still mounted.
        pub(crate) fn end(self) -> io::Result<()> {
            let ended = self.mount.unmount();
            // This fails while it is mounted, so it never reaches into the workspace.
            ended.and(fs::remove_dir(&self.point))
        }
    }

    /// Take down the mounts that a process which ended without doing so left in the directory `points`.
    ///
    /// # Errors
    ///
    /// If `points` cannot be listed, or one of them is still mounted.
    pub(crate) fn detach_left_behind(points: &Path) -> io::Result<()> {
        // The table of mounts has no symbolic links in its paths.
        let points = match fs::canonicalize(points) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            points => points?,
        };
        for point in fs::read_dir(points)? {
            // Nobody answers for the mount any more, so nothing may look at the point itself before this.
            let point = point?.path();
            detach(&point)?;
            fs::remove_dir(&point)?;
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use fabric_vmm::workspace_changes::WorkspaceMarks;

        use super::*;

        /// The marks of `changes`.
        fn marks(changes: &[(&str, WorkspaceChange)]) -> WorkspaceMarks {
            let mut marks = WorkspaceMarks::default();
            for (path, change) in changes {
                marks.note(Path::new(path), *change);
            }
            marks
        }

        #[test]
        fn a_change_is_noted_as_what_it_is() {
            let log = Arc::new(WorkspaceLog::default());
            log.start();
            assert!(log.take().is_everything());
            let notes = Notes(Arc::clone(&log));
            notes.changed(Path::new("file"), Change::Content { offset: 5, length: 7 });
            notes.changed(Path::new("mode"), Change::Attributes);
            notes.changed(Path::new("dir/new"), Change::Name);
            let expected = marks(&[
                ("file", WorkspaceChange::Content { offset: 5, length: 7 }),
                ("mode", WorkspaceChange::Attributes),
                ("dir/new", WorkspaceChange::Name),
            ]);
            assert_eq!(log.take(), expected);
        }

        #[test]
        fn a_point_that_nothing_is_mounted_on_is_removed_with_nothing_else() {
            let state = tempfile::tempdir().unwrap();
            let points = state.path().join("points");
            detach_left_behind(&points).unwrap();
            fs::create_dir_all(points.join("ended")).unwrap();
            detach_left_behind(&points).unwrap();
            assert_eq!(fs::read_dir(&points).unwrap().count(), 0);
            // What has files is no point that this made.
            fs::create_dir_all(points.join("other")).unwrap();
            fs::write(points.join("other/file"), "kept").unwrap();
            detach_left_behind(&points).unwrap_err();
            assert_eq!(fs::read_to_string(points.join("other/file")).unwrap(), "kept");
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod elsewhere {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use fabric_vmm::workspace_changes::WorkspaceLog;

    /// Cloud Hypervisor runs on Linux only, and so nothing makes one of these.
    #[derive(Debug)]
    pub(crate) enum WorkspaceMount {}

    impl WorkspaceMount {
        pub(crate) fn new(dir: &Path, point: PathBuf, log: Arc<WorkspaceLog>) -> io::Result<Self> {
            drop(log);
            let why = format!("this system cannot mount {} at {}", dir.display(), point.display());
            Err(io::Error::new(io::ErrorKind::Unsupported, why))
        }

        pub(crate) fn point(&self) -> &Path {
            match *self {}
        }

        pub(crate) fn end(self) -> io::Result<()> {
            match self {}
        }
    }

    pub(crate) fn detach_left_behind(points: &Path) -> io::Result<()> {
        if points.exists() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} is of another system", points.display())));
        }
        Ok(())
    }
}
