//! The mounts through which the microVMs of a `fabricd` under test have their workspaces.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

/// Where the `fabricd` with its state in `state` has mounted the workspaces of its microVMs.
///
/// # Panics
///
/// When this host does not show its mounts, as only Linux does.
pub fn workspace_mounts(state: &Path) -> Vec<PathBuf> {
    let mounts = std::fs::read_to_string("/proc/self/mounts").expect("the mounts of this host");
    let points = mounts.lines().filter_map(|mount| mount.strip_prefix("fabric-workspace ")?.split(' ').next());
    points.map(PathBuf::from).filter(|point| point.starts_with(state)).collect()
}

/// Take down the mounts that a `fabricd` left when it was killed, since `state` cannot be removed before.
pub fn detach_workspaces(state: &Path) {
    for mount in workspace_mounts(state) {
        let ended = Command::new("umount").arg("--lazy").arg(&mount).status();
        if !ended.as_ref().is_ok_and(ExitStatus::success) {
            eprintln!("{} is still mounted: {ended:?}", mount.display());
        }
    }
}
