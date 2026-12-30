//! Disks for the microVMs of tests.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Every applet that the busybox of this host has, as links to it in `root/bin`.
fn link_applets(busybox: &Path, root: &Path) {
    let listing = Command::new(busybox).arg("--list").output().unwrap();
    assert!(listing.status.success(), "{listing:?}");
    for applet in String::from_utf8(listing.stdout).unwrap().lines().filter(|applet| *applet != "busybox") {
        symlink("busybox", root.join("bin").join(applet)).unwrap();
    }
}

/// Make an ext4 image in `dir` with `busybox` and its applets, where a microVM finds the programs of its commands. It takes the `mke2fs` of this host.
pub fn make_root_file_system(dir: &Path, busybox: &Path) -> PathBuf {
    let tree = dir.join("tree");
    for sub in ["bin", "sbin", "usr/bin", "usr/sbin", "usr/local/bin", "etc", "proc", "sys", "dev", "run", "tmp", "root", "workspace"] {
        fs::create_dir_all(tree.join(sub)).unwrap();
    }
    fs::copy(busybox, tree.join("bin/busybox")).unwrap();
    fs::set_permissions(tree.join("bin/busybox"), fs::Permissions::from_mode(0o755)).unwrap();
    link_applets(busybox, &tree);
    let image = dir.join("rootfs.ext4");
    let made = Command::new("mke2fs")
        .args(["-q", "-t", "ext4", "-F", "-E", "root_owner=0:0", "-d"])
        .arg(&tree)
        .arg(&image)
        .arg("64M")
        .status()
        .unwrap();
    assert!(made.success(), "mke2fs: {made}");
    image
}
