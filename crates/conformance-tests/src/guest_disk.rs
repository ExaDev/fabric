//! Disks for the microVMs of tests.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The names of the applets in the program `busybox`, in the order of `busybox --list`. They come from the table in the file, because a host with another system than the guest cannot run the program.
fn applets(busybox: &[u8]) -> Vec<&str> {
    // The table is sorted, each name ends with a zero byte, and an empty name ends it.
    const FIRST_TWO: &[u8] = b"[\0[[\0";
    let start = busybox.windows(FIRST_TWO.len()).position(|bytes| bytes == FIRST_TWO).expect("a busybox with its table of applets");
    busybox[start..].split(|&byte| byte == 0).take_while(|name| !name.is_empty()).map(|name| std::str::from_utf8(name).unwrap()).collect()
}

/// Every applet of `busybox`, as links to it in `root/bin`.
fn link_applets(busybox: &Path, root: &Path) {
    for applet in applets(&fs::read(busybox).unwrap()).into_iter().filter(|applet| *applet != "busybox") {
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

#[cfg(test)]
mod tests {
    use super::applets;

    #[test]
    fn the_applets_are_the_names_in_the_table_of_the_program() {
        let program = b"\x7fELF\0[\0conf\0[\0[[\0ar\0busybox\0zcat\0\0not an applet\0";
        assert_eq!(applets(program), ["[", "[[", "ar", "busybox", "zcat"]);
    }
}
