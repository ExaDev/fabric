//! Mount namespace of a command that a warm peer microVM runs for another microVM.

#[cfg(target_os = "linux")]
mod linux_ns {
    use std::ffi::CString;
    use std::fs;
    use std::path::Path;
    use std::ptr;

    /// Directories of the guest that a command shares with it, for the ones that exist.
    const SHARED: [&str; 5] = ["proc", "sys", "dev", "run/fabric", "workspace"];

    /// Whether the file system type of the mount at `/` in `mountinfo` is one that lives in memory, as that of an initramfs, which `pivot_root` cannot replace.
    pub(super) fn has_root_in_memory(mountinfo: &str) -> Result<bool, String> {
        // A later mount at the same place covers an earlier one.
        let root = mountinfo.lines().rfind(|line| line.split_whitespace().nth(4) == Some("/"));
        let file_system = root
            .and_then(|line| line.split_once(" - "))
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .ok_or("no root in /proc/self/mountinfo")?;
        Ok(matches!(file_system, "rootfs" | "tmpfs" | "ramfs"))
    }

    fn mount_call(
        src: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> Result<(), String> {
        let src_c = src.map(|s| CString::new(s).map_err(|_| "NUL in mount src".to_string())).transpose()?;
        let tgt_c = CString::new(target).map_err(|_| "NUL in mount target".to_string())?;
        let fs_c = fstype.map(|s| CString::new(s).map_err(|_| "NUL in fstype".to_string())).transpose()?;
        let data_c = data.map(|s| CString::new(s).map_err(|_| "NUL in mount data".to_string())).transpose()?;
        // SAFETY: All CStrings live through the `mount(2)` syscall.
        let rc = unsafe {
            libc::mount(
                src_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
                tgt_c.as_ptr(),
                fs_c.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
                flags,
                data_c.as_ref().map_or(ptr::null(), |c| c.as_ptr().cast()),
            )
        };
        if rc != 0 {
            return Err(format!("mount {target}: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn private_tmp() -> Result<(), String> {
        mount_call(Some("tmpfs"), "/tmp", Some("tmpfs"), 0, Some("mode=1777"))
    }

    /// Replace the root of this mount namespace by an overlay over the directory `system`, whose writes go to a file system in memory and end with the namespace.
    fn enter_overlay(system: &str) -> Result<(), String> {
        fs::create_dir_all("/tmp").map_err(|e| format!("mkdir /tmp: {e}"))?;
        private_tmp()?;
        let [upper, work, merged] = ["upper", "work", "merged"].map(|name| format!("/tmp/{name}"));
        for dir in [&upper, &work, &merged] {
            fs::create_dir(dir).map_err(|e| format!("mkdir {dir}: {e}"))?;
        }
        let options = format!("lowerdir={system},upperdir={upper},workdir={work}");
        mount_call(Some("overlay"), &merged, Some("overlay"), 0, Some(&options))?;
        for shared in SHARED {
            let source = format!("/{shared}");
            if Path::new(&source).is_dir() {
                let target = format!("{merged}/{shared}");
                fs::create_dir_all(&target).map_err(|e| format!("mkdir {target}: {e}"))?;
                mount_call(Some(&source), &target, None, libc::MS_BIND | libc::MS_REC, None)?;
            }
        }
        std::env::set_current_dir(&merged).map_err(|e| format!("enter {merged}: {e}"))?;
        // SAFETY: Both paths are static and NUL-terminated. With the same directory for both, the old root ends up on top of the new one, so that no directory for it is needed.
        if unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) } != 0 {
            return Err(format!("pivot_root: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: The path is static and NUL-terminated.
        if unsafe { libc::umount2(c".".as_ptr(), libc::MNT_DETACH) } != 0 {
            return Err(format!("detach the old root: {}", std::io::Error::last_os_error()));
        }
        std::env::set_current_dir("/").map_err(|e| format!("enter the new root: {e}"))
    }

    pub fn enter_isolated_exec_ns(system: &Path) -> Result<(), String> {
        let system = system.to_str().ok_or("the path of the root file system is not UTF-8")?;
        // SAFETY: Only the mounts that this process sees change.
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            return Err(format!("unshare the mounts: {}", std::io::Error::last_os_error()));
        }
        mount_call(None, "/", None, libc::MS_REC | libc::MS_PRIVATE, None)?;
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("read /proc/self/mountinfo: {e}"))?;
        if system == "/" && has_root_in_memory(&mountinfo)? {
            private_tmp()
        } else {
            enter_overlay(system)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::has_root_in_memory;

        #[test]
        fn the_last_mount_at_the_root_decides_whether_it_is_in_memory() {
            let initramfs = "1 1 0:2 / / rw - rootfs rootfs rw\n";
            let disk = "28 1 254:0 / / rw,relatime shared:1 - ext4 /dev/vda rw\n";
            let tmp = "30 28 0:30 / /tmp rw - tmpfs tmpfs rw\n";
            assert_eq!(has_root_in_memory(initramfs), Ok(true));
            assert_eq!(has_root_in_memory(&format!("{disk}{tmp}")), Ok(false));
            assert_eq!(has_root_in_memory(&format!("{initramfs}{disk}{tmp}")), Ok(false));
            assert!(has_root_in_memory(tmp).is_err());
        }
    }
}

/// Give the calling process, which has one thread, a mount namespace of its own. Its root becomes an overlay over the directory `system`, whose path has no `:`, `,` or `\`, so that its writes stay in memory and end with it; it shares `/proc`, `/sys`, `/dev`, `/run/fabric` and `/workspace` with the guest. With `/` for `system` in an initramfs, whose root cannot be replaced, only its `/tmp` is its own.
///
/// # Errors
///
/// The step that failed. The process may then see any part of the mounts of the guest, so it must not start the command.
pub fn enter_isolated_exec_ns(system: &std::path::Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        linux_ns::enter_isolated_exec_ns(system)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(format!("a mount namespace over {} needs Linux", system.display()))
    }
}
