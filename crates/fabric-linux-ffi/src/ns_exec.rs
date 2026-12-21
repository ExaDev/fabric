//! Isolated mount-namespace (`CLONE_NEWNS` + optional `overlayfs`/`pivot_root`) helpers
//! for rootfs-matched warm peer microVM command execution.

/// Isolation mode achieved before exec'ing a depth-1 command inside a peer microVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsIsolationMode {
    /// Full `CLONE_NEWNS` + `overlayfs` + `pivot_root` with detached old root.
    PivotRootOverlay,
    /// Private `CLONE_NEWNS` mount namespace + private `/tmp` tmpfs (used on initramfs or when
    /// `overlayfs`/`pivot_root` is unavailable).
    PrivateMountNs,
    /// Non-Linux compile-time stub.
    Fallback,
}

#[cfg(target_os = "linux")]
mod linux_ns {
    use super::NsIsolationMode;
    use std::ffi::CString;
    use std::fs;
    use std::path::Path;
    use std::ptr;

    fn write_rootfs_epoch(rootfs_epoch: u64) {
        let _ = fs::create_dir_all("/run/fabric");
        let _ = fs::write("/run/fabric/rootfs-epoch", format!("{rootfs_epoch}\n"));
    }

    fn has_overlay_fs() -> bool {
        fs::read_to_string("/proc/filesystems")
            .is_ok_and(|s| s.lines().any(|l| l.split_whitespace().last() == Some("overlay")))
    }

    fn is_real_block_root() -> bool {
        fs::read_to_string("/proc/self/mountinfo").is_ok_and(|s| {
            s.lines().any(|line| {
                let mut fields = line.split_whitespace();
                let _id = fields.next();
                let _parent = fields.next();
                let _dev = fields.next();
                let _root = fields.next();
                let mount_point = fields.next();
                if mount_point != Some("/") {
                    return false;
                }
                if let Some((_, rhs)) = line.split_once(" - ") {
                    let fstype = rhs.split_whitespace().next().unwrap_or("");
                    return !matches!(fstype, "rootfs" | "tmpfs" | "ramfs");
                }
                false
            })
        })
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

    fn try_overlay_pivot_root() -> Result<(), String> {
        if Path::new("/tmp").is_dir() {
            mount_call(Some("tmpfs"), "/tmp", Some("tmpfs"), 0, Some("mode=1777"))?;
        }
        // SAFETY: `getpid()` has no preconditions.
        let pid = unsafe { libc::getpid() };
        let base = format!("/tmp/.fabric-exec-ns/{pid}");
        let upper = format!("{base}/upper");
        let work = format!("{base}/work");
        let merged = format!("{base}/merged");
        for d in [&base, &upper, &work, &merged] {
            fs::create_dir_all(d).map_err(|e| format!("mkdir {d}: {e}"))?;
        }
        let opts = format!("lowerdir=/,upperdir={upper},workdir={work}");
        mount_call(Some("overlay"), &merged, Some("overlay"), 0, Some(&opts))?;
        for sub in ["proc", "sys", "dev", "run/fabric", "workspace"] {
            let src = format!("/{sub}");
            let dst = format!("{merged}/{sub}");
            if Path::new(&src).is_dir() {
                let _ = fs::create_dir_all(&dst);
                let _ = mount_call(
                    Some(&src),
                    &dst,
                    None,
                    libc::MS_BIND | libc::MS_REC,
                    None,
                );
            }
        }
        let put_old = format!("{merged}/.old_root");
        fs::create_dir_all(&put_old).map_err(|e| format!("mkdir put_old: {e}"))?;
        let new_root_c = CString::new(merged.as_str()).map_err(|_| "NUL in merged")?;
        let put_old_c = CString::new(put_old.as_str()).map_err(|_| "NUL in put_old")?;
        // SAFETY: Valid NUL-terminated directory paths inside private mount namespace.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pivot_root,
                new_root_c.as_ptr(),
                put_old_c.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(format!("pivot_root: {}", std::io::Error::last_os_error()));
        }
        let slash = CString::new("/").expect("static");
        // SAFETY: Valid static C string.
        let _ = unsafe { libc::chdir(slash.as_ptr()) };
        let old = CString::new("/.old_root").expect("static");
        // SAFETY: Detaches previous root from the private mount namespace only.
        let _ = unsafe { libc::umount2(old.as_ptr(), libc::MNT_DETACH) };
        Ok(())
    }

    pub fn enter_isolated_exec_ns(rootfs_epoch: u64) -> Result<NsIsolationMode, String> {
        write_rootfs_epoch(rootfs_epoch);
        // SAFETY: Flushes dirty page-cache buffers before observing rootfs epoch.
        unsafe {
            libc::sync();
        }
        // SAFETY: `unshare(CLONE_NEWNS)` isolates mount propagation for this process only.
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) {
                return Ok(NsIsolationMode::Fallback);
            }
            return Err(format!("unshare(CLONE_NEWNS): {err}"));
        }
        mount_call(None, "/", None, libc::MS_REC | libc::MS_PRIVATE, None)?;
        if has_overlay_fs() && is_real_block_root() && try_overlay_pivot_root().is_ok() {
            return Ok(NsIsolationMode::PivotRootOverlay);
        }
        if Path::new("/tmp").is_dir() {
            let _ = mount_call(Some("tmpfs"), "/tmp", Some("tmpfs"), 0, Some("mode=1777"));
        }
        Ok(NsIsolationMode::PrivateMountNs)
    }
}

/// Record `rootfs_epoch` (`INC_EPOCH`), flush cached writes, and enter an isolated per-exec
/// mount namespace (`overlayfs` + `pivot_root` when backed by a block rootfs, else private
/// `CLONE_NEWNS` + tmpfs `/tmp`).
pub fn enter_isolated_exec_ns(rootfs_epoch: u64) -> Result<NsIsolationMode, String> {
    #[cfg(target_os = "linux")]
    {
        linux_ns::enter_isolated_exec_ns(rootfs_epoch)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = rootfs_epoch;
        Ok(NsIsolationMode::Fallback)
    }
}
