//! Wired-only Level 0 host-level remote RAM paging via Linux `userfaultfd` (`M21-3`).

/// Host `userfaultfd` controller tracking missing-page faults over guest RAM.
#[derive(Debug)]
pub struct KvmUserfaultfd {
    #[cfg(target_os = "linux")]
    fd: i32,
    #[cfg(target_os = "linux")]
    user_mode_only: bool,
    #[cfg(not(target_os = "linux"))]
    _unused: (),
}

impl KvmUserfaultfd {
    /// Create a `userfaultfd` and register `[base_addr, base_addr + len)` for missing-page faults.
    pub fn open_and_register(base_addr: usize, len: usize) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            linux::open_and_register_inner(base_addr, len)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (base_addr, len);
            Err("userfaultfd requires Linux".to_string())
        }
    }

    pub fn is_user_mode_only(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.user_mode_only
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Drop physical backing for a `4 KiB` host page so the next access raises a missing fault.
    pub fn evict_4kb_page(&self, host_addr: usize) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            linux::evict_4kb_page_inner(self.fd, host_addr)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = host_addr;
            Err("userfaultfd requires Linux".to_string())
        }
    }

    /// Poll non-blockingly for one missing-page fault address.
    pub fn poll_missing_fault(&self) -> Result<Option<u64>, String> {
        #[cfg(target_os = "linux")]
        {
            linux::poll_missing_fault_inner(self.fd)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
    }

    /// Atomically populate one `4 KiB` faulted page via `UFFDIO_COPY`.
    pub fn resolve_4kb_page(&self, host_addr: usize, data: &[u8]) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            linux::resolve_4kb_page_inner(self.fd, host_addr, data)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (host_addr, data);
            Err("userfaultfd requires Linux".to_string())
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for KvmUserfaultfd {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is uniquely owned by this struct.
        unsafe {
            let _ = libc::close(self.fd);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::KvmUserfaultfd;
    use std::ffi::c_void;
    use std::mem;

    const UFFD_API: u64 = 0xAA;
    const UFFD_USER_MODE_ONLY: libc::c_long = 1;
    const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
    const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;

    // _IOWR(0xAA, nr, struct)
    const UFFDIO_API: libc::Ioctl = 0xc018_aa3f_u32 as libc::Ioctl;
    const UFFDIO_REGISTER: libc::Ioctl = 0xc020_aa00_u32 as libc::Ioctl;
    const UFFDIO_UNREGISTER: libc::Ioctl = 0x8010_aa01_u32 as libc::Ioctl;
    const UFFDIO_COPY: libc::Ioctl = 0xc028_aa03_u32 as libc::Ioctl;

    #[repr(C)]
    struct UffdioApi {
        api: u64,
        features: u64,
        ioctls: u64,
    }

    #[repr(C)]
    struct UffdioRange {
        start: u64,
        len: u64,
    }

    #[repr(C)]
    struct UffdioRegister {
        range: UffdioRange,
        mode: u64,
        ioctls: u64,
    }

    #[repr(C)]
    struct UffdioCopy {
        dst: u64,
        src: u64,
        len: u64,
        mode: u64,
        copy: i64,
    }

    #[repr(C)]
    struct UffdMsgPagefault {
        flags: u64,
        address: u64,
        feat: u64,
    }

    #[repr(C)]
    struct UffdMsg {
        event: u8,
        reserved1: u8,
        reserved2: u16,
        reserved3: u32,
        arg: UffdMsgPagefault,
    }

    pub fn open_and_register_inner(_base_addr: usize, _len: usize) -> Result<KvmUserfaultfd, String> {
        let base_flags = (libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_long;
        // Prefer full userfaultfd (catches kernel/KVM faults too) when permitted; else USER_MODE_ONLY.
        // SAFETY: Invokes Linux `userfaultfd` syscall with valid flags.
        let mut fd = unsafe { libc::syscall(libc::SYS_userfaultfd, base_flags) } as i32;
        let mut user_mode_only = false;
        if fd < 0 {
            fd = unsafe { libc::syscall(libc::SYS_userfaultfd, base_flags | UFFD_USER_MODE_ONLY) }
                as i32;
            user_mode_only = true;
        }
        if fd < 0 {
            return Err(format!(
                "userfaultfd syscall failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut api = UffdioApi {
            api: UFFD_API,
            features: 0,
            ioctls: 0,
        };
        if unsafe { libc::ioctl(fd, UFFDIO_API, &mut api) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("UFFDIO_API failed: {err}"));
        }
        // Individual evicted pages are registered lazily in `evict_4kb_page_inner` and
        // unregistered after `UFFDIO_COPY` so untouched guest RAM never deadlocks host writes.
        Ok(KvmUserfaultfd { fd, user_mode_only })
    }

    pub fn evict_4kb_page_inner(fd: i32, host_addr: usize) -> Result<(), String> {
        let aligned = host_addr & !0xfff;
        let mut reg = UffdioRegister {
            range: UffdioRange {
                start: aligned as u64,
                len: 4096,
            },
            mode: UFFDIO_REGISTER_MODE_MISSING,
            ioctls: 0,
        };
        // SAFETY: Caller supplies a valid mapped 4 KiB page inside anonymous guest RAM.
        if unsafe { libc::ioctl(fd, UFFDIO_REGISTER, &mut reg) } != 0 {
            return Err(format!(
                "UFFDIO_REGISTER failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: Drops backing for the registered 4 KiB page so next access raises a fault.
        let rc = unsafe { libc::madvise(aligned as *mut c_void, 4096, libc::MADV_DONTNEED) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            let ur = UffdioRange {
                start: aligned as u64,
                len: 4096,
            };
            unsafe { libc::ioctl(fd, UFFDIO_UNREGISTER, &ur) };
            return Err(format!("madvise(MADV_DONTNEED) failed: {err}"));
        }
        Ok(())
    }

    pub fn poll_missing_fault_inner(fd: i32) -> Result<Option<u64>, String> {
        let mut msg: UffdMsg = unsafe { mem::zeroed() };
        let n = unsafe { libc::read(fd, (&mut msg as *mut UffdMsg).cast(), mem::size_of::<UffdMsg>()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN)
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            {
                return Ok(None);
            }
            return Err(format!("read uffd_msg failed: {err}"));
        }
        if (n as usize) < mem::size_of::<UffdMsg>() {
            return Ok(None);
        }
        if msg.event == UFFD_EVENT_PAGEFAULT {
            Ok(Some(msg.arg.address & !0xfff))
        } else {
            Ok(None)
        }
    }

    pub fn resolve_4kb_page_inner(fd: i32, host_addr: usize, data: &[u8]) -> Result<(), String> {
        if data.len() != 4096 {
            return Err("resolve_4kb_page expects 4096 bytes".into());
        }
        let mut copy = UffdioCopy {
            dst: (host_addr & !0xfff) as u64,
            src: data.as_ptr() as u64,
            len: 4096,
            mode: 0,
            copy: 0,
        };
        // SAFETY: `data` is a valid 4096-byte slice alive across the ioctl call.
        let rc = unsafe { libc::ioctl(fd, UFFDIO_COPY, &mut copy) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(format!("UFFDIO_COPY failed: {err}"));
            }
        }
        let ur = UffdioRange {
            start: (host_addr & !0xfff) as u64,
            len: 4096,
        };
        // SAFETY: Unregisters the populated page so future normal host/KVM accesses do not trap.
        unsafe {
            let _ = libc::ioctl(fd, UFFDIO_UNREGISTER, &ur);
        }
        Ok(())
    }
}
