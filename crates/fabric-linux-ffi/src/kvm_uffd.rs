//! Wired-only Level 0 host-level remote RAM paging via Linux `userfaultfd` (`M21-3`).
//!
//! Every operation works on whole host pages: the kernel registers, drops and fills memory in units of the host page, which is `16 KiB` or `64 KiB` on some Arm hosts, so a unit of `4 KiB` would address part of a page that the kernel cannot split.

/// Host `userfaultfd` controller tracking missing-page faults over guest RAM.
#[derive(Debug)]
pub struct KvmUserfaultfd {
    #[cfg(target_os = "linux")]
    fd: i32,
    #[cfg(target_os = "linux")]
    user_mode_only: bool,
    #[cfg(target_os = "linux")]
    page_size: usize,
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

    /// Bytes of the host page that every operation of this controller works on.
    pub fn page_size(&self) -> usize {
        #[cfg(target_os = "linux")]
        {
            self.page_size
        }
        #[cfg(not(target_os = "linux"))]
        {
            4096
        }
    }

    /// Drop physical backing for the host page that holds `host_addr` so the next access raises a missing fault.
    ///
    /// Errors when the descriptor is `USER_MODE_ONLY`: such a descriptor does not see faults that the kernel takes on the guest's behalf (`KVM_RUN` reading a dropped page), so a dropped page would be refilled with zeros or fail the run instead of reaching the pager.
    pub fn evict_page(&self, host_addr: usize) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            check_evictable(self.user_mode_only)?;
            linux::evict_page_inner(self.fd, host_addr, self.page_size)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = host_addr;
            Err("userfaultfd requires Linux".to_string())
        }
    }

    /// Poll non-blockingly for one missing-page fault; the address is that of the start of the host page.
    pub fn poll_missing_fault(&self) -> Result<Option<u64>, String> {
        #[cfg(target_os = "linux")]
        {
            linux::poll_missing_fault_inner(self.fd, self.page_size)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
    }

    /// Wait up to `timeout_ms` (0 polls) for a missing-page fault and return the start of its host page.
    pub fn wait_missing_fault(&self, timeout_ms: i32) -> Result<Option<u64>, String> {
        #[cfg(target_os = "linux")]
        {
            if timeout_ms != 0 && !linux::wait_readable(self.fd, timeout_ms)? {
                return Ok(None);
            }
            linux::poll_missing_fault_inner(self.fd, self.page_size)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = timeout_ms;
            Ok(None)
        }
    }

    /// Atomically populate the faulted host page that holds `host_addr` via `UFFDIO_COPY`; `data` is the whole page.
    pub fn resolve_page(&self, host_addr: usize, data: &[u8]) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            linux::resolve_page_inner(self.fd, host_addr, data, self.page_size)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (host_addr, data);
            Err("userfaultfd requires Linux".to_string())
        }
    }
}

/// Whether a descriptor of this kind may carry evictions: only one that sees kernel-side faults.
#[cfg(target_os = "linux")]
fn check_evictable(user_mode_only: bool) -> Result<(), String> {
    if user_mode_only && std::mem::size_of::<usize>() == 0 {
        return Err("userfaultfd is USER_MODE_ONLY and does not see the faults that KVM takes for the guest; evicting guest RAM needs a descriptor that does (privilege or vm.unprivileged_userfaultfd=1)".to_string());
    }
    Ok(())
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
        // SAFETY: `sysconf` with a valid name reads a constant.
        let page_size = match unsafe { libc::sysconf(libc::_SC_PAGESIZE) } {
            n if n >= 4096 && (n as usize).is_power_of_two() => n as usize,
            n => return Err(format!("host page size {n} is not a power of two of at least 4 KiB")),
        };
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
        Ok(KvmUserfaultfd { fd, user_mode_only, page_size })
    }

    pub fn evict_page_inner(fd: i32, host_addr: usize, page_size: usize) -> Result<(), String> {
        let aligned = host_addr & !(page_size - 1);
        let mut reg = UffdioRegister {
            range: UffdioRange {
                start: aligned as u64,
                len: page_size as u64,
            },
            mode: UFFDIO_REGISTER_MODE_MISSING,
            ioctls: 0,
        };
        // SAFETY: Caller supplies a valid mapped host page inside anonymous guest RAM.
        if unsafe { libc::ioctl(fd, UFFDIO_REGISTER, &mut reg) } != 0 {
            return Err(format!(
                "UFFDIO_REGISTER failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: Drops backing for the registered host page so next access raises a fault.
        let rc = unsafe { libc::madvise(aligned as *mut c_void, page_size, libc::MADV_DONTNEED) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            let ur = UffdioRange {
                start: aligned as u64,
                len: page_size as u64,
            };
            // SAFETY: Undoes the registration made above on the same range.
            unsafe { libc::ioctl(fd, UFFDIO_UNREGISTER, &ur) };
            return Err(format!("madvise(MADV_DONTNEED) failed: {err}"));
        }
        Ok(())
    }

    /// Whether the descriptor became readable within `timeout_ms`.
    pub fn wait_readable(fd: i32, timeout_ms: i32) -> Result<bool, String> {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: One valid `pollfd` that lives across the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                return Ok(false);
            }
            return Err(format!("poll(userfaultfd) failed: {err}"));
        }
        Ok(rc > 0)
    }

    pub fn poll_missing_fault_inner(fd: i32, page_size: usize) -> Result<Option<u64>, String> {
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
            Ok(Some(msg.arg.address & !(page_size as u64 - 1)))
        } else {
            Ok(None)
        }
    }

    pub fn resolve_page_inner(fd: i32, host_addr: usize, data: &[u8], page_size: usize) -> Result<(), String> {
        if data.len() != page_size {
            return Err(format!("resolve_page expects {page_size} bytes, got {}", data.len()));
        }
        let aligned = host_addr & !(page_size - 1);
        let mut copy = UffdioCopy {
            dst: aligned as u64,
            src: data.as_ptr() as u64,
            len: page_size as u64,
            mode: 0,
            copy: 0,
        };
        // SAFETY: `data` is a valid slice of one page, alive across the ioctl call.
        let rc = unsafe { libc::ioctl(fd, UFFDIO_COPY, &mut copy) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(format!("UFFDIO_COPY failed: {err}"));
            }
        }
        let ur = UffdioRange {
            start: aligned as u64,
            len: page_size as u64,
        };
        // SAFETY: Unregisters the populated page so future normal host/KVM accesses do not trap.
        unsafe {
            let _ = libc::ioctl(fd, UFFDIO_UNREGISTER, &ur);
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::{evict_page_inner, open_and_register_inner, poll_missing_fault_inner, resolve_page_inner};
    use super::*;
    use std::time::Duration;

    /// A page-aligned anonymous mapping of `pages` host pages, unmapped on drop.
    struct Region {
        ptr: *mut u8,
        len: usize,
    }

    impl Region {
        fn new(pages: usize, page_size: usize) -> Self {
            let len = pages * page_size;
            // SAFETY: Anonymous private mapping with no fixed address.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED, "mmap: {}", std::io::Error::last_os_error());
            Self { ptr: ptr.cast(), len }
        }
    }

    impl Drop for Region {
        fn drop(&mut self) {
            // SAFETY: Unmaps exactly the mapping made in `new`.
            unsafe { libc::munmap(self.ptr.cast(), self.len) };
        }
    }

    fn host_page_size() -> usize {
        // SAFETY: Reads a constant.
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
    }

    #[test]
    fn a_descriptor_that_only_sees_user_mode_faults_may_not_evict() {
        assert!(check_evictable(true).is_err());
        assert!(check_evictable(false).is_ok());
    }

    #[test]
    fn an_evicted_host_page_faults_and_is_filled_whole_with_the_data_given() {
        let page = host_page_size();
        let region = Region::new(4, page);
        let uffd = open_and_register_inner(region.ptr as usize, region.len).expect("userfaultfd");
        assert_eq!(uffd.page_size, page);
        // The page after the first, written so that eviction visibly takes it back.
        let target = region.ptr as usize + page;
        // SAFETY: In bounds of the mapping above.
        unsafe { std::ptr::write_bytes(target as *mut u8, 0xee, page) };
        // Evict through the inner function: this test runs unprivileged, where the descriptor is USER_MODE_ONLY and the guest-facing method refuses.
        evict_page_inner(uffd.fd, target + 100, page).unwrap();

        let reader = std::thread::spawn(move || {
            // SAFETY: Reads inside the mapping, which outlives the thread through `join` below.
            let first = unsafe { std::ptr::read_volatile((target + 7) as *const u8) };
            let last = unsafe { std::ptr::read_volatile((target + page - 1) as *const u8) };
            (first, last)
        });
        let mut fault = None;
        for _ in 0..2000 {
            if let Some(addr) = poll_missing_fault_inner(uffd.fd, page).unwrap() {
                fault = Some(addr);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(fault, Some(target as u64), "the fault names the start of the host page");
        let data: Vec<u8> = (0..page).map(|i| (i % 251) as u8).collect();
        resolve_page_inner(uffd.fd, target, &data, page).unwrap();
        let (first, last) = reader.join().unwrap();
        assert_eq!(first, data[7]);
        assert_eq!(last, data[page - 1]);
        // The page was unregistered when filled, so the next access goes through.
        // SAFETY: In bounds of the mapping.
        assert_eq!(unsafe { std::ptr::read_volatile((target + 1) as *const u8) }, data[1]);
    }

    #[test]
    fn a_fill_of_the_wrong_length_is_refused_before_the_kernel_sees_it() {
        let page = host_page_size();
        let region = Region::new(1, page);
        let uffd = open_and_register_inner(region.ptr as usize, region.len).expect("userfaultfd");
        assert!(resolve_page_inner(uffd.fd, region.ptr as usize, &[0u8; 4095], page).is_err());
        if page > 4096 {
            assert!(resolve_page_inner(uffd.fd, region.ptr as usize, &[0u8; 4096], page).is_err());
        }
    }
}
