//! Pure-Rust Linux `seccomp_unotify` `openat`/`openat2` trap filter and supervisor helpers.

use std::io;

pub const SYS_OPENAT_AARCH64: u32 = 56;
pub const SYS_OPENAT_X86_64: u32 = 257;
pub const SYS_OPENAT2: u32 = 437;

pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// Single classic BPF (`struct sock_filter`) instruction.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Returns `true` when `path` matches an accelerator device node supervised by `devlease`.
pub fn is_trapped_device_path(path: &str) -> bool {
    path.starts_with("/dev/nvidia") || path.starts_with("/dev/fabric-metal")
}

/// Build a classic BPF seccomp filter returning `SECCOMP_RET_USER_NOTIF` on `openat`/`openat2`
/// for `audit_arch` and `SECCOMP_RET_ALLOW` for all other syscalls.
pub fn build_openat_notify_bpf(audit_arch: u32, nr_openat: u32, nr_openat2: u32) -> Vec<SockFilter> {
    // struct seccomp_data { int nr (0); __u32 arch (4); ... }
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    vec![
        // 0: load arch (offset 4)
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 4 },
        // 1: if arch != audit_arch -> jump to ALLOW (idx 6)
        SockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 4, k: audit_arch },
        // 2: load syscall nr (offset 0)
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 },
        // 3: if nr == openat -> jump to USER_NOTIF (idx 5)
        SockFilter { code: BPF_JMP_JEQ_K, jt: 1, jf: 0, k: nr_openat },
        // 4: if nr == openat2 -> USER_NOTIF (idx 5), else ALLOW (idx 6)
        SockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 1, k: nr_openat2 },
        // 5: return SECCOMP_RET_USER_NOTIF
        SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_USER_NOTIF },
        // 6: return SECCOMP_RET_ALLOW
        SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW },
    ]
}

/// Supported syscall metadata for `openat`/`openat2` trapping.
pub const fn trap_syscalls_supported() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(target_os = "linux")]
mod linux_seccomp {
    use super::*;
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};

    const SYS_SECCOMP: libc::c_long = libc::SYS_seccomp;
    const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
    const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_uint = 8;
    const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
    const SECCOMP_IOCTL_NOTIF_RECV: libc::Ioctl = 0xc050_2100u32 as libc::Ioctl;
    const SECCOMP_IOCTL_NOTIF_SEND: libc::Ioctl = 0xc018_2101u32 as libc::Ioctl;

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    #[repr(C)]
    #[derive(Default)]
    struct SeccompData {
        nr: i32,
        arch: u32,
        instruction_pointer: u64,
        args: [u64; 6],
    }

    #[repr(C)]
    #[derive(Default)]
    struct SeccompNotif {
        id: u64,
        pid: u32,
        flags: u32,
        data: SeccompData,
    }

    #[repr(C)]
    #[derive(Default)]
    struct SeccompNotifResp {
        id: u64,
        val: i64,
        error: i32,
        flags: u32,
    }

    fn current_arch_filter() -> Vec<SockFilter> {
        #[cfg(target_arch = "aarch64")]
        {
            build_openat_notify_bpf(AUDIT_ARCH_AARCH64, SYS_OPENAT_AARCH64, SYS_OPENAT2)
        }
        #[cfg(target_arch = "x86_64")]
        {
            build_openat_notify_bpf(AUDIT_ARCH_X86_64, SYS_OPENAT_X86_64, SYS_OPENAT2)
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            Vec::new()
        }
    }

    fn send_fd(sock: &UnixStream, fd: RawFd) -> io::Result<()> {
        let mut dummy = *b"N";
        let mut iov = libc::iovec {
            iov_base: dummy.as_mut_ptr().cast::<c_void>(),
            iov_len: dummy.len(),
        };
        const CMSG_LEN_FD: usize = 24;
        let mut cmsg_buf = [0u8; CMSG_LEN_FD];
        // SAFETY: `cmsg_buf` is properly zero-initialized and sized for one `RawFd`.
        unsafe {
            let hdr_ptr = cmsg_buf.as_mut_ptr().cast::<libc::cmsghdr>();
            (*hdr_ptr).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            (*hdr_ptr).cmsg_level = libc::SOL_SOCKET;
            (*hdr_ptr).cmsg_type = libc::SCM_RIGHTS;
            let data_ptr = libc::CMSG_DATA(hdr_ptr).cast::<RawFd>();
            std::ptr::write_unaligned(data_ptr, fd);
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast::<c_void>();
            msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as _;
            let rc = libc::sendmsg(sock.as_raw_fd(), &msg, 0);
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn recv_fd(sock: &UnixStream) -> io::Result<OwnedFd> {
        let mut dummy = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: dummy.as_mut_ptr().cast::<c_void>(),
            iov_len: dummy.len(),
        };
        let mut cmsg_buf = [0u8; 32];
        // SAFETY: Buffers are valid writable stack storage sized for one `RawFd`.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast::<c_void>();
            msg.msg_controllen = cmsg_buf.len() as _;
            let rc = libc::recvmsg(sock.as_raw_fd(), &mut msg, 0);
            if rc <= 0 {
                return Err(io::Error::last_os_error());
            }
            let hdr_ptr = libc::CMSG_FIRSTHDR(&msg);
            if hdr_ptr.is_null() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "missing SCM_RIGHTS cmsg"));
            }
            let fd = std::ptr::read_unaligned(libc::CMSG_DATA(hdr_ptr).cast::<RawFd>());
            if fd < 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "negative notify fd"));
            }
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }

    fn read_tracee_cstring(pid: u32, addr: u64) -> Option<String> {
        if pid == 0 || addr == 0 {
            return None;
        }
        let mut mem = File::open(format!("/proc/{pid}/mem")).ok()?;
        mem.seek(SeekFrom::Start(addr)).ok()?;
        let mut buf = [0u8; 256];
        let n = mem.read(&mut buf).ok()?;
        let end = buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
        std::str::from_utf8(&buf[..end]).ok().map(ToOwned::to_owned)
    }

    pub fn install_and_send(sock_path: &str) -> io::Result<()> {
        let prog = current_arch_filter();
        if prog.is_empty() {
            return Ok(());
        }
        let stream = UnixStream::connect(sock_path)?;
        // SAFETY: Setting `PR_SET_NO_NEW_PRIVS` and installing a validated BPF filter via `SYS_seccomp`.
        let notify_fd = unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            let fprog = SockFprog {
                len: prog.len() as u16,
                filter: prog.as_ptr(),
            };
            let fd = libc::syscall(
                SYS_SECCOMP,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_NEW_LISTENER,
                &fprog,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd as RawFd)
        };
        send_fd(&stream, notify_fd.as_raw_fd())?;
        Ok(())
    }

    pub fn supervise_listener<F>(listener: UnixListener, on_open: F)
    where
        F: Fn(u32, &str) + Send + Sync + 'static,
    {
        let cb = std::sync::Arc::new(on_open);
        for conn in listener.incoming() {
            let Ok(stream) = conn else {
                continue;
            };
            let Ok(notify_fd) = recv_fd(&stream) else {
                continue;
            };
            drop(stream);
            let cb_t = std::sync::Arc::clone(&cb);
            std::thread::spawn(move || {
                let raw = notify_fd.as_raw_fd();
                loop {
                    let mut pfd = libc::pollfd {
                        fd: raw,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `pfd` points to one valid `pollfd` for the live `seccomp_unotify` descriptor.
                    let prc = unsafe { libc::poll(&mut pfd, 1, -1) };
                    if prc < 0 {
                        if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                    if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                        && (pfd.revents & libc::POLLIN) == 0
                    {
                        break;
                    }
                    if (pfd.revents & libc::POLLIN) == 0 {
                        continue;
                    }
                    let mut req = SeccompNotif::default();
                    // SAFETY: `raw` is a live `seccomp_unotify` fd; `req` matches `struct seccomp_notif`.
                    let rc = unsafe { libc::ioctl(raw, SECCOMP_IOCTL_NOTIF_RECV, &mut req) };
                    if rc != 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR)
                            || err.raw_os_error() == Some(libc::ENOENT)
                        {
                            continue;
                        }
                        break;
                    }
                    if let Some(path) = read_tracee_cstring(req.pid, req.data.args[1]) {
                        if is_trapped_device_path(&path) {
                            cb_t(req.pid, &path);
                        }
                    }
                    let mut resp = SeccompNotifResp {
                        id: req.id,
                        val: 0,
                        error: 0,
                        flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                    };
                    // SAFETY: Replying to the pending notification `req.id` with CONTINUE.
                    let _ = unsafe { libc::ioctl(raw, SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
                }
            });
        }
    }
}

/// Install an `openat`/`openat2` `seccomp_unotify` filter in the current process and send its
/// listener descriptor over `sock_path` via `SCM_RIGHTS`.
pub fn install_openat_notify_and_send_fd(sock_path: &str) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux_seccomp::install_and_send(sock_path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sock_path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "seccomp_unotify requires Linux",
        ))
    }
}

/// Receive `seccomp_unotify` descriptors on `listener` and invoke `on_open(pid, path)` for every
/// `/dev/nvidia*` or `/dev/fabric-metal*` open before continuing the syscall.
#[cfg(unix)]
pub fn run_devtrap_supervisor<F>(listener: std::os::unix::net::UnixListener, on_open: F)
where
    F: Fn(u32, &str) + Send + Sync + 'static,
{
    #[cfg(target_os = "linux")]
    {
        linux_seccomp::supervise_listener(listener, on_open);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (listener, on_open);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpf_filter_and_device_matcher() {
        let f = build_openat_notify_bpf(AUDIT_ARCH_AARCH64, SYS_OPENAT_AARCH64, SYS_OPENAT2);
        assert_eq!(f.len(), 7);
        assert_eq!(f[5].k, SECCOMP_RET_USER_NOTIF);
        assert_eq!(f[6].k, SECCOMP_RET_ALLOW);
        assert!(is_trapped_device_path("/dev/nvidia0"));
        assert!(is_trapped_device_path("/dev/nvidiactl"));
        assert!(is_trapped_device_path("/dev/fabric-metal0"));
        assert!(!is_trapped_device_path("/dev/null"));
    }
}
