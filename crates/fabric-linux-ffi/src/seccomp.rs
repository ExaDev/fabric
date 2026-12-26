//! Pure-Rust Linux `seccomp_unotify` trap filter and supervisor for the device nodes of a guest.
//!
//! The filter traps `openat`, `openat2` and `io_uring_setup`. An open that goes through an `io_uring` never reaches the filter, so a process that sets one up is pinned to `node-bound` devices: its later opens of a device node are reported as such, and the supervisor can refuse to give it a remoteable stand-in.

use std::io;

pub const SYS_OPENAT_AARCH64: u32 = 56;
pub const SYS_OPENAT_X86_64: u32 = 257;
pub const SYS_OPENAT2: u32 = 437;
/// The same number on every architecture that has the call.
pub const SYS_IO_URING_SETUP: u32 = 425;

/// System calls that the filter traps on `aarch64`.
pub const TRAPPED_AARCH64: [u32; 3] = [SYS_OPENAT_AARCH64, SYS_OPENAT2, SYS_IO_URING_SETUP];
/// System calls that the filter traps on `x86_64`.
pub const TRAPPED_X86_64: [u32; 3] = [SYS_OPENAT_X86_64, SYS_OPENAT2, SYS_IO_URING_SETUP];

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

/// What a trapped process asked the kernel for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevtrapEvent<'a> {
    /// The thread `tid` opens the device node `path`.
    DeviceOpen {
        tid: u32,
        path: &'a str,
        /// The process has set up an `io_uring`, so it may only have `node-bound` devices.
        node_bound: bool,
    },
    /// The process `pid` sets up an `io_uring`, which pins it to `node-bound` devices.
    IoUringSetup { pid: u32 },
}

/// What happens to a trapped system call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapAnswer {
    /// The kernel carries it out.
    Continue,
    /// It fails with this positive `errno` value.
    Refuse(i32),
}

/// Build a classic BPF seccomp filter that returns `SECCOMP_RET_USER_NOTIF` for the system calls `trapped` of `audit_arch`, whatever their arguments, and `SECCOMP_RET_ALLOW` for all others.
pub fn build_devtrap_bpf(audit_arch: u32, trapped: &[u32; 3]) -> [SockFilter; 8] {
    // struct seccomp_data { int nr (0); __u32 arch (4); ... }
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    let load = |offset| SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: offset };
    let jump_if = |k, jt, jf| SockFilter { code: BPF_JMP_JEQ_K, jt, jf, k };
    let answer = |k| SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k };
    // Jumps count from the next instruction.
    [
        load(4),
        jump_if(audit_arch, 0, 5),
        load(0),
        jump_if(trapped[0], 2, 0),
        jump_if(trapped[1], 1, 0),
        jump_if(trapped[2], 0, 1),
        answer(SECCOMP_RET_USER_NOTIF),
        answer(SECCOMP_RET_ALLOW),
    ]
}

/// Whether this system can trap system calls.
pub const fn trap_syscalls_supported() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(target_os = "linux")]
mod linux_seccomp {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::unix::fs::FileExt;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, Mutex, PoisonError};

    const SYS_SECCOMP: libc::c_long = libc::SYS_seccomp;
    const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
    const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_uint = 8;
    const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
    const SECCOMP_IOCTL_NOTIF_RECV: libc::Ioctl = 0xc050_2100u32 as libc::Ioctl;
    const SECCOMP_IOCTL_NOTIF_SEND: libc::Ioctl = 0xc018_2101u32 as libc::Ioctl;
    /// `_IOW('!', 2, __u64)`.
    const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::Ioctl = 0x4008_2102u32 as libc::Ioctl;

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

    #[cfg(target_arch = "aarch64")]
    fn current_arch_filter() -> [SockFilter; 8] {
        build_devtrap_bpf(AUDIT_ARCH_AARCH64, &TRAPPED_AARCH64)
    }

    #[cfg(target_arch = "x86_64")]
    fn current_arch_filter() -> [SockFilter; 8] {
        build_devtrap_bpf(AUDIT_ARCH_X86_64, &TRAPPED_X86_64)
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

    /// Whether the thread behind the notification `id` still waits for its answer. While it does, its thread id cannot belong to another one.
    fn id_valid(notify: RawFd, id: u64) -> bool {
        // SAFETY: `notify` is a live `seccomp_unotify` descriptor, and the kernel only reads the `u64`.
        unsafe { libc::ioctl(notify, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0 }
    }

    /// What `read` gets from the `/proc` file that `open` opens for a trapped thread.
    ///
    /// The thread can end at any time and its id can go to another one. `valid` is asked after the open, because only then the open file is known to be that of the trapped thread, and again after the read, because what was read after the thread ended means nothing.
    fn read_while_valid<T>(
        valid: impl Fn() -> bool,
        open: impl FnOnce() -> Option<File>,
        read: impl FnOnce(&File) -> Option<T>,
    ) -> Option<T> {
        let file = open()?;
        if !valid() {
            return None;
        }
        let value = read(&file)?;
        valid().then_some(value)
    }

    fn tracee_path(valid: impl Fn() -> bool, tid: u32, addr: u64) -> Option<String> {
        read_while_valid(
            valid,
            || File::open(format!("/proc/{tid}/mem")).ok(),
            |memory| {
                let mut buf = [0u8; 256];
                let n = memory.read_at(&mut buf, addr).ok()?;
                let end = buf[..n].iter().position(|&b| b == 0)?;
                std::str::from_utf8(&buf[..end]).ok().map(ToOwned::to_owned)
            },
        )
    }

    /// A process id with its start time, which together name one process for as long as the system runs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Process {
        pid: u32,
        started: u64,
    }

    fn start_time(pid: u32) -> Option<u64> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The second field is the name in parentheses, which can have spaces and parentheses in it. The start time is field 22.
        let (_, after_name) = stat.rsplit_once(')')?;
        after_name.split_whitespace().nth(22 - 3)?.parse().ok()
    }

    /// The process that the trapped thread `tid` belongs to.
    fn tracee_process(valid: impl Fn() -> bool, tid: u32) -> Option<Process> {
        read_while_valid(
            valid,
            || File::open(format!("/proc/{tid}/status")).ok(),
            |mut status| {
                let mut text = String::new();
                status.read_to_string(&mut text).ok()?;
                let pid = text.lines().find_map(|line| line.strip_prefix("Tgid:"))?.trim().parse().ok()?;
                Some(Process { pid, started: start_time(pid)? })
            },
        )
    }

    /// Processes that have set up an `io_uring`: the start time of each by its id.
    #[derive(Debug, Default)]
    struct NodeBoundPins(BTreeMap<u32, u64>);

    impl NodeBoundPins {
        fn pin(&mut self, process: Process) {
            self.0.retain(|&pid, &mut started| start_time(pid) == Some(started));
            self.0.insert(process.pid, process.started);
        }

        fn is_pinned(&self, process: Process) -> bool {
            self.0.get(&process.pid) == Some(&process.started)
        }
    }

    /// Report the trapped call `req` to `on_event`, if it is one that matters and its thread still waits.
    fn answer(
        valid: impl Fn() -> bool,
        req: &SeccompNotif,
        pins: &Mutex<NodeBoundPins>,
        on_event: &impl Fn(DevtrapEvent<'_>) -> TrapAnswer,
    ) -> TrapAnswer {
        let pins = || pins.lock().unwrap_or_else(PoisonError::into_inner);
        // The arguments of `io_uring_setup` say nothing about the devices that the ring will open, so its number alone decides.
        if u32::try_from(req.data.nr) == Ok(SYS_IO_URING_SETUP) {
            // A ring of a process that cannot be pinned would open devices unseen. The answer is lost on a thread that has ended.
            let Some(process) = tracee_process(valid, req.pid) else {
                return TrapAnswer::Refuse(libc::EPERM);
            };
            pins().pin(process);
            return on_event(DevtrapEvent::IoUringSetup { pid: process.pid });
        }
        let Some(path) = tracee_path(&valid, req.pid, req.data.args[1]) else {
            return TrapAnswer::Continue;
        };
        if !is_trapped_device_path(&path) {
            return TrapAnswer::Continue;
        }
        let Some(process) = tracee_process(valid, req.pid) else {
            return TrapAnswer::Refuse(libc::ENODEV);
        };
        let node_bound = pins().is_pinned(process);
        on_event(DevtrapEvent::DeviceOpen { tid: req.pid, path: &path, node_bound })
    }

    pub fn install_and_send(sock_path: &str) -> io::Result<()> {
        let prog = current_arch_filter();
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

    pub fn supervise_listener<F>(listener: UnixListener, on_event: F)
    where
        F: Fn(DevtrapEvent<'_>) -> TrapAnswer + Send + Sync + 'static,
    {
        let shared = Arc::new((on_event, Mutex::new(NodeBoundPins::default())));
        for conn in listener.incoming() {
            let Ok(stream) = conn else {
                continue;
            };
            let Ok(notify_fd) = recv_fd(&stream) else {
                continue;
            };
            drop(stream);
            let shared = Arc::clone(&shared);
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
                    let (on_event, pins) = &*shared;
                    let (error, flags) = match answer(|| id_valid(raw, req.id), &req, pins, on_event) {
                        TrapAnswer::Continue => (0, SECCOMP_USER_NOTIF_FLAG_CONTINUE),
                        TrapAnswer::Refuse(errno) => (-errno, 0),
                    };
                    let mut resp = SeccompNotifResp { id: req.id, val: 0, error, flags };
                    // SAFETY: `raw` is a live `seccomp_unotify` descriptor and `resp` matches `struct seccomp_notif_resp`. The call only fails if the thread no longer waits.
                    let _ = unsafe { libc::ioctl(raw, SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
                }
            });
        }
    }

    #[cfg(test)]
    mod live_tests;
}

/// Install the trap filter in the current thread, which hands it on to all it starts, and send its listener descriptor over `sock_path` via `SCM_RIGHTS`.
pub fn install_devtrap_and_send_fd(sock_path: &str) -> io::Result<()> {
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

/// Receive `seccomp_unotify` descriptors on `listener`, and answer every trapped call as `on_event` says: opens of `/dev/nvidia*` and `/dev/fabric-metal*`, and `io_uring_setup`. Other opens continue without an event, and so does a call whose thread ended before it was read.
///
/// A process that sets up an `io_uring` stays pinned to `node-bound` devices for all listeners that this call receives.
#[cfg(unix)]
pub fn run_devtrap_supervisor<F>(listener: std::os::unix::net::UnixListener, on_event: F)
where
    F: Fn(DevtrapEvent<'_>) -> TrapAnswer + Send + Sync + 'static,
{
    #[cfg(target_os = "linux")]
    {
        linux_seccomp::supervise_listener(listener, on_event);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (listener, on_event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the kernel does with `filter` for the system call `nr` of `arch`.
    fn run(filter: &[SockFilter], arch: u32, nr: u32) -> u32 {
        let (mut at, mut loaded) = (0, 0);
        loop {
            let SockFilter { code, jt, jf, k } = filter[at];
            at += 1;
            match (code, k) {
                (0x20, 0) => loaded = nr,
                (0x20, 4) => loaded = arch,
                (0x15, _) => at += usize::from(if loaded == k { jt } else { jf }),
                (0x06, _) => return k,
                other => panic!("the filter reads more than the number and architecture: {other:?}"),
            }
        }
    }

    #[test]
    fn the_filter_traps_its_system_calls_by_number_alone() {
        for (arch, other_arch, trapped) in [
            (AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, TRAPPED_AARCH64),
            (AUDIT_ARCH_X86_64, AUDIT_ARCH_AARCH64, TRAPPED_X86_64),
        ] {
            assert!(trapped.contains(&SYS_IO_URING_SETUP));
            let filter = build_devtrap_bpf(arch, &trapped);
            for nr in 0..512 {
                let expected =
                    if trapped.contains(&nr) { SECCOMP_RET_USER_NOTIF } else { SECCOMP_RET_ALLOW };
                assert_eq!(run(&filter, arch, nr), expected, "{nr} of {arch:#x}");
                assert_eq!(run(&filter, other_arch, nr), SECCOMP_RET_ALLOW, "{nr} of {other_arch:#x}");
            }
        }
    }

    #[test]
    fn only_accelerator_nodes_are_trapped() {
        for path in ["/dev/nvidia0", "/dev/nvidiactl", "/dev/fabric-metal0"] {
            assert!(is_trapped_device_path(path), "{path}");
        }
        assert!(!is_trapped_device_path("/dev/null"));
    }
}
