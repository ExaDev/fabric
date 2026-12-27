//! The jail of the process that runs one microVM: a root directory with nothing in it, no privileges beyond the files it was given, and an allowlist of system calls.
//!
//! The process gets descriptors of what it works on. A descriptor of a directory would lead out of it by `..`, so a directory is passed as a mount of its own, whose root has no parent ([`detached_tree`]).

use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use crate::seccomp::{AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, SockFilter};

/// What a privileged process keeps. The files that it was given may belong to any user, and these concern files alone.
const KEPT_CAPABILITIES: [u32; 3] = [CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_FSETID];
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_FOWNER: u32 = 3;
const CAP_FSETID: u32 = 4;

/// `libc` has no name for it with glibc on `aarch64`.
#[cfg(target_arch = "aarch64")]
const SYS_RENAMEAT: libc::c_long = 38;
#[cfg(target_arch = "x86_64")]
const SYS_RENAMEAT: libc::c_long = libc::SYS_renameat;

const DATA_NR: u32 = 0;
const DATA_ARCH: u32 = 4;
/// The low half of the first argument. The kernel takes the arguments that are looked at here as 32 bits.
const DATA_ARGS: u32 = 16;

const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const AND: u16 = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;
const JUMP_IF_EQUAL: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

const TYPE_OF_IOCTL: u32 = 0xff00;
const KVM_IOCTLS: u32 = 0xae00;
const USERFAULTFD_IOCTLS: u32 = 0xaa00;

fn check(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

fn step<T>(what: &str, done: io::Result<T>) -> io::Result<T> {
    done.map_err(|e| io::Error::new(e.kind(), format!("{what}: {e}")))
}

/// The directory `path` with everything mounted below it, as a mount of its own that no place leads to. It has no way up. Its files are no devices, and with `read_only` nobody can change them through it.
///
/// A process without privileges makes it from a user namespace of a child that ends at once.
///
/// # Errors
///
/// If there is no directory at `path`, or this process may neither mount nor have a user namespace.
pub fn detached_tree(path: &Path, read_only: bool) -> io::Result<OwnedFd> {
    // The path is absolute for the child too, and the kernel is not asked to follow a link that changes meanwhile.
    let path = path.canonicalize()?;
    if !path.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    let path = CString::new(path.as_os_str().as_bytes())?;
    match clone_tree(&path, read_only) {
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            step("a mount from a user namespace", clone_tree_in_child(&path, read_only))
        }
        done => done,
    }
}

/// Only makes system calls, so a child of a process with threads can call it.
fn clone_tree(path: &CStr, read_only: bool) -> io::Result<OwnedFd> {
    let recursive = libc::AT_RECURSIVE as libc::c_uint;
    // SAFETY: `path` is a C string that outlives the call.
    let tree = check(unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC | recursive,
        )
    })?;
    // SAFETY: `open_tree` returned a new descriptor that nothing else owns.
    let tree = unsafe { OwnedFd::from_raw_fd(tree as RawFd) };
    let read_only = if read_only { libc::MOUNT_ATTR_RDONLY } else { 0 };
    let attributes = libc::mount_attr {
        attr_set: libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV | read_only,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: the path is a C string, and `attributes` has the size that is given and outlives the call.
    check(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH as libc::c_uint | recursive,
            &raw const attributes,
            size_of::<libc::mount_attr>(),
        )
    })?;
    Ok(tree)
}

/// Have a child in a user and a mount namespace of its own open the tree. It shares the descriptors of this process, so what it opens is open here.
fn clone_tree_in_child(path: &CStr, read_only: bool) -> io::Result<OwnedFd> {
    let (mut answer, write) = io::pipe()?;
    // SAFETY: with these flags the child is a fork with the memory of this process and the same table of descriptors. Until it exits it only makes system calls on memory from before the fork.
    let child = check(unsafe {
        libc::syscall(libc::SYS_clone, libc::CLONE_FILES | libc::SIGCHLD, 0, 0, 0, 0)
    })?;
    if child == 0 {
        // SAFETY: `unshare` takes no pointers.
        let opened = check(unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) }.into())
            .and_then(|_| clone_tree(path, read_only));
        // A descriptor, or an error number below zero.
        let answer = match opened {
            Ok(tree) => tree.into_raw_fd(),
            Err(e) => -e.raw_os_error().unwrap_or(libc::EIO),
        }
        .to_ne_bytes();
        // SAFETY: `answer` is readable for its length, and `_exit` runs nothing of this process.
        unsafe {
            libc::write(write.as_raw_fd(), answer.as_ptr().cast(), answer.len());
            libc::_exit(0);
        }
    }
    let mut waited = 0;
    while waited == 0 {
        // SAFETY: the child is this process's own and is waited for once.
        waited = match check(unsafe { libc::waitpid(child as libc::pid_t, ptr::null_mut(), 0) }.into()) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => 0,
            done => done?,
        };
    }
    // Only now, because the child writes to it by the same table. A child that wrote nothing then leaves an end of file.
    drop(write);
    let mut opened = [0; size_of::<RawFd>()];
    answer.read_exact(&mut opened)?;
    match RawFd::from_ne_bytes(opened) {
        error @ ..0 => Err(io::Error::from_raw_os_error(-error)),
        // SAFETY: the child opened it in the table that it shared with this process, and has given it up.
        tree => Ok(unsafe { OwnedFd::from_raw_fd(tree) }),
    }
}

/// Put this process, which has one thread, in the jail. It keeps the descriptors that it has open and can open nothing else of the host by a path.
///
/// # Errors
///
/// The step that failed. The process is then in no jail, or in part of one, and must not go on.
pub fn enter() -> io::Result<()> {
    let privileged = step("namespaces", enter_namespaces())?;
    step("an empty root directory", enter_empty_root())?;
    step("the capabilities", drop_capabilities(privileged))?;
    step("no new privileges", set(libc::PR_SET_NO_NEW_PRIVS, 1))?;
    step("the filter of system calls", install(&filter()))
}

/// Returns whether this process could do it with its own privileges. Otherwise it is in a user namespace that knows its own user alone.
fn enter_namespaces() -> io::Result<bool> {
    const OWN: libc::c_int = libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
    // SAFETY: `unshare` takes no pointers.
    match check(unsafe { libc::unshare(OWN) }.into()) {
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {}
        done => return done.map(|_| true),
    }
    // SAFETY: neither can fail.
    let (user, group) = unsafe { (libc::geteuid(), libc::getegid()) };
    // SAFETY: `unshare` takes no pointers.
    check(unsafe { libc::unshare(OWN | libc::CLONE_NEWUSER) }.into())?;
    // Without privileges a process may map its group only once it cannot change the others.
    fs::write("/proc/self/setgroups", "deny")?;
    fs::write("/proc/self/gid_map", format!("{group} {group} 1"))?;
    fs::write("/proc/self/uid_map", format!("{user} {user} 1"))?;
    Ok(false)
}

fn enter_empty_root() -> io::Result<()> {
    let mount = |source: *const libc::c_char, target: &CStr, flags| {
        // SAFETY: the strings are C strings that outlive the call or null, which these calls allow.
        check(unsafe { libc::mount(source, target.as_ptr(), source, flags, ptr::null()) }.into())
    };
    mount(ptr::null(), c"/", libc::MS_REC | libc::MS_PRIVATE)?;
    // `/proc` is there wherever this runs. Nothing is written to what covers it.
    let empty = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    mount(c"tmpfs".as_ptr(), c"/proc", empty)?;
    std::env::set_current_dir("/proc")?;
    // With one directory for both, the old root ends up on top of the new one, and needs no place in it.
    // SAFETY: the paths are C strings.
    check(unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) })?;
    // SAFETY: the path is a C string.
    check(unsafe { libc::umount2(c".".as_ptr(), libc::MNT_DETACH) }.into())?;
    std::env::set_current_dir("/")
}

/// Set an option of `prctl` that takes a number.
fn set(option: libc::c_int, value: libc::c_ulong) -> io::Result<()> {
    const NONE: libc::c_ulong = 0;
    // SAFETY: no pointers are passed.
    check(unsafe { libc::prctl(option, value, NONE, NONE, NONE) }.into()).map(drop)
}

/// Give up every capability, except [`KEPT_CAPABILITIES`] if `keep`.
fn drop_capabilities(keep: bool) -> io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Sets {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;

    for capability in 0.. {
        match set(libc::PR_CAPBSET_DROP, capability) {
            // The kernel knows no more.
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => break,
            done => done?,
        }
    }
    let kept = if keep { KEPT_CAPABILITIES.iter().fold(0, |set, bit| set | 1 << bit) } else { 0 };
    let sets = [Sets { effective: kept, permitted: kept, inheritable: 0 }, Sets::default()];
    let header = Header { version: VERSION_3, pid: 0 };
    // SAFETY: this version takes two sets, and both pointers outlive the call.
    check(unsafe { libc::syscall(libc::SYS_capset, &raw const header, sets.as_ptr()) })?;
    Ok(())
}

/// What an argument of a system call has to be: `argument & mask == value`.
struct Argument {
    index: u32,
    mask: u32,
    value: u32,
}

const fn argument(index: u32, mask: libc::c_int, value: libc::c_int) -> Argument {
    Argument { index, mask: mask as u32, value: value as u32 }
}

/// The system calls that a VMM makes whatever their arguments. None takes a path that leads anywhere but below an open directory, since the root is empty.
const ALLOWED: &[libc::c_long] = &[
    // Files that are open, and files below an open directory.
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_preadv,
    libc::SYS_pwritev,
    libc::SYS_lseek,
    libc::SYS_close,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_fcntl,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_getdents64,
    libc::SYS_openat,
    libc::SYS_mkdirat,
    libc::SYS_unlinkat,
    SYS_RENAMEAT,
    libc::SYS_renameat2,
    libc::SYS_readlinkat,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_fgetxattr,
    libc::SYS_fsetxattr,
    // Sockets, of the kinds that `SYS_socket` below makes or that were passed.
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_accept4,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_shutdown,
    libc::SYS_ppoll,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_poll,
    libc::SYS_eventfd2,
    // Memory. It can be made executable by none of these.
    libc::SYS_brk,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    // Threads, signals and time.
    libc::SYS_futex,
    libc::SYS_set_robust_list,
    libc::SYS_rseq,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_gettid,
    libc::SYS_getpid,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_restart_syscall,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_getrandom,
    libc::SYS_exit,
    libc::SYS_exit_group,
];

/// The filter for this process. A call that is not allowed fails with `EPERM` and is logged by the kernel, so that what the VMM reports says what it lacked.
fn filter() -> Vec<SockFilter> {
    const NOT_EXECUTABLE: Argument = argument(2, libc::PROT_EXEC, 0);
    const THREAD: libc::c_int = libc::CLONE_VM | libc::CLONE_SIGHAND | libc::CLONE_THREAD;
    const NAMESPACES: libc::c_int = libc::CLONE_NEWNS
        | libc::CLONE_NEWUSER
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWCGROUP;
    /// Every bit.
    const WHOLE: libc::c_int = -1;
    let own_pid = std::process::id() as libc::c_int;
    let allowed_with = [
        (libc::SYS_mmap, NOT_EXECUTABLE),
        (libc::SYS_mprotect, NOT_EXECUTABLE),
        // Threads and no processes.
        (libc::SYS_clone, argument(0, THREAD | NAMESPACES, THREAD)),
        // A process with the same user would let itself be stopped by this one.
        (libc::SYS_tgkill, argument(0, WHOLE, own_pid)),
        // The network, and neither the sockets of the host in its file system nor those of its kernel.
        (libc::SYS_socket, argument(0, WHOLE, libc::AF_INET)),
        (libc::SYS_socket, argument(0, WHOLE, libc::AF_INET6)),
        (libc::SYS_prctl, argument(0, WHOLE, libc::PR_SET_NAME)),
        (libc::SYS_prctl, argument(0, WHOLE, libc::PR_SET_VMA)),
        (libc::SYS_ioctl, argument(1, WHOLE, libc::FIONBIO as libc::c_int)),
        (libc::SYS_ioctl, Argument { index: 1, mask: TYPE_OF_IOCTL, value: KVM_IOCTLS }),
        (libc::SYS_ioctl, Argument { index: 1, mask: TYPE_OF_IOCTL, value: USERFAULTFD_IOCTLS }),
    ];

    let load = |offset| SockFilter { code: LOAD, jt: 0, jf: 0, k: offset };
    let and = |mask| SockFilter { code: AND, jt: 0, jf: 0, k: mask };
    // Jumps count from the next instruction. This one skips `skipped` instructions unless the value is `k`.
    let unless = |k, skipped| SockFilter { code: JUMP_IF_EQUAL, jt: 0, jf: skipped, k };
    let answer = |k| SockFilter { code: RETURN, jt: 0, jf: 0, k };
    let number = |call: libc::c_long| call as u32;
    let refuse = |errno: libc::c_int| answer(libc::SECCOMP_RET_ERRNO | errno as u32);

    let mut program = vec![
        load(DATA_ARCH),
        SockFilter {
            code: JUMP_IF_EQUAL,
            jt: 1,
            jf: 0,
            k: if cfg!(target_arch = "aarch64") { AUDIT_ARCH_AARCH64 } else { AUDIT_ARCH_X86_64 },
        },
        answer(libc::SECCOMP_RET_KILL_PROCESS),
        load(DATA_NR),
    ];
    for &call in ALLOWED {
        program.extend([unless(number(call), 1), answer(libc::SECCOMP_RET_ALLOW)]);
    }
    // The C library starts a thread by `SYS_clone` where the kernel has no `SYS_clone3`, whose arguments no filter can see.
    program.extend([unless(number(libc::SYS_clone3), 1), refuse(libc::ENOSYS)]);
    for (call, Argument { index, mask, value }) in allowed_with {
        program.extend([
            load(DATA_NR),
            unless(number(call), 4),
            load(DATA_ARGS + 8 * index),
            and(mask),
            unless(value, 1),
            answer(libc::SECCOMP_RET_ALLOW),
        ]);
    }
    program.push(refuse(libc::EPERM));
    program
}

fn install(program: &[SockFilter]) -> io::Result<()> {
    #[repr(C)]
    struct Program {
        length: libc::c_ushort,
        filter: *const SockFilter,
    }
    let program = Program {
        length: program.len().try_into().map_err(io::Error::other)?,
        filter: program.as_ptr(),
    };
    // SAFETY: `program` points at as many instructions as it says, and both outlive the call, which copies them.
    check(unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_LOG,
            &raw const program,
        )
    })?;
    Ok(())
}
