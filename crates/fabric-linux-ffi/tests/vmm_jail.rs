//! What the process of a VMM can still do in its jail. The probes run in a child, which has one thread when it enters.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CStr;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::{Command, ExitCode};
    use std::{env, ptr, thread};

    use fabric_linux_ffi::host_identity::host_identity;
    use fabric_linux_ffi::kvm_uffd::KvmUserfaultfd;
    use fabric_linux_ffi::{vmm_devices, vmm_jail};

    const PAGE: usize = 4096;

    /// What the child has open when it enters the jail.
    struct Given {
        shared: OwnedFd,
        read_only: OwnedFd,
        service: String,
        listener: TcpListener,
        release: String,
    }

    pub fn main() -> ExitCode {
        if let Some(dir) = env::args().nth(1).filter(|dir| dir.starts_with('/')) {
            return in_jail(Path::new(&dir));
        }
        let dir = tempfile::tempdir().unwrap();
        for shared in ["shared", "read-only"] {
            let shared = dir.path().join(shared);
            fs::create_dir(&shared).unwrap();
            fs::write(shared.join("file"), "shared").unwrap();
            std::os::unix::fs::symlink(dir.path().join("private"), shared.join("link")).unwrap();
        }
        fs::write(dir.path().join("private"), "private").unwrap();
        let _service = UnixListener::bind(dir.path().join("service")).unwrap();
        let child = Command::new(env::current_exe().unwrap()).arg(dir.path()).status().unwrap();
        assert_eq!(fs::read(dir.path().join("private")).unwrap(), b"private");
        if child.success() {
            assert_eq!(fs::read(dir.path().join("shared/made")).unwrap(), b"made");
            ExitCode::SUCCESS
        } else {
            println!("the jailed process: {child}");
            ExitCode::FAILURE
        }
    }

    /// Panics if the jail is not as it has to be.
    type Probe = fn(&Given);

    fn in_jail(dir: &Path) -> ExitCode {
        let given = Given {
            shared: vmm_jail::detached_tree(&dir.join("shared"), false).unwrap(),
            read_only: vmm_jail::detached_tree(&dir.join("read-only"), true).unwrap(),
            service: dir.join("service").to_str().unwrap().to_owned(),
            listener: TcpListener::bind("127.0.0.1:0").unwrap(),
            release: fs::read_to_string("/proc/sys/kernel/osrelease").unwrap(),
        };
        vmm_devices::open();
        vmm_jail::enter().unwrap();
        let probes: [(&str, Probe); 8] = [
            ("the_root_directory_is_empty", the_root_directory_is_empty),
            ("a_directory_that_is_given_leads_out_of_itself_nowhere", a_directory_that_is_given_leads_out_of_itself_nowhere),
            ("a_directory_is_changed_only_if_it_is_given_for_that", a_directory_is_changed_only_if_it_is_given_for_that),
            ("the_network_is_there_and_the_services_of_the_host_are_not", the_network_is_there_and_the_services_of_the_host_are_not),
            ("calls_that_a_vmm_does_not_make_are_refused", calls_that_a_vmm_does_not_make_are_refused),
            ("threads_start_and_no_process_does", threads_start_and_no_process_does),
            ("the_host_is_known_as_it_was_before", the_host_is_known_as_it_was_before),
            ("memory_is_paged_with_the_device_that_was_opened_before", memory_is_paged_with_the_device_that_was_opened_before),
        ];
        let mut failed = 0;
        for (name, probe) in probes {
            let done = std::panic::catch_unwind(|| probe(&given)).is_ok();
            println!("test {name} ... {}", if done { "ok" } else { "FAILED" });
            failed += u8::from(!done);
        }
        ExitCode::from(failed)
    }

    fn open_at(dir: &OwnedFd, path: &CStr, flags: libc::c_int) -> io::Result<File> {
        // SAFETY: the path is a C string that outlives the call.
        let opened = unsafe { libc::openat(dir.as_raw_fd(), path.as_ptr(), flags | libc::O_CLOEXEC, 0o600) };
        owned(opened.into()).map(File::from)
    }

    fn owned(opened: libc::c_long) -> io::Result<OwnedFd> {
        if opened < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel has just returned this descriptor, which nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(opened as RawFd) })
    }

    fn errno<T>(done: io::Result<T>) -> Option<i32> {
        done.err().and_then(|e| e.raw_os_error())
    }

    fn the_root_directory_is_empty(_: &Given) {
        assert_eq!(fs::read_dir("/").unwrap().count(), 0);
        assert_eq!(fs::read_dir("/..").unwrap().count(), 0);
        assert_eq!(errno(File::create("/file")), Some(libc::EROFS));
    }

    fn a_directory_that_is_given_leads_out_of_itself_nowhere(given: &Given) {
        for tree in [&given.shared, &given.read_only] {
            for inside in [c"file", c"../file", c"../../../file"] {
                let file = open_at(tree, inside, libc::O_RDONLY).unwrap();
                assert_eq!(io::read_to_string(file).unwrap(), "shared", "{inside:?}");
            }
            for outside in [c"../private", c"link"] {
                assert_eq!(errno(open_at(tree, outside, libc::O_RDONLY)), Some(libc::ENOENT), "{outside:?}");
            }
        }
    }

    fn a_directory_is_changed_only_if_it_is_given_for_that(given: &Given) {
        let make = libc::O_WRONLY | libc::O_CREAT;
        let mut made = open_at(&given.shared, c"made", make).unwrap();
        made.write_all(b"made").unwrap();
        made.sync_all().unwrap();
        assert_eq!(errno(open_at(&given.read_only, c"made", make)), Some(libc::EROFS));
        assert_eq!(errno(open_at(&given.read_only, c"file", libc::O_RDWR)), Some(libc::EROFS));
    }

    fn the_network_is_there_and_the_services_of_the_host_are_not(given: &Given) {
        let mut stream = TcpStream::connect(given.listener.local_addr().unwrap()).unwrap();
        given.listener.accept().unwrap().0.write_all(b"tcp").unwrap();
        let mut said = String::new();
        stream.read_to_string(&mut said).unwrap();
        assert_eq!(said, "tcp");
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.send_to(b"udp", udp.local_addr().unwrap()).unwrap();
        assert_eq!(udp.recv(&mut [0; 8]).unwrap(), 3);

        assert_eq!(errno(UnixStream::connect(&given.service)), Some(libc::EPERM));
        // SAFETY: the call takes no pointers.
        let netlink = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, 0) };
        assert_eq!(errno(owned(netlink.into())), Some(libc::EPERM));
    }

    /// Without the filter, each of these is done or fails with another error.
    fn calls_that_a_vmm_does_not_make_are_refused(given: &Given) {
        const NONE: libc::c_long = 0;
        // SAFETY: neither call can fail.
        let (own, parent) = unsafe { (libc::getpid(), libc::getppid()) };
        let (own, parent) = (libc::c_long::from(own), libc::c_long::from(parent));
        let anonymous = libc::c_long::from(libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
        let executable = libc::c_long::from(libc::PROT_READ | libc::PROT_EXEC);
        let shared = libc::c_long::from(given.shared.as_raw_fd());
        let refused = [
            ("execve", libc::SYS_execve, [NONE; 6]),
            ("unshare", libc::SYS_unshare, [libc::CLONE_NEWUSER.into(), NONE, NONE, NONE, NONE, NONE]),
            ("userfaultfd", libc::SYS_userfaultfd, [-1, NONE, NONE, NONE, NONE, NONE]),
            ("process_vm_readv", libc::SYS_process_vm_readv, [own, NONE, NONE, NONE, NONE, NONE]),
            ("kill", libc::SYS_kill, [own, NONE, NONE, NONE, NONE, NONE]),
            ("tgkill of the parent", libc::SYS_tgkill, [parent, parent, NONE, NONE, NONE, NONE]),
            ("prctl", libc::SYS_prctl, [libc::PR_GET_DUMPABLE.into(), NONE, NONE, NONE, NONE, NONE]),
            ("ioctl", libc::SYS_ioctl, [shared, libc::TIOCGWINSZ as libc::c_long, NONE, NONE, NONE, NONE]),
            ("mmap", libc::SYS_mmap, [NONE, PAGE as libc::c_long, executable, anonymous, -1, NONE]),
            ("mprotect", libc::SYS_mprotect, [NONE, NONE, executable, NONE, NONE, NONE]),
            ("listen", libc::SYS_listen, [shared, NONE, NONE, NONE, NONE, NONE]),
            ("symlinkat", libc::SYS_symlinkat, [NONE, shared, NONE, NONE, NONE, NONE]),
        ];
        for (name, call, [a, b, c, d, e, f]) in refused {
            // SAFETY: the pointers among the arguments are null.
            let done = unsafe { libc::syscall(call, a, b, c, d, e, f) };
            let error = io::Error::last_os_error();
            assert_eq!((done, error.raw_os_error()), (-1, Some(libc::EPERM)), "{name}");
        }
    }

    fn threads_start_and_no_process_does(_: &Given) {
        let thread = thread::Builder::new().name("a thread".into()).spawn(|| vec![1; PAGE].len()).unwrap();
        assert_eq!(thread.join().unwrap(), PAGE);
        // SAFETY: a child, if there were one, would exit at once.
        let child = unsafe {
            let child = libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0);
            if child == 0 {
                libc::_exit(0);
            }
            child
        };
        assert_eq!((child, io::Error::last_os_error().raw_os_error()), (-1, Some(libc::EPERM)));
        assert_eq!(errno(Command::new("/program").status()), Some(libc::EPERM));
    }

    fn the_host_is_known_as_it_was_before(given: &Given) {
        match host_identity() {
            Ok(identity) => {
                assert_eq!(identity.os_version, format!("linux {}", given.release.trim()));
                assert!(identity.silicon.starts_with("midr:"), "{identity:?}");
            }
            // Its files were found, and none is of an ARM64 processor.
            Err(e) => assert!(cfg!(not(target_arch = "aarch64")) && e.contains("MIDR_EL1"), "{e}"),
        }
    }

    fn memory_is_paged_with_the_device_that_was_opened_before(_: &Given) {
        // SAFETY: the kernel chooses where an anonymous mapping goes.
        let page = unsafe {
            libc::mmap(
                ptr::null_mut(),
                PAGE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED);
        let page = page as usize;
        let pager = KvmUserfaultfd::open_and_register(page, PAGE)
            .expect("this user can open /dev/userfaultfd, which its mode or an access list has to allow");
        pager.evict_page(page).unwrap();
        // SAFETY: the page is mapped until the process ends.
        let reader = thread::spawn(move || unsafe { ptr::read_volatile(page as *const u8) });
        let fault = loop {
            match pager.poll_missing_fault().unwrap() {
                Some(fault) => break fault,
                None => thread::yield_now(),
            }
        };
        assert_eq!(fault, page as u64);
        pager.resolve_page(page, &vec![7; pager.page_size()]).unwrap();
        assert_eq!(reader.join().unwrap(), 7);
    }
}
