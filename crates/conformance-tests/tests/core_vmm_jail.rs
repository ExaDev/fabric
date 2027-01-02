//! Contract 6: the process of a VMM works with the files that come with a request, and reaches nothing else of the host.
//!
//! This has no test harness, because a process enters the jail only while it has one thread. It starts itself again as the process of a VMM.

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    unix::main()
}

#[cfg(not(unix))]
fn main() {}

#[cfg(unix)]
mod unix {
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::{Command, ExitCode};
    use std::{env, io};

    use fabric_vmm::core_vmm::requests::{HostFile, HostFiles, receive_request, send_request};
    use fabric_vmm::core_vmm::{CoreVmmBootSpec, CoreVmmWorkerReq, jail};

    /// A program of every Unix, which ends at once with success.
    const PROGRAM: &str = "/usr/bin/true";

    pub fn main() -> ExitCode {
        if let Some(dir) = env::args().nth(1).filter(|dir| dir.starts_with('/')) {
            process_of_a_vmm(Path::new(&dir));
            return ExitCode::SUCCESS;
        }
        let dir = tempfile::tempdir().unwrap();
        for name in ["kernel", "disk", "private"] {
            fs::write(dir.path().join(name), name).unwrap();
        }
        let _service = UnixListener::bind(dir.path().join("service")).unwrap();
        #[cfg(target_os = "linux")]
        let _nameless = UnixListener::bind_addr(&without_a_file(dir.path())).unwrap();
        // All that the jail has to stop works outside it.
        for (what, does) in reaches(dir.path()) {
            assert!(does, "this process has to {what} for the test to say anything");
        }

        let (mut own, worker) = UnixStream::pair().unwrap();
        let request = CoreVmmWorkerReq::Boot { spec: spec(dir.path()) };
        send_request(&mut own, &request, &HostFiles::open(&request).unwrap()).unwrap();
        // The descriptors that came with the request lead to these files, whatever has their names later.
        fs::rename(dir.path().join("private"), dir.path().join("kernel")).unwrap();
        let worker = Command::new(env::current_exe().unwrap()).arg(dir.path()).stdin(OwnedFd::from(worker)).status().unwrap();
        assert!(worker.success(), "{worker}");
        assert_eq!(fs::read_to_string(dir.path().join("disk")).unwrap(), "DISK");
        println!("test the_process_of_a_vmm_reaches_only_what_it_was_given ... ok");
        ExitCode::SUCCESS
    }

    /// Panics if the process has too little or too much.
    fn process_of_a_vmm(dir: &Path) {
        let mut requests = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
        jail::enter().unwrap();
        let (_, mut files) = receive_request(&mut requests).unwrap();
        let mut content = String::new();
        files.file(HostFile::Kernel).unwrap().read_to_string(&mut content).unwrap();
        assert_eq!(content, "kernel");
        files.file(HostFile::Disk).unwrap().write_all(b"DISK").unwrap();
        for (what, does) in reaches(dir) {
            assert!(!does, "the process of a VMM can {what}");
        }
    }

    /// The address of a service of the host that is in no directory, so an empty root does not hide it.
    #[cfg(target_os = "linux")]
    fn without_a_file(dir: &Path) -> std::os::unix::net::SocketAddr {
        use std::os::linux::net::SocketAddrExt;
        std::os::unix::net::SocketAddr::from_abstract_name(dir.as_os_str().as_encoded_bytes()).unwrap()
    }

    /// What of the host this process can use.
    fn reaches(dir: &Path) -> Vec<(&'static str, bool)> {
        Vec::from([
            ("open a file of its user", File::open(dir.join("disk")).is_ok()),
            ("make a file", File::create(dir.join("made")).is_ok()),
            ("connect to a service of the host", UnixStream::connect(dir.join("service")).is_ok()),
            #[cfg(target_os = "linux")]
            ("connect to a service that is in no directory", UnixStream::connect_addr(&without_a_file(dir)).is_ok()),
            ("start a program", Command::new(PROGRAM).status().is_ok_and(|status| status.success())),
        ])
    }

    /// A VM with a kernel and a disk.
    fn spec(dir: &Path) -> CoreVmmBootSpec {
        let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        CoreVmmBootSpec {
            kernel_path: at("kernel"),
            initrd_path: None,
            cmdline: String::new(),
            vcpus: 1,
            memory_bytes: 0,
            disk_path: Some(at("disk")),
            disk_readonly: false,
            workspace_dir: None,
            vsock_socket: None,
            net_socket: None,
            serial_log: None,
            guest_cid: 3,
            enable_vsock: false,
            use_mmio_timer_24mhz: false,
            max_vcpus: None,
            max_memory_bytes: None,
            swap_bytes: None,
            dax_image_path: None,
            dax_window_max: 0,
            pool_limits: None,
            elasticity: None,
        }
    }
}
