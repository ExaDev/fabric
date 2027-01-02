//! What the process of a VMM can still do in its sandbox. The probes run in a child, because no process leaves one.

#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    macos::main()
}

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
mod macos {
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::{Command, ExitCode};
    use std::{env, thread};

    use fabric_macos_ffi::vmm_sandbox::{self, FileAccess};
    use rustix::fs::{Mode, OFlags, openat};
    use rustix::io::Errno;

    /// A directory that is open, and the token for what is below it.
    struct Tree {
        root: File,
        token: String,
    }

    impl Tree {
        fn open(path: &Path, read_only: bool) -> Self {
            let token = vmm_sandbox::access_token(path, read_only).unwrap();
            Self { root: File::open(path).unwrap(), token }
        }

        fn open_file(&self, path: &str, flags: OFlags) -> Result<OwnedFd, Errno> {
            openat(&self.root, path, flags, Mode::from_raw_mode(0o600))
        }
    }

    /// What the child has open when it enters the sandbox.
    struct Given {
        shared: Tree,
        read_only: Tree,
        disk: File,
        service: String,
        private: String,
    }

    type Probe = fn(&Given);

    const PROGRAM: &str = "/usr/bin/true";

    pub fn main() -> ExitCode {
        if let Some(dir) = env::args().nth(1).filter(|dir| dir.starts_with('/')) {
            return in_sandbox(Path::new(&dir));
        }
        assert!(Command::new(PROGRAM).status().unwrap().success(), "the program that does not start in the sandbox");
        let dir = tempfile::tempdir().unwrap();
        for shared in ["shared", "read-only"] {
            let shared = dir.path().join(shared);
            fs::create_dir(&shared).unwrap();
            fs::write(shared.join("file"), "shared").unwrap();
        }
        fs::write(dir.path().join("private"), "private").unwrap();
        fs::write(dir.path().join("disk"), "disk").unwrap();
        let _service = UnixListener::bind(dir.path().join("service")).unwrap();
        let child = Command::new(env::current_exe().unwrap()).arg(dir.path()).status().unwrap();
        assert_eq!(fs::read(dir.path().join("private")).unwrap(), b"private");
        if child.success() {
            assert_eq!(fs::read(dir.path().join("shared/made")).unwrap(), b"made");
            ExitCode::SUCCESS
        } else {
            println!("the process in the sandbox: {child}");
            ExitCode::FAILURE
        }
    }

    fn in_sandbox(dir: &Path) -> ExitCode {
        let text = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        let given = Given {
            shared: Tree::open(&dir.join("shared"), false),
            read_only: Tree::open(&dir.join("read-only"), true),
            disk: File::options().read(true).write(true).open(dir.join("disk")).unwrap(),
            service: text("service"),
            private: text("private"),
        };
        vmm_sandbox::enter().unwrap();
        let probes: [(&str, Probe); 4] = [
            ("a_file_that_is_given_open_stays_usable", a_file_that_is_given_open_stays_usable),
            ("a_directory_is_reached_while_its_token_is_held", a_directory_is_reached_while_its_token_is_held),
            ("the_network_is_there_and_the_services_of_the_host_are_not", the_network_is_there_and_the_services_of_the_host_are_not),
            ("threads_start_and_no_process_does", threads_start_and_no_process_does),
        ];
        let mut failed = 0;
        for (name, probe) in probes {
            let done = std::panic::catch_unwind(|| probe(&given)).is_ok();
            println!("test {name} ... {}", if done { "ok" } else { "FAILED" });
            failed += u8::from(!done);
        }
        ExitCode::from(failed)
    }

    fn a_file_that_is_given_open_stays_usable(given: &Given) {
        let mut disk = &given.disk;
        let mut content = [0; 4];
        disk.read_exact(&mut content).unwrap();
        assert_eq!(&content, b"disk");
        disk.write_all(b"more").unwrap();
        assert_eq!(disk.metadata().unwrap().len(), 8);
        disk.set_len(2).unwrap();
        disk.sync_all().unwrap();
        for path in [given.private.as_str(), "/etc/hosts", "/dev/urandom"] {
            assert_eq!(File::open(path).unwrap_err().kind(), io::ErrorKind::PermissionDenied, "{path}");
        }
    }

    fn a_directory_is_reached_while_its_token_is_held(given: &Given) {
        let Given { shared, read_only, .. } = given;
        let make = OFlags::WRONLY | OFlags::CREATE;
        assert_eq!(shared.open_file("file", OFlags::RDONLY).unwrap_err(), Errno::PERM);
        assert!(FileAccess::take("no token").is_err());

        let access = [shared, read_only].map(|tree| FileAccess::take(&tree.token).unwrap());
        for tree in [shared, read_only] {
            let file = File::from(tree.open_file("file", OFlags::RDONLY).unwrap());
            assert_eq!(io::read_to_string(file).unwrap(), "shared");
            assert_eq!(tree.open_file("../private", OFlags::RDONLY).unwrap_err(), Errno::PERM);
        }
        File::from(shared.open_file("made", make).unwrap()).write_all(b"made").unwrap();
        assert_eq!(read_only.open_file("made", make).unwrap_err(), Errno::PERM);
        assert_eq!(read_only.open_file("file", OFlags::RDWR).unwrap_err(), Errno::PERM);

        drop(access);
        for tree in [shared, read_only] {
            assert_eq!(tree.open_file("file", OFlags::RDONLY).unwrap_err(), Errno::PERM);
        }
    }

    fn the_network_is_there_and_the_services_of_the_host_are_not(given: &Given) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        listener.accept().unwrap().0.write_all(b"tcp").unwrap();
        let mut said = String::new();
        stream.read_to_string(&mut said).unwrap();
        assert_eq!(said, "tcp");
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.send_to(b"udp", udp.local_addr().unwrap()).unwrap();
        assert_eq!(udp.recv(&mut [0; 8]).unwrap(), 3);

        let refused = UnixStream::connect(&given.service).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    }

    fn threads_start_and_no_process_does(_: &Given) {
        assert_eq!(thread::spawn(|| vec![1; 4096].len()).join().unwrap(), 4096);
        // Which error it is differs between hosts.
        assert!(Command::new(PROGRAM).status().is_err());
    }
}
