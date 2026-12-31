//! Runs a program on an ARM64 Linux host that has KVM, which QEMU emulates, because no hosted runner lets a job boot ARM64 guests. What the program counts is what it counts on a real host, and what it times is not.
//!
//! The arguments are the kernel of the host, the program and its arguments, so that `cargo test` takes it with a kernel as the runner of its target. It ends with success only if the program does.
//!
//! The host has nothing but the program with its libraries, busybox, the files that a variable of this environment names whose name starts with `FABRIC_TEST_`, and those in `EXTRA_FILES`, which has the form of a `PATH`. They are at the same paths there. It needs `qemu-system-aarch64`, `ldd` and `timeout`, and a static busybox in `FABRIC_TEST_BUSYBOX`.

#[cfg(not(unix))]
fn main() {
    panic!("only a Unix system has the libraries of the program");
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    let mut arguments = std::env::args().skip(1);
    let (Some(kernel), Some(program)) = (arguments.next(), arguments.next()) else {
        panic!("usage: arm64_host KERNEL PROGRAM [ARGUMENT...]");
    };
    let has_passed = emulated::run(&kernel, &program, arguments).unwrap();
    if has_passed {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

#[cfg(unix)]
mod emulated {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use fabric_vmm::initramfs::CpioBuilder;

    /// How long the host may take, in seconds.
    const LIMIT: &str = "1500";
    /// Two daemons, their microVMs and what they write, all of which is in memory.
    const MEMORY_MIB: &str = "8192";
    const PASSED: &str = "the program ended with 0";
    /// The commands of busybox that programs look for.
    const APPLETS: [&str; 6] = ["ip", "mkdir", "mount", "sh", "sleep", "umount"];
    const DIRECTORIES: [&str; 9] = [
        "bin", "dev", "etc", "proc", "root", "run", "sys", "tmp", "usr",
    ];

    const INIT: &str = r#"#!/bin/busybox sh
export PATH=/bin:/usr/bin:/usr/sbin HOME=/root
busybox mount -t proc proc /proc
busybox mount -t sysfs sys /sys
busybox mount -t devtmpfs dev /dev
busybox mkdir -p /dev/pts /dev/shm
busybox mount -t devpts pts /dev/pts
busybox mount -t tmpfs tmp /tmp
busybox mount -t tmpfs run /run
busybox mount -t cgroup2 cgroup /sys/fs/cgroup
busybox ip link set lo up
busybox ls -l /dev/kvm /dev/userfaultfd
busybox sh /run.sh
echo "the program ended with $?"
busybox poweroff -f
"#;

    /// The files of the host by their paths, with their modes.
    #[derive(Default)]
    struct Files(BTreeMap<PathBuf, (u32, Vec<u8>)>);

    impl Files {
        /// Take the file at `path`, and the libraries that it is linked to if it is a program.
        fn take(&mut self, path: &Path) -> io::Result<()> {
            let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
            let mode = fs::metadata(path).map_err(named)?.permissions().mode();
            self.0
                .insert(path.to_owned(), (mode, fs::read(path).map_err(named)?));
            // It fails for a file that has none, and its output has no path then.
            let linked = Command::new("ldd").arg(path).output()?;
            for library in String::from_utf8_lossy(&linked.stdout)
                .split_whitespace()
                .filter(|word| word.starts_with('/'))
            {
                let library = Path::new(library.trim_end_matches(':'));
                if !self.0.contains_key(library) {
                    self.0
                        .insert(library.to_owned(), (0o755, fs::read(library)?));
                }
            }
            Ok(())
        }

        fn archive(self) -> io::Result<Vec<u8>> {
            let mut archive = CpioBuilder::new();
            let mut directories: Vec<PathBuf> = DIRECTORIES
                .iter()
                .map(|name| Path::new("/").join(name))
                .collect();
            for path in self.0.keys() {
                directories.extend(
                    path.ancestors()
                        .skip(1)
                        .filter(|above| above.parent().is_some())
                        .map(Path::to_owned),
                );
            }
            // Each comes after the one that it is in.
            directories.sort();
            directories.dedup();
            for directory in directories {
                archive.add_dir(&directory.to_string_lossy(), 0o755);
            }
            for (path, (mode, content)) in self.0 {
                archive.add_file(&path.to_string_lossy(), mode, content);
            }
            for applet in APPLETS {
                archive.add_symlink(&format!("/bin/{applet}"), "busybox");
            }
            archive.finish()
        }
    }

    /// `word` as one word of a shell.
    fn quoted(word: &str) -> String {
        format!("'{}'", word.replace('\'', r"'\''"))
    }

    /// Whether the program ends with success.
    pub fn run(
        kernel: &str,
        program: &str,
        arguments: impl Iterator<Item = String>,
    ) -> io::Result<bool> {
        let mut files = Files::default();
        let mut script = String::new();
        for (name, value) in std::env::vars().filter(|(name, _)| name.starts_with("FABRIC_TEST_")) {
            if Path::new(&value).is_file() {
                files.take(Path::new(&value))?;
            }
            script.push_str(&format!("export {name}={}\n", quoted(&value)));
            if name == "FABRIC_TEST_BUSYBOX" {
                files
                    .0
                    .insert("/bin/busybox".into(), (0o755, fs::read(value)?));
            }
        }
        for file in std::env::split_paths(&std::env::var_os("EXTRA_FILES").unwrap_or_default()) {
            files.take(&file)?;
        }
        // The directory that Cargo runs a test in is not there.
        let program = fs::canonicalize(program)?;
        files.take(&program)?;
        let words: Vec<String> = [program.to_string_lossy().into_owned()]
            .into_iter()
            .chain(arguments)
            .map(|word| quoted(&word))
            .collect();
        script.push_str(&words.join(" "));
        script.push('\n');
        files
            .0
            .insert("/run.sh".into(), (0o644, script.into_bytes()));
        files.0.insert("/init".into(), (0o755, INIT.into()));

        let initrd = std::env::temp_dir().join(format!("arm64-host-{}.cpio", std::process::id()));
        fs::write(&initrd, files.archive()?)?;
        let ended = emulate(kernel, &initrd);
        fs::remove_file(&initrd)?;
        ended
    }

    fn emulate(kernel: &str, initrd: &Path) -> io::Result<bool> {
        let processors = std::thread::available_parallelism()?.to_string();
        let mut host = Command::new("timeout")
            // The virtualisation extensions of the processor are what gives the host its KVM.
            .args([
                LIMIT,
                "qemu-system-aarch64",
                "-machine",
                "virt,virtualization=on,gic-version=3",
            ])
            .args([
                "-cpu",
                "neoverse-n1",
                "-accel",
                "tcg,thread=multi",
                "-smp",
                &processors,
                "-m",
                MEMORY_MIB,
            ])
            .args([
                "-display",
                "none",
                "-no-reboot",
                "-nic",
                "none",
                "-serial",
                "stdio",
                "-monitor",
                "none",
            ])
            .args([
                "-append",
                "console=ttyAMA0 panic=-1 rdinit=/init loglevel=4",
                "-kernel",
                kernel,
                "-initrd",
            ])
            .arg(initrd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let console = host
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("the console of the host is not a pipe"))?;
        let mut has_passed = false;
        let mut line = Vec::new();
        let mut console = BufReader::new(console);
        while console.read_until(b'\n', &mut line)? > 0 {
            io::stdout().write_all(&line)?;
            has_passed |= String::from_utf8_lossy(&line).trim_end() == PASSED;
            line.clear();
        }
        let ended = host.wait()?;
        Ok(has_passed && ended.success())
    }
}
