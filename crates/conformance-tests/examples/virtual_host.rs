//! Runs a program on a Linux host of its own with KVM, which is a virtual machine of QEMU, for what the host of a job lacks.
//!
//! On ARM64 it is the KVM, because no hosted runner lets a job boot ARM64 guests, so QEMU emulates the processors. What the program counts is what it counts on a real host, and what it times is not. On x86_64 it is an IOMMU with a spare PCI device, an NVMe disk of 16 MiB. `FABRIC_TEST_VFIO_DEVICE` names the address that it is to have on the first bus, and it is bound to `vfio-pci` when the program starts.
//!
//! The arguments are the kernel of the host, the program and its arguments, so that `cargo test` takes it with a kernel as the runner of its target. It ends with success only if the program does.
//!
//! The host has nothing but the program with its libraries, busybox, the files that a variable of this environment names whose name starts with `FABRIC_TEST_`, and those in `EXTRA_FILES`, which has the form of a `PATH`. They are at the same paths there. It needs `qemu-system-aarch64` or `qemu-system-x86_64`, `ldd` and `timeout`, and a static busybox in `FABRIC_TEST_BUSYBOX`.

#[cfg(not(unix))]
fn main() {
    panic!("only a Unix system has the libraries of the program");
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    let mut arguments = std::env::args().skip(1);
    let (Some(kernel), Some(program)) = (arguments.next(), arguments.next()) else {
        panic!("usage: virtual_host KERNEL PROGRAM [ARGUMENT...]");
    };
    let has_passed = host::run(&kernel, &program, arguments).unwrap();
    if has_passed {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

#[cfg(unix)]
mod host {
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
    const ENDED: &str = "the program ended with ";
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
. /environment.sh
if [ -n "$FABRIC_TEST_VFIO_DEVICE" ]; then
    device=/sys/bus/pci/devices/$FABRIC_TEST_VFIO_DEVICE
    echo vfio-pci > $device/driver_override
    if [ -e $device/driver ]; then echo $FABRIC_TEST_VFIO_DEVICE > $device/driver/unbind; fi
    echo $FABRIC_TEST_VFIO_DEVICE > /sys/bus/pci/drivers_probe
    busybox ls -l $device/driver $device/iommu_group
fi
busybox sh /run.sh
echo "the program ended with $?"
busybox poweroff -f
"#;

    /// The virtualisation extensions of the processor are what gives the host its KVM.
    #[cfg(not(target_arch = "x86_64"))]
    const MACHINE: [&str; 7] = [
        "qemu-system-aarch64",
        "-machine",
        "virt,virtualization=on,gic-version=3",
        "-cpu",
        "neoverse-n1",
        "-accel",
        "tcg,thread=multi",
    ];
    #[cfg(target_arch = "x86_64")]
    const MACHINE: [&str; 7] = [
        "qemu-system-x86_64",
        "-machine",
        "q35",
        "-cpu",
        "host",
        "-accel",
        "kvm",
    ];
    #[cfg(not(target_arch = "x86_64"))]
    const CONSOLE: &str = "console=ttyAMA0";
    /// This IOMMU does not remap interrupts. That protects a host from its guests, and these are of a test.
    #[cfg(target_arch = "x86_64")]
    const CONSOLE: &str = "console=ttyS0 vfio_iommu_type1.allow_unsafe_interrupts=1 iommufd.allow_unsafe_interrupts=1";

    /// An NVMe disk behind an IOMMU, whose file goes with this.
    struct SpareDisk {
        file: PathBuf,
        arguments: [String; 6],
    }

    impl SpareDisk {
        /// The disk is at `address`, such as `0000:00:10.0`.
        fn new(address: &str) -> io::Result<Self> {
            let slot = address
                .strip_prefix("0000:00:")
                .ok_or_else(|| io::Error::other(format!("{address} is not on the first bus")))?;
            let file = std::env::temp_dir().join(format!("spare-disk-{}", std::process::id()));
            let mut content = b"untouched\n".to_vec();
            content.resize(16 << 20, 0);
            fs::write(&file, content)?;
            // The default of this machine is 39 bits, and a guest has its devices at the end of what the processor can address.
            let arguments = [
                "-device".into(),
                "virtio-iommu-pci,aw-bits=64".into(),
                "-drive".into(),
                format!("file={},format=raw,if=none,id=spare", file.display()),
                "-device".into(),
                format!("nvme,drive=spare,serial=spare,addr={slot}"),
            ];
            Ok(Self { file, arguments })
        }
    }

    impl Drop for SpareDisk {
        fn drop(&mut self) {
            drop(fs::remove_file(&self.file));
        }
    }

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
        let mut environment = String::new();
        for (name, value) in std::env::vars().filter(|(name, _)| name.starts_with("FABRIC_TEST_")) {
            if Path::new(&value).is_file() {
                files.take(Path::new(&value))?;
            }
            environment.push_str(&format!("export {name}={}\n", quoted(&value)));
            if name == "FABRIC_TEST_BUSYBOX" {
                files
                    .0
                    .insert("/bin/busybox".into(), (0o755, fs::read(value)?));
            }
        }
        // An empty list would be one empty path.
        if let Some(extra) = std::env::var_os("EXTRA_FILES") {
            for file in std::env::split_paths(&extra) {
                files.take(&file)?;
            }
        }
        // The directory that Cargo runs a test in is not there.
        let program = fs::canonicalize(program)?;
        files.take(&program)?;
        let words: Vec<String> = [program.to_string_lossy().into_owned()]
            .into_iter()
            .chain(arguments)
            .map(|word| quoted(&word))
            .collect();
        files
            .0
            .insert("/environment.sh".into(), (0o644, environment.into_bytes()));
        files
            .0
            .insert("/run.sh".into(), (0o644, words.join(" ").into_bytes()));
        files.0.insert("/init".into(), (0o755, INIT.into()));

        let initrd = std::env::temp_dir().join(format!("virtual-host-{}.cpio", std::process::id()));
        fs::write(&initrd, files.archive()?)?;
        let ended = start(kernel, &initrd);
        fs::remove_file(&initrd)?;
        ended
    }

    fn start(kernel: &str, initrd: &Path) -> io::Result<bool> {
        let processors = std::thread::available_parallelism()?.to_string();
        let device = std::env::var("FABRIC_TEST_VFIO_DEVICE").ok();
        let disk = device.map(|device| SpareDisk::new(&device)).transpose()?;
        let mut host = Command::new("timeout")
            .arg(LIMIT)
            .args(MACHINE)
            .args(["-smp", &processors, "-m", MEMORY_MIB])
            .args(["-display", "none", "-no-reboot", "-nic", "none"])
            .args(["-serial", "stdio", "-monitor", "none"])
            .args(disk.iter().flat_map(|disk| &disk.arguments))
            .args(["-append", &format!("{CONSOLE} panic=-1 rdinit=/init loglevel=4")])
            .args(["-kernel", kernel, "-initrd"])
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
            if let Some(code) = String::from_utf8_lossy(&line).strip_prefix(ENDED) {
                has_passed = code.trim_end() == "0";
                break;
            }
            line.clear();
        }
        // Nothing on the host is of use now, and one whose guests still run can fail to turn itself off. `timeout` passes the signal on.
        Command::new("kill").arg(host.id().to_string()).status()?;
        host.wait()?;
        Ok(has_passed)
    }
}
