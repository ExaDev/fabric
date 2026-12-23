//! Pure-Rust `cpio newc` builder for bootable interactive Fabric guest initramfs bundles.
//!
//! Packs static musl `fabric-guest-init` as `/init` (plus `/usr/bin/fabric-offload` symlink),
//! `busybox` with standard shell/coreutils symlinks, optional kernel modules (`vsock.ko`,
//! `vmw_vsock_virtio_transport_common.ko`, `vmw_vsock_virtio_transport.ko`, `virtiofs.ko`),
//! and `/workspace` mount point.

use std::fs;
use std::path::Path;

use fabric_traits::{FabricError, FabricResult};

const STANDARD_BUSYBOX_APPLETS: &[&str] = &[
    "sh", "ash", "ls", "cat", "echo", "uname", "mkdir", "mount", "umount", "rm", "cp", "mv",
    "sleep", "ps", "env", "grep", "wc", "nc", "touch", "sync", "chmod", "chown", "ln", "pwd",
    "id", "head", "tail", "sed", "awk", "find", "insmod", "lsmod", "dmesg", "printf", "test",
    "true", "false", "kill", "which", "dirname", "basename", "readlink", "stat", "df", "du",
    "hostname", "whoami", "cut", "sort", "uniq", "tr", "tee", "xargs", "date", "seq", "expr",
    "ifconfig", "route", "ip", "udhcpc", "nslookup", "wget", "mountpoint",
];

struct CpioBuilder {
    buf: Vec<u8>,
    next_ino: u32,
}

impl CpioBuilder {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            next_ino: 1,
        }
    }

    fn pad4(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    fn push_entry(&mut self, name: &str, mode: u32, data: &[u8]) {
        let name_clean = name.trim_start_matches('/');
        let namesize = name_clean.len() + 1;
        let ino = self.next_ino;
        self.next_ino = self.next_ino.wrapping_add(1);
        let nlink = if (mode & 0o170000) == 0o040000 { 2 } else { 1 };
        let header = format!(
            "070701{ino:08x}{mode:08x}0000000000000000{nlink:08x}00000000{:08x}00000000000000000000000000000000{namesize:08x}00000000",
            data.len()
        );
        self.buf.extend_from_slice(header.as_bytes());
        self.buf.extend_from_slice(name_clean.as_bytes());
        self.buf.push(0);
        self.pad4();
        self.buf.extend_from_slice(data);
        self.pad4();
    }

    fn add_dir(&mut self, name: &str, mode: u32) {
        self.push_entry(name, 0o040000 | (mode & 0o7777), &[]);
    }

    fn add_file(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.push_entry(name, 0o100000 | (mode & 0o7777), data);
    }

    fn add_symlink(&mut self, name: &str, target: &str) {
        self.push_entry(name, 0o120777, target.as_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        self.push_entry("TRAILER!!!", 0, &[]);
        self.buf
    }
}

/// Build a bootable `cpio newc` initramfs byte vector for Fabric interactive microVMs.
pub fn build_guest_initrd_cpio(
    init_bin: &Path,
    busybox_bin: &Path,
    modules_dir: Option<&Path>,
) -> FabricResult<Vec<u8>> {
    build_guest_initrd_cpio_with_extras(init_bin, busybox_bin, modules_dir, &[])
}

/// Build a bootable `cpio newc` initramfs archive including optional extra files (for example
/// `("lib/fabric/libcuda.so.1", &shim_path, 0o755)`).
pub fn build_guest_initrd_cpio_with_extras(
    init_bin: &Path,
    busybox_bin: &Path,
    modules_dir: Option<&Path>,
    extra_files: &[(&str, &Path, u32)],
) -> FabricResult<Vec<u8>> {
    let init_bytes = fs::read(init_bin)
        .map_err(|e| FabricError::Transport(format!("read init {}: {e}", init_bin.display())))?;
    let busybox_bytes = fs::read(busybox_bin).map_err(|e| {
        FabricError::Transport(format!("read busybox {}: {e}", busybox_bin.display()))
    })?;

    let mut cpio = CpioBuilder::new();
    for d in [
        "bin",
        "sbin",
        "usr",
        "usr/bin",
        "usr/sbin",
        "proc",
        "sys",
        "dev",
        "dev/pts",
        "run",
        "run/fabric",
        "run/fabric/bin",
        "run/fabric/lib",
        "tmp",
        "etc",
        "root",
        "workspace",
        "lib",
        "lib/fabric",
        "lib/modules",
    ] {
        cpio.add_dir(d, if d == "tmp" { 0o1777 } else { 0o0755 });
    }

    cpio.add_file("init", 0o0755, &init_bytes);
    cpio.add_symlink("usr/bin/fabric-offload", "/init");
    cpio.add_symlink("usr/bin/fabric-ctl", "/init");
    cpio.add_symlink("usr/bin/fabric-gpu", "/init");
    cpio.add_symlink("usr/bin/fabric-pool", "/init");
    cpio.add_symlink("usr/bin/stub-exec", "/init");
    cpio.add_symlink("usr/bin/nvidia-smi", "/init");
    cpio.add_file("bin/busybox", 0o0755, &busybox_bytes);
    for applet in STANDARD_BUSYBOX_APPLETS {
        cpio.add_symlink(&format!("bin/{applet}"), "/bin/busybox");
    }
    cpio.add_file(
        "etc/passwd",
        0o0644,
        b"root:x:0:0:root:/root:/bin/sh\n",
    );
    cpio.add_file("etc/group", 0o0644, b"root:x:0:\n");
    cpio.add_file("etc/hosts", 0o0644, b"127.0.0.1 localhost\n::1 localhost\n");

    if let Some(mdir) = modules_dir {
        if mdir.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(mdir)
                .map_err(|e| FabricError::Transport(format!("read modules {}: {e}", mdir.display())))?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ko"))
                .collect();
            entries.sort();
            for p in entries {
                if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                    let bytes = fs::read(&p).map_err(|e| {
                        FabricError::Transport(format!("read module {}: {e}", p.display()))
                    })?;
                    cpio.add_file(&format!("lib/modules/{fname}"), 0o0644, &bytes);
                }
            }
        }
    }

    for &(dest, src, mode) in extra_files {
        let bytes = fs::read(src).map_err(|e| {
            FabricError::Transport(format!("read extra file {}: {e}", src.display()))
        })?;
        cpio.add_file(dest, mode, &bytes);
    }

    Ok(cpio.finish())
}
