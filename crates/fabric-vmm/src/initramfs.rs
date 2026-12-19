#![forbid(unsafe_code)]
//! Pure-Rust SVR4 `newc` (`070701`) CPIO initramfs builder for booting real Linux
//! microVMs (`CloudHypervisorDriver` & `AppleVirtualizationDriver`) with `fabric-guest-init` as `/init`.

use std::io;

const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";

#[derive(Debug, Clone)]
struct CpioEntry {
    name: String,
    mode: u32,
    data: Vec<u8>,
}

/// Deterministic `newc` CPIO archive builder (pure Rust, zero external `cpio` binary needed).
#[derive(Debug, Default)]
pub struct CpioBuilder {
    entries: Vec<CpioEntry>,
    next_ino: u32,
}

impl CpioBuilder {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_ino: 1,
        }
    }

    pub fn add_dir(&mut self, name: &str, perms: u32) -> &mut Self {
        self.entries.push(CpioEntry {
            name: trim_leading_slashes(name),
            mode: 0o040_000 | (perms & 0o7777),
            data: Vec::new(),
        });
        self
    }

    pub fn add_file(&mut self, name: &str, perms: u32, data: Vec<u8>) -> &mut Self {
        self.entries.push(CpioEntry {
            name: trim_leading_slashes(name),
            mode: 0o100_000 | (perms & 0o7777),
            data,
        });
        self
    }

    pub fn add_symlink(&mut self, name: &str, target: &str) -> &mut Self {
        self.entries.push(CpioEntry {
            name: trim_leading_slashes(name),
            mode: 0o120_777,
            data: target.as_bytes().to_vec(),
        });
        self
    }

    pub fn finish(&mut self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        for entry in &self.entries {
            self.next_ino = self.next_ino.saturating_add(1);
            let nlink = if (entry.mode & 0o170_000) == 0o040_000 { 2 } else { 1 };
            write_record(&mut out, self.next_ino, entry.mode, nlink, &entry.name, &entry.data)?;
        }
        write_record(&mut out, 0, 0, 1, "TRAILER!!!", &[])?;
        pad4(&mut out);
        Ok(out)
    }
}

fn trim_leading_slashes(s: &str) -> String {
    let trimmed = s.trim_start_matches('/');
    if trimmed.is_empty() {
        ".".to_string()
    } else {
        trimmed.to_string()
    }
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn write_record(
    out: &mut Vec<u8>,
    ino: u32,
    mode: u32,
    nlink: u32,
    name: &str,
    data: &[u8],
) -> io::Result<()> {
    let name_bytes = name.as_bytes();
    let namesize = u32::try_from(name_bytes.len() + 1)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name too long"))?;
    let filesize = u32::try_from(data.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file too large for newc"))?;

    let header = format!(
        "{}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        std::str::from_utf8(CPIO_NEWC_MAGIC).unwrap_or("070701"),
        ino,
        mode,
        0u32, // uid
        0u32, // gid
        nlink,
        0u32, // mtime
        filesize,
        0u32, // devmajor
        0u32, // devminor
        0u32, // rdevmajor
        0u32, // rdevminor
        namesize,
        0u32, // check
    );
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name_bytes);
    out.push(0);
    pad4(out);
    out.extend_from_slice(data);
    pad4(out);
    Ok(())
}

/// Build a bootable initramfs archive placing `init_binary` at `/init` with minimal root dirs.
pub fn build_guest_initramfs(init_binary: &[u8]) -> io::Result<Vec<u8>> {
    let mut builder = CpioBuilder::new();
    for dir in ["dev", "proc", "sys", "run", "run/fabric", "tmp"] {
        builder.add_dir(dir, 0o755);
    }
    builder.add_file("init", 0o755, init_binary.to_vec());
    builder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newc_cpio_contains_header_init_and_trailer_aligned() {
        let img = build_guest_initramfs(b"#!/bin/sh\necho ok\n").unwrap();
        assert!(img.starts_with(b"070701"));
        assert_eq!(img.len() % 4, 0);
        assert!(img.windows(b"init\0".len()).any(|w| w == b"init\0"));
        assert!(img.windows(b"TRAILER!!!\0".len()).any(|w| w == b"TRAILER!!!\0"));
    }
}
