//! Swap in the memory of the fleet: on the virtio-blk disk that the VMM gave this guest for it, or else on `/dev/nbd0` over `AF_VSOCK` port `5001` (`GuestFleetReq::SwapStream`).

use std::fs;
use std::path::Path;


pub const REMOTE_SWAP_DEVICE: &str = "/dev/nbd0";
pub const REMOTE_SWAP_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const REMOTE_SWAP_CHUNK_BYTES: usize = 64 * 1024;
pub const SWAP_STATUS_PATH: &str = "/run/fabric/swap-status.json";

/// Parse optional `fabric.swap_mb=<N>` kernel cmdline token (clamped to `[512, 131072]` MiB).
pub fn parse_cmdline_swap_bytes(cmdline: &str) -> u64 {
    for tok in cmdline.split_whitespace() {
        if let Some(val) = tok.strip_prefix("fabric.swap_mb=") {
            if let Ok(mb) = val.parse::<u64>() {
                return mb.clamp(512, 131_072).saturating_mul(1024 * 1024);
            }
        }
    }
    REMOTE_SWAP_SIZE_BYTES
}

/// The name of the disk in the directory `block` of sysfs that the VMM made for swap.
pub fn swap_disk(block: &Path) -> Option<String> {
    let disks = fs::read_dir(block).ok()?;
    disks.flatten().find_map(|disk| {
        let serial = fs::read_to_string(disk.path().join("serial")).ok()?;
        (serial.trim_end_matches(['\n', '\0']) == fabric_schema::guest_rpc::SWAP_DISK_SERIAL).then(|| disk.file_name().into_string().ok())?
    })
}

/// Split an arbitrary `[offset, offset + len)` byte range into aligned `chunk_size` slices.
pub fn split_swap_range(offset: u64, len: usize, chunk_size: usize) -> Vec<(u64, usize, usize)> {
    let cs = chunk_size.max(4096) as u64;
    let mut out = Vec::new();
    let mut cur = offset;
    let end = offset.saturating_add(len as u64);
    let mut buf_pos = 0usize;
    while cur < end {
        let within = (cur % cs) as usize;
        let rem_in_chunk = (cs - (within as u64)) as usize;
        let take = rem_in_chunk.min((end - cur) as usize);
        out.push((cur, buf_pos, take));
        cur = cur.saturating_add(take as u64);
        buf_pos += take;
    }
    out
}

#[cfg(target_os = "linux")]
mod linux_swap {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{self, Read, Seek, SeekFrom, Write};
    use std::process::Command;
    use std::time::Duration;

    use fabric_linux_ffi::nbd::{NBD_BLOCK_SIZE, NbdBackend, attach_nbd_device, build_swap_v1_header};
    use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp, HOST_FLEET_VSOCK_PORT};

    use crate::agent::{read_frame, write_frame};

    const SWAP_OP_READ: u8 = 0;
    const SWAP_OP_WRITE: u8 = 1;
    const SWAP_OP_DISCARD: u8 = 2;

    struct VsockSwapBackend {
        stream: Option<vsock::VsockStream>,
    }

    impl VsockSwapBackend {
        const fn new() -> Self {
            Self { stream: None }
        }

        fn ensure_stream(&mut self) -> io::Result<&mut vsock::VsockStream> {
            if self.stream.is_none() {
                let mut s = vsock::VsockStream::connect_with_cid_port(
                    vsock::VMADDR_CID_HOST,
                    HOST_FLEET_VSOCK_PORT,
                )?;
                write_frame(&mut s, &GuestFleetReq::SwapStream)?;
                match read_frame::<_, GuestFleetResp>(&mut s)? {
                    GuestFleetResp::StreamReady => {
                        self.stream = Some(s);
                    }
                    GuestFleetResp::Error { message } => {
                        return Err(io::Error::other(format!("SwapStream rejected: {message}")));
                    }
                    other => {
                        return Err(io::Error::other(format!("SwapStream unexpected: {other:?}")));
                    }
                }
            }
            self.stream
                .as_mut()
                .ok_or_else(|| io::Error::other("swap stream unavailable"))
        }

        fn send_hdr(
            stream: &mut vsock::VsockStream,
            op: u8,
            offset: u64,
            len: usize,
        ) -> io::Result<()> {
            let mut hdr = [0u8; 13];
            hdr[0] = op;
            hdr[1..9].copy_from_slice(&offset.to_le_bytes());
            hdr[9..13].copy_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes());
            stream.write_all(&hdr)
        }

        fn recv_hdr(stream: &mut vsock::VsockStream) -> io::Result<(u8, usize)> {
            let mut rhdr = [0u8; 5];
            stream.read_exact(&mut rhdr)?;
            let status = rhdr[0];
            let rlen = u32::from_le_bytes([rhdr[1], rhdr[2], rhdr[3], rhdr[4]]) as usize;
            Ok((status, rlen))
        }

        fn read_once(&mut self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
            let s = self.ensure_stream()?;
            Self::send_hdr(s, SWAP_OP_READ, offset, len)?;
            s.flush()?;
            let (status, rlen) = Self::recv_hdr(s)?;
            if status != 0 {
                return Err(io::Error::other("SwapStream read error"));
            }
            let mut out = vec![0u8; rlen];
            if rlen > 0 {
                s.read_exact(&mut out)?;
            }
            Ok(out)
        }

        fn write_once(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            let s = self.ensure_stream()?;
            Self::send_hdr(s, SWAP_OP_WRITE, offset, data.len())?;
            s.write_all(data)?;
            s.flush()?;
            let (status, _rlen) = Self::recv_hdr(s)?;
            if status != 0 {
                return Err(io::Error::other("SwapStream write error"));
            }
            Ok(())
        }

        fn trim_once(&mut self, offset: u64, len: usize) -> io::Result<()> {
            let s = self.ensure_stream()?;
            Self::send_hdr(s, SWAP_OP_DISCARD, offset, len)?;
            s.flush()?;
            let (status, _rlen) = Self::recv_hdr(s)?;
            if status != 0 {
                return Err(io::Error::other("SwapStream discard error"));
            }
            Ok(())
        }
    }

    impl NbdBackend for VsockSwapBackend {
        fn read(&mut self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
            match self.read_once(offset, len) {
                Ok(v) => Ok(v),
                Err(_) => {
                    self.stream = None;
                    self.read_once(offset, len)
                }
            }
        }

        fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            match self.write_once(offset, data) {
                Ok(()) => Ok(()),
                Err(_) => {
                    self.stream = None;
                    self.write_once(offset, data)
                }
            }
        }

        fn trim(&mut self, offset: u64, len: usize) -> io::Result<()> {
            match self.trim_once(offset, len) {
                Ok(()) => Ok(()),
                Err(_) => {
                    self.stream = None;
                    self.trim_once(offset, len)
                }
            }
        }
    }

    fn write_status(device: &str, active: bool, size_bytes: u64, detail: &str) {
        let json = serde_json::json!({
            "device": device,
            "active": active,
            "size_bytes": size_bytes,
            "detail": detail,
        });
        let _ = fs::create_dir_all("/run/fabric");
        let _ = fs::write(SWAP_STATUS_PATH, format!("{json}\n"));
    }

    /// Load `nbd.ko` and attach `/dev/nbd0` over `AF_VSOCK`.
    fn attach_nbd(size_bytes: u64) -> Result<(), String> {
        let ko = if Path::new("/run/fabric/lib/nbd.ko").is_file() {
            "/run/fabric/lib/nbd.ko"
        } else {
            "/lib/modules/nbd.ko"
        };
        if Path::new(ko).is_file() && !Path::new(REMOTE_SWAP_DEVICE).exists() {
            let _ = Command::new("/bin/busybox")
                .args(["insmod", ko, "nbds_max=4"])
                .status();
        }
        for _ in 0..40 {
            if Path::new(REMOTE_SWAP_DEVICE).exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !Path::new(REMOTE_SWAP_DEVICE).exists() {
            return Err("nbd device missing".into());
        }
        attach_nbd_device(REMOTE_SWAP_DEVICE, size_bytes, NBD_BLOCK_SIZE, VsockSwapBackend::new())
            .map_err(|e| format!("attach_nbd_device failed: {e}"))?;
        Ok(())
    }

    /// Write a Linux swap v1 header to `device`, which works with or without mkswap, and swap on it.
    fn swap_on(device: &str, size_bytes: u64, discard_pages: bool) -> Result<(), String> {
        let header = build_swap_v1_header(size_bytes, 4096);
        let mut dev = OpenOptions::new()
            .write(true)
            .open(device)
            .map_err(|e| format!("open {device} for swap header failed: {e}"))?;
        dev.seek(SeekFrom::Start(0))
            .and_then(|_| dev.write_all(&header))
            .and_then(|()| dev.sync_all())
            .map_err(|e| format!("write swap header failed: {e}"))?;
        drop(dev);
        fabric_linux_ffi::nbd::swapon_device(device, discard_pages).map_err(|e| format!("swapon failed: {e}"))
    }

    pub fn spawn_remote_swap() {
        std::thread::spawn(|| {
            let size_bytes = fs::read_to_string("/proc/cmdline")
                .map(|s| parse_cmdline_swap_bytes(&s))
                .unwrap_or(REMOTE_SWAP_SIZE_BYTES);
            let disk = swap_disk(Path::new("/sys/block")).map(|name| format!("/dev/{name}"));
            let (device, ready) = match &disk {
                Some(disk) => (disk.as_str(), swap_on(disk, size_bytes, true)),
                None => {
                    std::thread::sleep(Duration::from_millis(300));
                    let attached = attach_nbd(size_bytes);
                    (REMOTE_SWAP_DEVICE, attached.and_then(|()| swap_on(REMOTE_SWAP_DEVICE, size_bytes, false)))
                }
            };
            match ready {
                Ok(()) => {
                    write_status(device, true, size_bytes, "remote-swap-active");
                    println!("FABRIC_SEAM_SWAP_READY device={device} size_bytes={size_bytes}");
                    let _ = io::stdout().flush();
                }
                Err(e) => write_status(device, false, 0, &e),
            }
        });
    }
}

/// Start to set up swap in the memory of the fleet on Linux guests, without waiting for it.
pub fn spawn_remote_swap() {
    #[cfg(target_os = "linux")]
    linux_swap::spawn_remote_swap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_swap_range_chunks_cleanly() {
        let parts = split_swap_range(4096, 100_000, 65_536);
        assert_eq!(parts, vec![(4096, 0, 61_440), (65_536, 61_440, 38_560)]);
        assert_eq!(parse_cmdline_swap_bytes("quiet fabric.swap_mb=16384"), 16_384 * 1024 * 1024);
        assert_eq!(parse_cmdline_swap_bytes("quiet fabric.swap_mb=64"), 512 * 1024 * 1024);
        assert_eq!(parse_cmdline_swap_bytes("quiet"), REMOTE_SWAP_SIZE_BYTES);
    }

    #[test]
    fn the_disk_for_swap_is_known_by_its_serial_number() {
        let block = tempfile::tempdir().unwrap();
        for (name, serial) in [("vda", Some("rootfs\n")), ("loop0", None)] {
            fs::create_dir(block.path().join(name)).unwrap();
            if let Some(serial) = serial {
                fs::write(block.path().join(name).join("serial"), serial).unwrap();
            }
        }
        assert_eq!(swap_disk(block.path()), None);
        fs::create_dir(block.path().join("vdb")).unwrap();
        fs::write(block.path().join("vdb/serial"), format!("{}\n", fabric_schema::guest_rpc::SWAP_DISK_SERIAL)).unwrap();
        assert_eq!(swap_disk(block.path()).as_deref(), Some("vdb"));
    }
}
