//! Layer 2 remote-RAM overflow swap backed by `/dev/nbd0` over `AF_VSOCK` port `5001`
//! (`GuestFleetReq::SwapWrite`, `SwapRead`, `SwapDiscard`).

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
    use std::fs::{self, OpenOptions};
    use std::io::{self, Read, Seek, SeekFrom, Write};
    use std::path::Path;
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

    fn write_status(active: bool, size_bytes: u64, detail: &str) {
        let json = serde_json::json!({
            "device": REMOTE_SWAP_DEVICE,
            "active": active,
            "size_bytes": size_bytes,
            "detail": detail,
        });
        let _ = fs::create_dir_all("/run/fabric");
        let _ = fs::write(SWAP_STATUS_PATH, format!("{json}\n"));
    }

    /// Load `nbd.ko`, attach `/dev/nbd0` (`2 GiB`) over `AF_VSOCK`, write swap header, and `swapon`.
    pub fn spawn_remote_nbd_swap() {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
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
                write_status(false, 0, "nbd device missing");
                return;
            }
            let swap_size_bytes = fs::read_to_string("/proc/cmdline")
                .map(|s| parse_cmdline_swap_bytes(&s))
                .unwrap_or(REMOTE_SWAP_SIZE_BYTES);
            if let Err(e) = attach_nbd_device(
                REMOTE_SWAP_DEVICE,
                swap_size_bytes,
                NBD_BLOCK_SIZE,
                VsockSwapBackend::new(),
            ) {
                write_status(false, 0, &format!("attach_nbd_device failed: {e}"));
                return;
            }
            // Write Linux swap v1 header directly in pure Rust (works with or without mkswap).
            let hdr = build_swap_v1_header(swap_size_bytes, 4096);
            match OpenOptions::new().write(true).open(REMOTE_SWAP_DEVICE) {
                Ok(mut dev) => {
                    if let Err(e) = dev
                        .seek(SeekFrom::Start(0))
                        .and_then(|_| dev.write_all(&hdr))
                        .and_then(|_| dev.flush())
                    {
                        write_status(false, 0, &format!("write swap header failed: {e}"));
                        return;
                    }
                }
                Err(e) => {
                    write_status(false, 0, &format!("open nbd0 for swap header failed: {e}"));
                    return;
                }
            }
            let swapon_ok = fabric_linux_ffi::nbd::swapon_device(REMOTE_SWAP_DEVICE).is_ok()
                || Command::new("/sbin/swapon")
                    .args(["-p", "10", REMOTE_SWAP_DEVICE])
                    .status()
                    .or_else(|_| Command::new("/usr/sbin/swapon").args([REMOTE_SWAP_DEVICE]).status())
                    .or_else(|_| Command::new("/bin/busybox").args(["swapon", REMOTE_SWAP_DEVICE]).status())
                    .is_ok_and(|st| st.success());
            if swapon_ok {
                write_status(true, swap_size_bytes, "remote-nbd-swap-active");
                println!(
                    "FABRIC_SEAM_SWAP_READY device={REMOTE_SWAP_DEVICE} size_bytes={swap_size_bytes}"
                );
                let _ = io::stdout().flush();
            } else {
                write_status(false, swap_size_bytes, "swapon failed");
            }
        });
    }
}

/// Start the remote-RAM-backed `/dev/nbd0` overflow swap setup asynchronously on Linux guests.
pub fn spawn_remote_nbd_swap() {
    #[cfg(target_os = "linux")]
    linux_swap::spawn_remote_nbd_swap();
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
}
