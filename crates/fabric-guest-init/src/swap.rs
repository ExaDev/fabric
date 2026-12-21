//! Layer 2 remote-RAM overflow swap backed by `/dev/nbd0` over `AF_VSOCK` port `5001`
//! (`GuestFleetReq::SwapWrite`, `SwapRead`, `SwapDiscard`).

pub const REMOTE_SWAP_DEVICE: &str = "/dev/nbd0";
pub const REMOTE_SWAP_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const REMOTE_SWAP_CHUNK_BYTES: usize = 64 * 1024;
pub const SWAP_STATUS_PATH: &str = "/run/fabric/swap-status.json";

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
    use std::io::{self, Seek, SeekFrom, Write};
    use std::path::Path;
    use std::process::Command;
    use std::time::Duration;

    use fabric_linux_ffi::nbd::{NBD_BLOCK_SIZE, NbdBackend, attach_nbd_device, build_swap_v1_header};
    use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};

    use crate::seams::send_fleet_rpc;

    struct VsockSwapBackend;

    impl NbdBackend for VsockSwapBackend {
        fn read(&mut self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
            let mut out = vec![0u8; len];
            for (chunk_off, buf_pos, take) in split_swap_range(offset, len, REMOTE_SWAP_CHUNK_BYTES) {
                let req = GuestFleetReq::SwapRead {
                    offset: chunk_off,
                    len: u32::try_from(take).unwrap_or(u32::MAX),
                };
                match send_fleet_rpc(&req, None)? {
                    GuestFleetResp::SwapData(data) => {
                        let copy_len = data.len().min(take);
                        out[buf_pos..buf_pos + copy_len].copy_from_slice(&data[..copy_len]);
                    }
                    GuestFleetResp::Error { message } => {
                        return Err(io::Error::other(format!("SwapRead: {message}")));
                    }
                    other => {
                        return Err(io::Error::other(format!("SwapRead unexpected: {other:?}")));
                    }
                }
            }
            Ok(out)
        }

        fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            for (chunk_off, buf_pos, take) in
                split_swap_range(offset, data.len(), REMOTE_SWAP_CHUNK_BYTES)
            {
                let req = GuestFleetReq::SwapWrite {
                    offset: chunk_off,
                    data: data[buf_pos..buf_pos + take].to_vec(),
                };
                match send_fleet_rpc(&req, None)? {
                    GuestFleetResp::SwapAck => {}
                    GuestFleetResp::Error { message } => {
                        return Err(io::Error::other(format!("SwapWrite: {message}")));
                    }
                    other => {
                        return Err(io::Error::other(format!("SwapWrite unexpected: {other:?}")));
                    }
                }
            }
            Ok(())
        }

        fn trim(&mut self, offset: u64, len: usize) -> io::Result<()> {
            let req = GuestFleetReq::SwapDiscard {
                offset,
                len: u32::try_from(len).unwrap_or(u32::MAX),
            };
            match send_fleet_rpc(&req, None)? {
                GuestFleetResp::SwapAck => Ok(()),
                GuestFleetResp::Error { message } => {
                    Err(io::Error::other(format!("SwapDiscard: {message}")))
                }
                other => Err(io::Error::other(format!("SwapDiscard unexpected: {other:?}"))),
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
            if let Err(e) = attach_nbd_device(
                REMOTE_SWAP_DEVICE,
                REMOTE_SWAP_SIZE_BYTES,
                NBD_BLOCK_SIZE,
                VsockSwapBackend,
            ) {
                write_status(false, 0, &format!("attach_nbd_device failed: {e}"));
                return;
            }
            // Write Linux swap v1 header directly in pure Rust (works with or without mkswap).
            let hdr = build_swap_v1_header(REMOTE_SWAP_SIZE_BYTES, 4096);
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
                write_status(true, REMOTE_SWAP_SIZE_BYTES, "remote-nbd-swap-active");
                println!(
                    "FABRIC_SEAM_SWAP_READY device={REMOTE_SWAP_DEVICE} size_bytes={REMOTE_SWAP_SIZE_BYTES}"
                );
                let _ = io::stdout().flush();
            } else {
                write_status(false, REMOTE_SWAP_SIZE_BYTES, "swapon failed");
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
    }
}
