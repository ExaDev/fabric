//! Pure-Rust Linux Network Block Device (`/dev/nbdX`) ioctl wrapper and userspace request server.

use std::io;

pub const NBD_BLOCK_SIZE: u32 = 4096;
pub const NBD_REQUEST_MAGIC: u32 = 0x2560_9513;
pub const NBD_REPLY_MAGIC: u32 = 0x6744_6698;

pub const NBD_CMD_READ: u32 = 0;
pub const NBD_CMD_WRITE: u32 = 1;
pub const NBD_CMD_DISC: u32 = 2;
pub const NBD_CMD_FLUSH: u32 = 3;
pub const NBD_CMD_TRIM: u32 = 4;

/// Backing storage implementation serving NBD block requests over `AF_VSOCK` or memory.
pub trait NbdBackend: Send + 'static {
    fn read(&mut self, offset: u64, len: usize) -> io::Result<Vec<u8>>;
    fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
    fn trim(&mut self, offset: u64, len: usize) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Build a valid 4096-byte Linux swap v1 header for a device of `total_bytes`.
pub fn build_swap_v1_header(total_bytes: u64, page_size: usize) -> Vec<u8> {
    let ps = if page_size >= 4096 { page_size } else { 4096 };
    let mut hdr = vec![0u8; ps];
    let total_pages = total_bytes / (ps as u64);
    let last_page = u32::try_from(total_pages.saturating_sub(1)).unwrap_or(u32::MAX);
    // Offset 1024: union swap_header.info
    hdr[1024..1028].copy_from_slice(&1u32.to_ne_bytes()); // version = 1
    hdr[1028..1032].copy_from_slice(&last_page.to_ne_bytes()); // last_page
    hdr[1032..1036].copy_from_slice(&0u32.to_ne_bytes()); // nr_badpages
    // Deterministic UUID (offset 1036..1052)
    let uuid: [u8; 16] = [
        0xfa, 0xb1, 0x0c, 0x00, 0x00, 0x00, 0x40, 0x00,
        0x80, 0x00, 0x57, 0x41, 0x50, 0x30, 0x30, 0x31,
    ];
    hdr[1036..1052].copy_from_slice(&uuid);
    // Label "fabric-swap" at offset 1052..1068
    hdr[1052..1063].copy_from_slice(b"fabric-swap");
    // Signature "SWAPSPACE2" at end of page
    hdr[ps - 10..ps].copy_from_slice(b"SWAPSPACE2");
    hdr
}

/// Parse a 28-byte big-endian NBD request header `(cmd_type, handle, offset, len)`.
pub fn parse_nbd_request(hdr: &[u8; 28]) -> io::Result<(u32, u64, u64, u32)> {
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != NBD_REQUEST_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad NBD request magic: 0x{magic:08x}"),
        ));
    }
    let cmd_type = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) & 0xffff;
    let handle = u64::from_be_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ]);
    let offset = u64::from_be_bytes([
        hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ]);
    let len = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    Ok((cmd_type, handle, offset, len))
}

/// Encode a 16-byte big-endian NBD reply header.
pub fn encode_nbd_reply(error: u32, handle: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&NBD_REPLY_MAGIC.to_be_bytes());
    out[4..8].copy_from_slice(&error.to_be_bytes());
    out[8..16].copy_from_slice(&handle.to_be_bytes());
    out
}

/// Handle to a running kernel `/dev/nbdX` attachment backed by a userspace server thread.
pub struct NbdAttachment {
    pub dev_path: String,
    pub size_bytes: u64,
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    const NBD_SET_SOCK: libc::Ioctl = 0xab00;
    const NBD_SET_BLKSIZE: libc::Ioctl = 0xab01;
    const NBD_DO_IT: libc::Ioctl = 0xab03;
    const NBD_CLEAR_SOCK: libc::Ioctl = 0xab04;
    const NBD_CLEAR_QUE: libc::Ioctl = 0xab05;
    const NBD_SET_SIZE_BLOCKS: libc::Ioctl = 0xab07;
    const NBD_SET_FLAGS: libc::Ioctl = 0xab0a;

    const NBD_FLAG_HAS_FLAGS: libc::c_ulong = 1 << 0;
    const NBD_FLAG_SEND_FLUSH: libc::c_ulong = 1 << 2;
    const NBD_FLAG_SEND_TRIM: libc::c_ulong = 1 << 5;

    pub fn attach<B: NbdBackend>(
        dev_path: &str,
        size_bytes: u64,
        blksize: u32,
        mut backend: B,
    ) -> io::Result<NbdAttachment> {
        let bs = blksize.max(512);
        let blocks = size_bytes / u64::from(bs);
        if blocks == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NBD size must cover at least one block",
            ));
        }

        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid writable 2-element array for `socketpair`.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `socketpair` returned 0, so both descriptors are valid unique owned fds.
        let (kernel_fd, server_fd) = unsafe {
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        };
        let mut server_sock = UnixStream::from(server_fd);

        let nbd_file = OpenOptions::new().read(true).write(true).open(dev_path)?;
        let nbd_raw = nbd_file.as_raw_fd();

        // SAFETY: Valid open `/dev/nbdX` descriptor with Linux NBD `_IO(0xab, n)` ioctl codes.
        unsafe {
            let _ = libc::ioctl(nbd_raw, NBD_CLEAR_SOCK, 0 as libc::c_ulong);
            if libc::ioctl(nbd_raw, NBD_SET_BLKSIZE, libc::c_ulong::from(bs)) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(nbd_raw, NBD_SET_SIZE_BLOCKS, blocks as libc::c_ulong) != 0 {
                return Err(io::Error::last_os_error());
            }
            let flags = NBD_FLAG_HAS_FLAGS | NBD_FLAG_SEND_FLUSH | NBD_FLAG_SEND_TRIM;
            let _ = libc::ioctl(nbd_raw, NBD_SET_FLAGS, flags);
            if libc::ioctl(nbd_raw, NBD_SET_SOCK, kernel_fd.as_raw_fd() as libc::c_ulong) != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        // Userspace NBD server loop.
        std::thread::spawn(move || {
            let mut hdr = [0u8; 28];
            let mut write_buf = Vec::new();
            loop {
                if server_sock.read_exact(&mut hdr).is_err() {
                    break;
                }
                let Ok((cmd, handle, offset, len)) = parse_nbd_request(&hdr) else {
                    break;
                };
                let n = len as usize;
                match cmd {
                    NBD_CMD_READ => match backend.read(offset, n) {
                        Ok(mut buf) => {
                            if buf.len() < n {
                                buf.resize(n, 0);
                            } else if buf.len() > n {
                                buf.truncate(n);
                            }
                            let rep = encode_nbd_reply(0, handle);
                            if server_sock.write_all(&rep).is_err()
                                || server_sock.write_all(&buf).is_err()
                                || server_sock.flush().is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => {
                            let rep = encode_nbd_reply(libc::EIO as u32, handle);
                            if server_sock.write_all(&rep).is_err() {
                                break;
                            }
                        }
                    },
                    NBD_CMD_WRITE => {
                        write_buf.resize(n, 0);
                        if server_sock.read_exact(&mut write_buf[..n]).is_err() {
                            break;
                        }
                        let err = match backend.write(offset, &write_buf[..n]) {
                            Ok(()) => 0,
                            Err(_) => libc::EIO as u32,
                        };
                        let rep = encode_nbd_reply(err, handle);
                        if server_sock.write_all(&rep).is_err() || server_sock.flush().is_err() {
                            break;
                        }
                    }
                    NBD_CMD_TRIM => {
                        let err = match backend.trim(offset, n) {
                            Ok(()) => 0,
                            Err(_) => libc::EIO as u32,
                        };
                        let rep = encode_nbd_reply(err, handle);
                        if server_sock.write_all(&rep).is_err() {
                            break;
                        }
                    }
                    NBD_CMD_FLUSH => {
                        let err = match backend.flush() {
                            Ok(()) => 0,
                            Err(_) => libc::EIO as u32,
                        };
                        let rep = encode_nbd_reply(err, handle);
                        if server_sock.write_all(&rep).is_err() {
                            break;
                        }
                    }
                    NBD_CMD_DISC => break,
                    _ => {
                        let rep = encode_nbd_reply(libc::EINVAL as u32, handle);
                        if server_sock.write_all(&rep).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // Kernel NBD worker thread (`NBD_DO_IT` blocks until disconnect).
        std::thread::spawn(move || {
            let _keep_kernel_fd = kernel_fd;
            // SAFETY: Valid `/dev/nbdX` fd already configured with `NBD_SET_SOCK` and size.
            unsafe {
                let _ = libc::ioctl(nbd_file.as_raw_fd(), NBD_DO_IT, 0 as libc::c_ulong);
                let _ = libc::ioctl(nbd_file.as_raw_fd(), NBD_CLEAR_QUE, 0 as libc::c_ulong);
                let _ = libc::ioctl(nbd_file.as_raw_fd(), NBD_CLEAR_SOCK, 0 as libc::c_ulong);
            }
        });

        // Wait until the kernel updates the block device capacity in sysfs.
        let dev_name = Path::new(dev_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("nbd0");
        let sys_size = format!("/sys/block/{dev_name}/size");
        for _ in 0..40 {
            if let Ok(s) = std::fs::read_to_string(&sys_size) {
                if s.trim().parse::<u64>().unwrap_or(0) > 0 {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        Ok(NbdAttachment {
            dev_path: dev_path.to_string(),
            size_bytes: blocks * u64::from(bs),
        })
    }
}

/// Attach `dev_path` to `backend` with `size_bytes` capacity and `blksize` block size.
pub fn attach_nbd_device<B: NbdBackend>(
    dev_path: &str,
    size_bytes: u64,
    blksize: u32,
    backend: B,
) -> io::Result<NbdAttachment> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::attach(dev_path, size_bytes, blksize, backend)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dev_path, size_bytes, blksize, backend);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NBD attachment requires Linux",
        ))
    }
}

/// Bring what is swapped to `dev_path` back into memory, and swap to it no more.
///
/// # Errors
///
/// `OutOfMemory` when the memory has no room for it. The device stays in use then.
#[cfg(target_os = "linux")]
pub fn swapoff_device(dev_path: &str) -> io::Result<()> {
    let path = std::ffi::CString::new(dev_path)?;
    // SAFETY: `path` is a valid NUL-terminated C string that outlives the call.
    if unsafe { libc::swapoff(path.as_ptr()) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Enable Linux swap directly via `swapon(2)` without needing external `swapon` or `busybox`.
pub fn swapon_device(dev_path: &str, discard_pages: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        let cpath = CString::new(dev_path)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in swap path"))?;
        /// `SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_PAGES` of `linux/swap.h`, which leaves the device as a whole alone.
        const DISCARD_PAGES: libc::c_int = 0x1_0000 | 0x4_0000;
        let flags = if discard_pages { DISCARD_PAGES } else { 0 };
        // SAFETY: `cpath` is a valid NUL-terminated C string; flags without a priority use the default one.
        let rc = unsafe { libc::swapon(cpath.as_ptr(), flags) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dev_path, discard_pages);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "swapon requires Linux",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nbd_wire_codec_and_swap_header() {
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        req[4..8].copy_from_slice(&NBD_CMD_WRITE.to_be_bytes());
        req[8..16].copy_from_slice(&42u64.to_be_bytes());
        req[16..24].copy_from_slice(&8192u64.to_be_bytes());
        req[24..28].copy_from_slice(&4096u32.to_be_bytes());
        assert_eq!(parse_nbd_request(&req).unwrap(), (NBD_CMD_WRITE, 42, 8192, 4096));

        let rep = encode_nbd_reply(0, 42);
        assert_eq!(&rep[0..4], &NBD_REPLY_MAGIC.to_be_bytes());
        assert_eq!(&rep[8..16], &42u64.to_be_bytes());

        let hdr = build_swap_v1_header(2 * 1024 * 1024 * 1024, 4096);
        assert_eq!(hdr.len(), 4096);
        assert_eq!(&hdr[4086..4096], b"SWAPSPACE2");
        assert_eq!(u32::from_ne_bytes(hdr[1024..1028].try_into().unwrap()), 1);
    }
}
