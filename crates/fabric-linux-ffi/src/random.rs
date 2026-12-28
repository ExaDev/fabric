//! The random number generator of the Linux kernel.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;

/// `RNDADDENTROPY` of `linux/random.h`, which takes a `struct rand_pool_info`.
const ADD_ENTROPY: u32 = 0x4008_5203;
/// `RNDRESEEDCRNG` of the same header, which takes nothing.
const RESEED: u32 = 0x5207;

/// The seed of the generator, and how much of it is used at least. Both are those of the kernel.
pub const SEED_BYTES: usize = 32;

/// `struct rand_pool_info`.
#[repr(C)]
struct PoolInfo {
    entropy_bits: libc::c_int,
    bytes: libc::c_int,
    pool: [u8; SEED_BYTES],
}

/// Add `seed`, which nobody else knows, to what the generator goes by, and have every number after this depend on it. Two guests with the same memory draw the same numbers until each has done this, or until their kernel has: one with `CONFIG_VMGENID` does soon after a VMM with such a device tells it. It takes root.
///
/// # Errors
///
/// The kernel refuses, or there is no `/dev/urandom`.
pub fn reseed(seed: [u8; SEED_BYTES]) -> io::Result<()> {
    let device = OpenOptions::new().write(true).open("/dev/urandom")?;
    const BYTES: libc::c_int = SEED_BYTES as libc::c_int;
    let info = PoolInfo { entropy_bits: BYTES * 8, bytes: BYTES, pool: seed };
    // SAFETY: `info` has the layout of `struct rand_pool_info` with as many bytes behind the header as it says, and outlives the call, which only reads it.
    if unsafe { libc::ioctl(device.as_raw_fd(), ADD_ENTROPY as _, &raw const info) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the request takes no argument.
    if unsafe { libc::ioctl(device.as_raw_fd(), RESEED as _) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
