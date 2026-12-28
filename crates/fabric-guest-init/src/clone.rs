//! Makes a guest that was started from the memory of another one differ from it, before its workloads run.

use std::io;

use fabric_linux_ffi::random::{SEED_BYTES, reseed};
use fabric_schema::guest_rpc::NewHardwareAddress;

use crate::freeze::are_stopped;
use crate::network::change_hardware_addresses;

/// Have the kernel draw random numbers that depend on `seed`, and give the network interfaces their addresses in `addresses`. Those that had an address by DHCP ask for another one.
///
/// # Errors
///
/// The workloads run, `seed` has another length than the kernel takes, or the kernel refuses a change.
pub fn diverge(seed: &[u8], addresses: &[NewHardwareAddress]) -> io::Result<()> {
    if !are_stopped()? {
        return Err(io::Error::other("the workloads run, and may have used what the guest shares with another one"));
    }
    let seed: [u8; SEED_BYTES] = seed
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("a seed has {SEED_BYTES} bytes")))?;
    reseed(seed)?;
    change_hardware_addresses(addresses)?;
    crate::pid1::configure_guest_virtio_net();
    Ok(())
}
