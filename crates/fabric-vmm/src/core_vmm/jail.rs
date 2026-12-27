//! The jail of the process that runs one microVM.
//!
//! A guest that takes over its VMM gets a process that reaches no file of the host but those that it was given open, starts no program and connects to no service of the host. It keeps the network of the host, because the gateway of the guest passes its connections on.

use std::io;

/// Put this process in the jail. It must have one thread, and has to have the descriptor on which it is given all others.
///
/// # Errors
///
/// If this system does not let it. The process must then run no guest.
#[cfg(target_os = "linux")]
pub fn enter() -> io::Result<()> {
    fabric_linux_ffi::vmm_devices::open();
    fabric_linux_ffi::vmm_jail::enter().map_err(|e| io::Error::new(e.kind(), format!("the jail of the VMM: {e}")))
}

/// Put this process in the jail.
///
/// # Errors
///
/// If this system does not let it. The process must then run no guest.
#[cfg(target_os = "macos")]
pub fn enter() -> io::Result<()> {
    fabric_macos_ffi::vmm_sandbox::enter().map_err(|e| io::Error::new(e.kind(), format!("the sandbox of the VMM: {e}")))
}

/// # Errors
///
/// Always. This system has no `core.vmm` to jail.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn enter() -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
