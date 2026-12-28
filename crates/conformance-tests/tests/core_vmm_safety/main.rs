//! What a guest of `core.vmm` cannot break and cannot lose (Architecture Layer 3), on memory and devices that need no hypervisor.
//!
//! A test that needs a device acts as the kernel of the guest does: it negotiates features, and puts its requests in rings in guest memory.

mod clock;
mod driver;
#[cfg(unix)]
mod host_files;
mod interrupts;
mod memory;
#[cfg(unix)]
mod time_share;
