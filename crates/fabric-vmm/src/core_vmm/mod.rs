#![forbid(unsafe_code)]
//! Unified pure-Rust ARM64 `rust-vmm` (`kvm` + macOS `hvf`) microVM VMM (`core.vmm`).
//!
//! All platform `unsafe` lives strictly inside `fabric-linux-ffi` and `fabric-macos-ffi`.

#[cfg(unix)]
mod clock;
#[cfg(target_os = "linux")]
mod cpu_cgroup;
pub mod devices;
pub mod driver;
pub mod fdt;
pub mod frame_hold;
pub mod free_pages;
pub mod host_tree;
pub mod memory;
#[cfg(unix)]
pub mod nameservers;
#[cfg(unix)]
pub mod jail;
pub mod net_nat;
#[cfg(unix)]
mod plan;
#[cfg(unix)]
pub mod pmem;
pub mod protocol;
#[cfg(unix)]
pub mod requests;
pub mod shares;
#[cfg(unix)]
pub mod swap;
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
mod time_share;
pub mod virtio;
#[cfg(unix)]
pub mod vm;
#[cfg(unix)]
pub mod vsock_services;

#[cfg(test)]
mod tests;

pub use driver::{CoreVmmDriver, CoreVmmRuntime};
pub use memory::{CoreVmmMemory, DmaPinGuard, InMemoryRamPager, RemoteRamPager};
pub use protocol::{CoreVmmBootSpec, CoreVmmWorkerReq, CoreVmmWorkerResp};
#[cfg(unix)]
pub use vm::CoreVmmInstance;
