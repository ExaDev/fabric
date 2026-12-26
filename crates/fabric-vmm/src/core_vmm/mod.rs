#![forbid(unsafe_code)]
//! Unified pure-Rust ARM64 `rust-vmm` (`kvm` + macOS `hvf`) microVM VMM (`core.vmm`).
//!
//! All platform `unsafe` lives strictly inside `fabric-linux-ffi` and `fabric-macos-ffi`.

pub mod devices;
pub mod driver;
pub mod fdt;
pub mod memory;
pub mod net_nat;
pub mod protocol;
pub mod shares;
pub mod virtio;
pub mod vm;

#[cfg(test)]
mod tests;

pub use driver::{CoreVmmDriver, CoreVmmRuntime};
pub use memory::{CoreVmmMemory, DmaPinGuard, InMemoryRamPager, RemoteRamPager};
pub use protocol::{CoreVmmBootSpec, CoreVmmWorkerReq, CoreVmmWorkerResp};
pub use vm::CoreVmmInstance;
