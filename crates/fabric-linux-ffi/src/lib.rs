//! Isolated Tier B Linux kernel FFI crate (`nbd`, `seccomp_unotify`, KVM ARM64 VMM, `userfaultfd`, and process state).

pub mod descriptors;
#[cfg(target_os = "linux")]
pub mod host_identity;
pub mod kvm_dirty;
pub mod kvm_uffd;
pub mod kvm_vgic;
pub mod kvm_vmm;
pub mod nbd;
pub mod network_namespace;
pub mod ns_exec;
#[cfg(target_os = "linux")]
pub mod pinned_file;
pub mod process_state;
#[cfg(target_os = "linux")]
pub mod random;
#[cfg(target_os = "linux")]
pub mod readiness;
pub mod root_dir;
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod signals;
#[cfg(target_os = "linux")]
pub mod vmm_devices;
#[cfg(target_os = "linux")]
pub mod vmm_jail;
