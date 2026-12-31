//! What nodes of a fleet do for each other, with the nodes on this host and the microVMs booted. These tests stand for hosts with nodes on one host, and they are in one binary so that they share their harness.
//!
//! They need root on a Linux host with `/dev/kvm`, `cloud-hypervisor` and `virtiofsd` 1.14.0 or later, and the paths of these in the environment: `FABRIC_TEST_FABRICD`, `FABRIC_TEST_KERNEL` with virtio-vsock, virtio-fs, ext4, FUSE and overlayfs, `FABRIC_TEST_BUSYBOX` and a static build of `fabric-guest-init` in `FABRIC_TEST_GUEST_INIT`. They also need `mke2fs` to make the root file system of a microVM, and `ip` to make a bridge.
#![cfg(target_os = "linux")]

mod fencing;
mod migrate;
mod offload;
mod rootfs;
mod shadow;
mod support;
mod template;
mod wake;
