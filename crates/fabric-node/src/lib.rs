#![forbid(unsafe_code)]
#![cfg_attr(not(unix), allow(unused_imports, unused_variables, unreachable_code, dead_code))]
//! Tier B node daemon primitives (`fabric-node`):
//! - Live `AF_UNIX` `minicbor` plugin supervisor (`/run/fabric/runtimes/*.sock`)
//! - [`node_bound`]: moves of `core.kvm` sessions between hosts, and the devices passed through to them
//! - [`RoamingSessionManager`](roaming::RoamingSessionManager) (`fabric untether` / `fabric tether` + `@offline` reconciliation)

pub mod arbiter_lease;
pub mod bundle;
mod capabilities;
mod checkpoints;
pub mod daemon;
mod daemon_m16;
pub mod daemon_m17;
pub mod daemon_m19;
pub mod daemon_m20;
pub mod daemon_m21;
pub mod daemon_swap;
mod dormant;
pub mod durable_disk;
#[cfg(unix)]
mod egress;
mod enrolled;
pub mod enrolment;
mod epoch_disk;
mod epoch_memory;
mod epoch_workspace;
pub mod failover;
pub mod gang;
mod gpu_rpc;
mod gpu_session;
#[cfg(unix)]
mod guest_streams;
pub mod host_sandbox;
mod host_sleep;
pub mod host_scheduler;
pub mod hw_identity;
#[cfg(unix)]
mod ingress;
pub mod l2_tcp_bridge;
pub mod lease_grant;
mod ledger_rollup;
#[cfg(unix)]
mod link_cost;
mod liveness;
pub mod live_lower;
pub mod local_cas;
pub mod macos_pkg;
mod membership;
pub mod net;
mod node_bound;
mod offload;
mod output_hold;
mod packet_hold;
pub mod packaging;
mod peer_link;
mod peer_paths;
pub mod peering;
mod placement;
#[cfg(unix)]
pub mod plugin_files;
#[cfg(unix)]
pub mod plugin_supervisor;
mod remote_device;
#[cfg(unix)]
mod resumable;
mod published;
mod qos;
mod ram_by_digest;
pub mod records;
pub mod roaming;
pub mod routes;
pub mod service_units;
mod session_vault;
mod shadow_epoch;
mod shadow_lease;
mod shadow_pacing;
pub mod shadow_live;
mod shadow_votes;
pub mod sizing;
pub mod ssh_proxy;
pub mod stack_members;
pub mod stop_signal;
pub mod swap_tier;
#[cfg(unix)]
mod telemetry;
pub mod telemetry_export;
#[cfg(unix)]
mod template;
pub mod trigger;
mod tunnel;
mod usage_receipts;
mod vips;
mod vm_lease;
mod vm_resources;
mod vm_slots;
mod wal_store;
mod warm_vms;
pub mod workload_groups;
pub mod workspace;
mod held_lease;
mod workspace_lease;
mod workspace_mount;
mod workspace_sync;
