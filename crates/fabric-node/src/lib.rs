#![forbid(unsafe_code)]
#![cfg_attr(not(unix), allow(unused_imports, unused_variables, unreachable_code, dead_code))]
//! Tier B node daemon primitives (`fabric-node`):
//! - Live `AF_UNIX` `minicbor` plugin supervisor (`/run/fabric/runtimes/*.sock`)
//! - [`NodeBoundController`] implementing [`NodeBoundHandler`]
//! - [`RoamingSessionManager`] (`fabric untether` / `fabric tether` + `@offline` reconciliation)

pub mod bundle;
mod capabilities;
pub mod daemon;
mod daemon_m16;
pub mod daemon_m17;
pub mod daemon_m18;
pub mod daemon_m19;
pub mod daemon_m20;
pub mod daemon_m21;
pub mod daemon_swap;
pub mod durable_disk;
#[cfg(unix)]
mod egress;
pub mod enrolment;
pub mod failover;
mod host_sandbox;
pub mod hw_identity;
#[cfg(unix)]
mod ingress;
pub mod l2_tcp_bridge;
pub mod local_cas;
pub mod macos_pkg;
pub mod net;
mod offload;
pub mod packaging;
mod peer_paths;
#[cfg(unix)]
pub mod plugin_files;
#[cfg(unix)]
pub mod plugin_supervisor;
#[cfg(unix)]
mod resumable;
mod published;
pub mod roaming;
pub mod routes;
pub mod service_units;
pub mod shadow_live;
pub mod sizing;
pub mod ssh_proxy;
pub mod stack_members;
pub mod stop_signal;
pub mod swap_tier;
#[cfg(unix)]
mod telemetry;
mod usage_receipts;
mod vips;
pub mod workspace;
mod workspace_sync;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, NodeBoundHandler};

/// Tier B host-side [`NodeBoundHandler`] managing pinned VFIO / accelerator state and evacuations.
#[derive(Debug, Default)]
pub struct NodeBoundController {
    held_sessions: Mutex<BTreeSet<[u8; 16]>>,
    vfio_bindings: Mutex<BTreeMap<([u8; 16], String), bool>>,
    yield_events: Mutex<Vec<(String, String)>>,
    evacuations: Mutex<Vec<([u8; 16], HostId)>>,
}

impl NodeBoundController {
    pub fn yield_events(&self) -> FabricResult<Vec<(String, String)>> {
        let guard = self
            .yield_events
            .lock()
            .map_err(|_| FabricError::Transport("yield_events lock poisoned".into()))?;
        Ok(guard.clone())
    }

    pub fn evacuations(&self) -> FabricResult<Vec<([u8; 16], HostId)>> {
        let guard = self
            .evacuations
            .lock()
            .map_err(|_| FabricError::Transport("evacuations lock poisoned".into()))?;
        Ok(guard.clone())
    }
}

#[async_trait]
impl NodeBoundHandler for NodeBoundController {
    async fn evacuate_to_host(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<()> {
        {
            let mut evac = self
                .evacuations
                .lock()
                .map_err(|_| FabricError::Transport("evacuations lock poisoned".into()))?;
            evac.push((session_id, target_host));
        }
        let mut held = self
            .held_sessions
            .lock()
            .map_err(|_| FabricError::Transport("held_sessions lock poisoned".into()))?;
        held.remove(&session_id);
        Ok(())
    }

    async fn vfio_hotplug(
        &self,
        session_id: [u8; 16],
        pci_bdf: &str,
        attach: bool,
    ) -> FabricResult<()> {
        {
            let mut bindings = self
                .vfio_bindings
                .lock()
                .map_err(|_| FabricError::Transport("vfio_bindings lock poisoned".into()))?;
            bindings.insert((session_id, pci_bdf.to_string()), attach);
        }
        let mut held = self
            .held_sessions
            .lock()
            .map_err(|_| FabricError::Transport("held_sessions lock poisoned".into()))?;
        if attach {
            held.insert(session_id);
        } else {
            held.remove(&session_id);
        }
        Ok(())
    }

    async fn emit_resource_yield(&self, device_id: &str, target_state: &str) -> FabricResult<()> {
        let mut log = self
            .yield_events
            .lock()
            .map_err(|_| FabricError::Transport("yield_events lock poisoned".into()))?;
        log.push((device_id.to_string(), target_state.to_string()));
        Ok(())
    }

    async fn block_dormant_if_held(&self, session_id: [u8; 16]) -> FabricResult<bool> {
        let held = self
            .held_sessions
            .lock()
            .map_err(|_| FabricError::Transport("held_sessions lock poisoned".into()))?;
        Ok(held.contains(&session_id))
    }
}
