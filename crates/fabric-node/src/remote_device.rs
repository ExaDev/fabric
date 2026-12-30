//! The devices of this host that sessions of other hosts use.
//!
//! A host gets a session of another one a device with the lease of [`crate::arbiter_lease`], so a host without a majority of the authorities attaches nothing, even if it reaches the device. A session of a microVM on this host needs no lease, because this host alone decides on it.
//!
//! The lease is for the attachment. What is attached stays so until the session ends, and a renewal asks no authority.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use devlease::sysfs_udev::DisplayMode;
use devlease::{DevleaseEngine, RegisteredDeviceSpec};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, NodeBoundHandler, RemoteDeviceTransport};
use minicbor::{Decode, Encode};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp};
use crate::gpu_rpc::{CUDA_RUNTIME, SessionName};
use crate::host_scheduler::SITE;

/// The epoch that an engine starts in.
const FIRST_EPOCH: u64 = 1;

/// Attach a device of the receiver to a session of the sender, which arbitrates the fleet. Answered with `Ack`.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub(crate) struct DeviceAttach {
    #[n(0)]
    pub(crate) session: SessionName,
    /// The runtime that serves the device.
    #[n(1)]
    pub(crate) device_id: String,
    #[n(2)]
    pub(crate) arbiter_epoch: u64,
}

/// Nothing that this module attaches is given to a microVM as hardware.
#[derive(Debug)]
struct NoPassthrough;

fn no_passthrough<T>() -> FabricResult<T> {
    Err(FabricError::Unsupported("a device of another host is used by calls and not passed through".into()))
}

#[async_trait]
impl NodeBoundHandler for NoPassthrough {
    async fn evacuate_to_host(&self, _: [u8; 16], _: HostId) -> FabricResult<()> {
        no_passthrough()
    }

    async fn vfio_hotplug(&self, _: [u8; 16], _: &str, _: bool) -> FabricResult<()> {
        no_passthrough()
    }

    async fn emit_resource_yield(&self, _: &str, _: &str) -> FabricResult<()> {
        no_passthrough()
    }

    async fn block_dormant_if_held(&self, _: [u8; 16]) -> FabricResult<bool> {
        Ok(false)
    }
}

/// What is attached to sessions of other hosts.
#[derive(Debug)]
pub(crate) struct RemoteDevices {
    engine: DevleaseEngine<NoPassthrough>,
    /// The latest epoch that an arbiter attached a device in.
    followed: Mutex<u64>,
}

impl Default for RemoteDevices {
    fn default() -> Self {
        Self { engine: DevleaseEngine::new(NoPassthrough), followed: Mutex::new(FIRST_EPOCH) }
    }
}

/// The device that `device_id` serves. The driver takes the calls, so this has only what names it.
fn device(device_id: &str) -> RegisteredDeviceSpec {
    RegisteredDeviceSpec {
        device_id: device_id.into(),
        pci_bdf: String::new(),
        driver: device_id.into(),
        display_mode: DisplayMode::VirtioGpu2dSw,
        vram_bytes: 0,
        sriov_slices: 0,
        hw_cc_gpu: false,
        checkpointable: false,
        node_bound: false,
        pointer_ioctls: BTreeSet::new(),
    }
}

impl RemoteDevices {
    /// Attach the device to `session` for the arbiter of `arbiter_epoch`, which the caller has checked. One that is attached stays so.
    ///
    /// # Errors
    ///
    /// `StaleFence` when a later arbiter attached a device here.
    pub(crate) async fn attach(&self, session: SessionName, device_id: &str, arbiter_epoch: u64) -> FabricResult<()> {
        {
            let mut followed = self.followed.lock().unwrap_or_else(PoisonError::into_inner);
            if self.engine.device(device_id).is_err() {
                self.engine.register_device(device(device_id))?;
            }
            if arbiter_epoch > *followed {
                self.engine.advance_arbiter_epoch(arbiter_epoch, 0, BootTime::now())?;
                *followed = arbiter_epoch;
            }
        }
        let attachment = self.engine.open_stub(device_id, arbiter_epoch).await?;
        self.engine.attach_remote(session.0, &attachment).await
    }

    pub(crate) async fn detach(&self, session: SessionName, device_id: &str) -> FabricResult<()> {
        self.engine.detach(session.0, device_id).await
    }

    /// Announce to `session` that it loses the GPU, which cannot be detached from it before it acknowledges. Returns what it has to name.
    #[cfg(test)]
    pub(crate) fn announce_removal(&self, session: SessionName) -> (u64, u64) {
        const LONGER_THAN_ANY_TEST_MS: u64 = 10 * 60 * 1_000;
        self.engine.begin_topology_change(session.0, CUDA_RUNTIME, BootTime::now(), LONGER_THAN_ANY_TEST_MS).unwrap()
    }

    #[cfg(test)]
    pub(crate) fn acknowledge_removal(&self, session: SessionName, (arbiter_epoch, seq): (u64, u64)) {
        self.engine.ack_topology(session.0, CUDA_RUNTIME, arbiter_epoch, seq).unwrap();
    }

    /// How often a device was detached.
    #[cfg(test)]
    pub(crate) fn detachments(&self) -> usize {
        let events = self.engine.udev_events().unwrap();
        events.iter().filter(|event| matches!(event, devlease::sysfs_udev::UdevEvent::Remove { .. })).count()
    }
}

impl FabricDaemon {
    /// Have `peer` attach its device `device_id` to `session`.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities makes this host the arbiter, and when `peer` refuses.
    pub(crate) async fn attach_device(&self, peer: &PeerEntry, session: SessionName, device_id: &str) -> FabricResult<()> {
        peer.check_understands(PeerFrameOp::DeviceAttach)?;
        let _turn = self.gangs.arbitrating.lock().await;
        let arbiter = self.wait_for_arbiter().await?;
        let attached = match arbiter.epoch() {
            Ok(arbiter_epoch) => {
                self.ask_to_attach(peer, DeviceAttach { session, device_id: device_id.into(), arbiter_epoch }).await
            }
            Err(lost) => Err(lost),
        };
        arbiter.give_back().await;
        attached
    }

    pub(crate) async fn ask_to_attach(&self, peer: &PeerEntry, ask: DeviceAttach) -> FabricResult<()> {
        let payload =
            minicbor::to_vec(&ask).map_err(|e| FabricError::InvalidState(format!("encode DeviceAttach: {e}")))?;
        self.call_peer_entry(peer, PeerFrameOp::DeviceAttach, payload).await.map(drop)
    }

    /// Attach a device of this host to a session of `sender`.
    ///
    /// # Errors
    ///
    /// `Denied` when no majority of the authorities says that `sender` is the arbiter, `NotFound` for a device that this host does not have, and `StaleFence` when a later arbiter attached a device here.
    pub(crate) async fn handle_device_attach(&self, sender: HostId, payload: &[u8]) -> FabricResult<()> {
        let DeviceAttach { session, device_id, arbiter_epoch } = minicbor::decode(payload)
            .map_err(|e| FabricError::InvalidState(format!("decode DeviceAttach: {e}")))?;
        self.refuse_overdue_consumer(sender)?;
        if device_id != CUDA_RUNTIME || !self.host_caps.runtimes.contains(&device_id) {
            let node = &self.identity.node_name;
            return Err(FabricError::NotFound(format!("{node} has no device {device_id} for sessions of other hosts")));
        }
        self.check_arbiter(SITE, sender, arbiter_epoch).await?;
        self.gpu_sessions.attach(&self.identity.node_name, session, arbiter_epoch).await
    }
}
