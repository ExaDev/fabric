//! [`NodeBoundHandler`] of `core.kvm`: passthrough devices of the VMs that Cloud Hypervisor runs on this host, and which of those VMs may move to another host.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, NodeBoundHandler};
use tokio::sync::OwnedMutexGuard;
use tokio::sync::mpsc::UnboundedSender;

use crate::cloud_hypervisor::{ChApiClient, CloudHypervisorDriver};
use crate::{CoreKvmRuntime, KvmSlotState};

/// Time between two looks at a VM that is giving up a device.
const UNPLUG_POLL: Duration = Duration::from_millis(20);

/// Carries sessions to other hosts, and copies them to a standby.
#[async_trait]
pub trait SessionMover: Send + Sync {
    /// Move the VM of `session_id` to `target_host` with everything that it runs on (its state and memory, its disks, its workspace, its swap and its address), and end the session here once all of that has arrived.
    ///
    /// After an error the VM still runs here and its session is still recorded.
    async fn move_session(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<()>;

    /// Stop copying the VM of `session_id` to its standby, if it has one, until [`Self::resume_standby`]. A standby has no device of this host, so it could not take the VM over.
    ///
    /// After an error the VM still has its standby.
    async fn suspend_standby(&self, session_id: [u8; 16]) -> FabricResult<()>;

    /// Begin to copy the VM of `session_id` to the standby that it had before [`Self::suspend_standby`], if it had one. The copy is under way when this returns, not done.
    async fn resume_standby(&self, session_id: [u8; 16]);
}

/// Keeps devices from being plugged into a session that is on its way to another host.
#[derive(Debug)]
#[must_use = "a device can be plugged in again once this is dropped"]
pub struct MoveHold {
    _devices: OwnedMutexGuard<BTreeSet<String>>,
}

impl CoreKvmRuntime<CloudHypervisorDriver> {
    /// Hold `session_id` for a move to another host.
    ///
    /// # Errors
    ///
    /// [`FabricError::HeldNodeBound`] while the VM has a device passed through to it, because a device cannot move with it.
    pub async fn hold_for_move(&self, session_id: [u8; 16]) -> FabricResult<MoveHold> {
        let devices = self.slot(session_id).await?.held_devices.lock_owned().await;
        if let Some(bdf) = devices.first() {
            return Err(FabricError::HeldNodeBound(format!("the session still holds {bdf}")));
        }
        Ok(MoveHold { _devices: devices })
    }

    async fn slot(&self, session_id: [u8; 16]) -> FabricResult<KvmSlotState> {
        self.sessions
            .lock()
            .await
            .get(&session_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound("session vm not claimed".into()))
    }
}

/// Request to the present users of a device that they reach `target_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceYield {
    pub device_id: String,
    pub target_state: String,
}

/// Passes devices of this host through to the VMs of a [`CoreKvmRuntime`], and moves VMs that hold none to other hosts.
///
/// A device must be bound to `vfio-pci` before it is plugged in.
pub struct KvmNodeBoundHandler {
    runtime: Arc<CoreKvmRuntime<CloudHypervisorDriver>>,
    mover: Arc<dyn SessionMover>,
    yields: UnboundedSender<ResourceYield>,
    unplug_timeout: Duration,
}

impl KvmNodeBoundHandler {
    /// Handle the sessions of `runtime`, which `mover` carries to other hosts. Requests to yield a device go to `yields`. A guest has `unplug_timeout` to let go of a device.
    pub fn new(
        runtime: Arc<CoreKvmRuntime<CloudHypervisorDriver>>,
        mover: Arc<dyn SessionMover>,
        yields: UnboundedSender<ResourceYield>,
        unplug_timeout: Duration,
    ) -> Self {
        Self { runtime, mover, yields, unplug_timeout }
    }

    async fn plug(client: &ChApiClient, held: &mut BTreeSet<String>, bdf: String) -> FabricResult<()> {
        let id = device_name(&bdf);
        let added = client.vm_add_device(&format!("/sys/bus/pci/devices/{bdf}"), &id).await;
        // A failed request can still have plugged the device in, so the VMM decides whether the session holds it. Without an answer it does.
        if added.is_ok() || client.vm_has_device(&id).await.unwrap_or(true) {
            held.insert(bdf);
        }
        added
    }

    async fn unplug(&self, client: &ChApiClient, held: &mut BTreeSet<String>, bdf: &str) -> FabricResult<()> {
        if !held.contains(bdf) {
            return Err(FabricError::NotFound(format!("the session does not hold {bdf}")));
        }
        let id = device_name(bdf);
        if client.vm_has_device(&id).await? {
            client.vm_remove_device(&id).await?;
        }
        // The VMM only asks the guest to let go of the device, and drops it once the guest has.
        let gone = async {
            while client.vm_has_device(&id).await? {
                tokio::time::sleep(UNPLUG_POLL).await;
            }
            FabricResult::Ok(())
        };
        tokio::time::timeout(self.unplug_timeout, gone).await.map_err(|_| {
            FabricError::HeldNodeBound(format!("the guest has not let go of {bdf}"))
        })??;
        held.remove(bdf);
        Ok(())
    }
}

#[async_trait]
impl NodeBoundHandler for KvmNodeBoundHandler {
    /// Move the session to `target_host`. It has ended here once this succeeds.
    ///
    /// # Errors
    ///
    /// [`FabricError::HeldNodeBound`] while the VM holds a device, because a device cannot move with it. After any error the session is still recorded here.
    async fn evacuate_to_host(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<()> {
        if target_host == self.runtime.host_id {
            return Ok(());
        }
        let _hold = self.runtime.hold_for_move(session_id).await?;
        self.mover.move_session(session_id, target_host).await
    }

    /// Plug the device at `pci_bdf` of this host into the VM of `session_id`, or unplug it. Plugging in a device that the session holds does nothing. The session has no standby while it holds a device.
    ///
    /// # Errors
    ///
    /// [`FabricError::HeldNodeBound`] when the guest does not let go of the device in time. The session then still holds it, and the call can be repeated. Any error of the [`SessionMover`] when the standby cannot be suspended: the device is then not plugged in.
    async fn vfio_hotplug(&self, session_id: [u8; 16], pci_bdf: &str, attach: bool) -> FabricResult<()> {
        let bdf = parse_bdf(pci_bdf)?;
        let slot = self.runtime.slot(session_id).await?;
        let client = self.runtime.driver().api_client(slot.vm_id).await?;
        let mut held = slot.held_devices.lock().await;
        let done = if !attach {
            self.unplug(&client, &mut held, &bdf).await
        } else if held.contains(&bdf) {
            return Ok(());
        } else {
            self.mover.suspend_standby(session_id).await?;
            Self::plug(&client, &mut held, bdf).await
        };
        if held.is_empty() {
            self.mover.resume_standby(session_id).await;
        }
        match done {
            Err(FabricError::Transport(message)) => {
                let status = match self.runtime.driver().child_exit_status(slot.vm_id).await {
                    Ok(Some(status)) => format!("exited with {status}"),
                    Ok(None) => "exit not yet observed".into(),
                    Err(e) => format!("process status unavailable ({e})"),
                };
                let vm = crate::hex(&slot.vm_id);
                Err(FabricError::Transport(format!("{message}; Cloud Hypervisor for VM {vm}: {status}")))
            }
            other => other,
        }
    }

    /// Ask the present users of a device to yield it.
    ///
    /// # Errors
    ///
    /// [`FabricError::InvalidState`] when nothing receives the requests any more.
    async fn emit_resource_yield(&self, device_id: &str, target_state: &str) -> FabricResult<()> {
        let request = ResourceYield {
            device_id: device_id.to_owned(),
            target_state: target_state.to_owned(),
        };
        self.yields
            .send(request)
            .map_err(|_| FabricError::InvalidState("nothing receives resource yields".into()))
    }

    /// Whether the session cannot go dormant: it holds a device, or a device or the VM is on the move.
    async fn block_dormant_if_held(&self, session_id: [u8; 16]) -> FabricResult<bool> {
        let slot = self.runtime.slot(session_id).await?;
        let blocked = slot.held_devices.try_lock().map_or(true, |held| !held.is_empty());
        Ok(blocked)
    }
}

/// The name of a passed-through device in the VMM.
fn device_name(bdf: &str) -> String {
    format!("vfio-{bdf}")
}

/// `raw` in the form that names a device in sysfs: `<domain>:<bus>:<device>.<function>`, in lower case.
fn parse_bdf(raw: &str) -> FabricResult<String> {
    let bdf = raw.to_ascii_lowercase();
    let is_hex = |part: &str, len: usize| part.len() == len && part.bytes().all(|b| b.is_ascii_hexdigit());
    let valid = bdf.split_once(':').is_some_and(|(domain, rest)| {
        rest.split_once(':').is_some_and(|(bus, rest)| {
            rest.split_once('.').is_some_and(|(device, function)| {
                is_hex(domain, 4)
                    && is_hex(bus, 2)
                    && is_hex(device, 2)
                    && matches!(function.as_bytes(), [b'0'..=b'7'])
            })
        })
    });
    if valid {
        Ok(bdf)
    } else {
        Err(FabricError::InvalidState(format!("'{raw}' is not a PCI address")))
    }
}
