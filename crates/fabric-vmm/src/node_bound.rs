//! [`NodeBoundHandler`] of `core.kvm`: passthrough devices of the VMs that Cloud Hypervisor runs on this host, and their live migration.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::identity::HostId;
use fabric_traits::kvm_internal::VmmDriver;
use fabric_traits::{FabricError, FabricResult, NodeBoundHandler};
use tokio::sync::mpsc::UnboundedSender;

use crate::cloud_hypervisor::{ChApiClient, CloudHypervisorDriver};
use crate::{CoreKvmRuntime, KvmSlotState};

/// Time between two looks at a VM that is giving up a device.
const UNPLUG_POLL: Duration = Duration::from_millis(20);

/// Where a VM is sent by live migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationTarget {
    /// `tcp:<host>:<port>` or `unix:<path>`, on which the VMM of the target host is listening.
    pub destination_url: String,
    /// Directory with the client certificate, its key and the CA of the target. Without one, a TCP migration has no protection of its own.
    pub tls_dir: Option<PathBuf>,
}

/// Makes another host ready to receive a VM.
#[async_trait]
pub trait MigrationTargets: Send + Sync {
    /// Have `target_host` start a VMM that waits for the VM of `session_id`, and return where it listens.
    ///
    /// The migration can fail before it reaches the target, so the target gives up waiting by itself.
    async fn prepare(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<MigrationTarget>;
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
    targets: Arc<dyn MigrationTargets>,
    yields: UnboundedSender<ResourceYield>,
    unplug_timeout: Duration,
}

impl KvmNodeBoundHandler {
    /// Handle the sessions of `runtime`. Requests to yield a device go to `yields`. A guest has `unplug_timeout` to let go of a device.
    pub fn new(
        runtime: Arc<CoreKvmRuntime<CloudHypervisorDriver>>,
        targets: Arc<dyn MigrationTargets>,
        yields: UnboundedSender<ResourceYield>,
        unplug_timeout: Duration,
    ) -> Self {
        Self { runtime, targets, yields, unplug_timeout }
    }

    async fn slot(&self, session_id: [u8; 16]) -> FabricResult<KvmSlotState> {
        self.runtime
            .sessions
            .lock()
            .await
            .get(&session_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound("session vm not claimed".into()))
    }

    async fn plug(client: &ChApiClient, held: &mut BTreeSet<String>, bdf: String) -> FabricResult<()> {
        if held.contains(&bdf) {
            return Ok(());
        }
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
    /// Move the VM of `session_id` to `target_host` by live migration. The session has ended here once this succeeds.
    ///
    /// # Errors
    ///
    /// [`FabricError::HeldNodeBound`] while the VM holds a device, because a device cannot move with it. After any error the session is still recorded here. The VM still runs here as well, unless the error says that its VMM is gone.
    async fn evacuate_to_host(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<()> {
        if target_host == self.runtime.host_id {
            return Ok(());
        }
        let slot = self.slot(session_id).await?;
        let held = slot.held_devices.lock().await;
        if let Some(bdf) = held.first() {
            return Err(FabricError::HeldNodeBound(format!("the session still holds {bdf}")));
        }
        let target = self.targets.prepare(session_id, target_host).await?;
        self.runtime.driver().migrate(slot.vm_id, &target).await?;
        self.runtime.driver().quiesce(slot.vm_id).await?;
        self.runtime.sessions.lock().await.remove(&session_id);
        Ok(())
    }

    /// Plug the device at `pci_bdf` of this host into the VM of `session_id`, or unplug it. Plugging in a device that the session holds does nothing.
    ///
    /// # Errors
    ///
    /// [`FabricError::HeldNodeBound`] when the guest does not let go of the device in time. The session then still holds it, and the call can be repeated.
    async fn vfio_hotplug(&self, session_id: [u8; 16], pci_bdf: &str, attach: bool) -> FabricResult<()> {
        let bdf = parse_bdf(pci_bdf)?;
        let slot = self.slot(session_id).await?;
        let client = self.runtime.driver().api_client(slot.vm_id).await?;
        let mut held = slot.held_devices.lock().await;
        if attach {
            Self::plug(&client, &mut held, bdf).await
        } else {
            self.unplug(&client, &mut held, &bdf).await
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
        let slot = self.slot(session_id).await?;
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
