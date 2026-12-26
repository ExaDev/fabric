//! Moves of `core.kvm` sessions to other hosts, and the devices that this host passes through to them (Architecture Section 6.3).
//!
//! A move carries every part of a session, and the session ends here only once all of them have arrived:
//!
//! - The VMM itself carries the state of the VM and of its devices, with its snapshot and restore. It can also send a VM by itself, but the configuration that it then sends keeps the paths of this host, which the other host does not have.
//! - Rounds of changed pages carry the memory, while the VM runs.
//! - `fabricd` carries the changed blocks of the disk, the files of the workspace, the memory in swap, and the address.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::node_bound::{KvmNodeBoundHandler, SessionMover};
use tokio::sync::mpsc;

use crate::daemon::{FabricDaemon, hex_encode};

/// How long a guest has to let go of a device.
const UNPLUG_TIMEOUT: Duration = Duration::from_secs(30);

/// The size of the disk image at `path`, or 0 when there is none, as for a VM whose root is not a file of this host.
pub(crate) fn size_of_disk(path: &Path) -> FabricResult<u64> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(metadata.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(FabricError::Transport(format!("size of the disk {}: {e}", path.display()))),
    }
}

#[async_trait]
impl SessionMover for FabricDaemon {
    async fn move_session(&self, session_id: [u8; 16], target_host: HostId) -> FabricResult<()> {
        let vm_id = self.slots.kvm_vm(session_id).await?;
        self.vm_migrate_local_live(&hex_encode(&vm_id), &hex_encode(&target_host.0)).await?;
        Ok(())
    }
}

impl FabricDaemon {
    /// Passes devices of this host through to its `core.kvm` sessions, and moves the sessions that hold none.
    ///
    /// Its requests to yield a device fail, because no guest takes them.
    pub fn node_bound(&self) -> KvmNodeBoundHandler {
        let (yields, _) = mpsc::unbounded_channel();
        KvmNodeBoundHandler::new(Arc::clone(self.slots.kvm()), Arc::new(self.clone()), yields, UNPLUG_TIMEOUT)
    }
}
