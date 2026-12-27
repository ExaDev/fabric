//! The keys of the peers that this host accepts.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{PoisonError, RwLock};

use fabric_schema::identity::HostId;
use fabric_traits::FabricResult;
use tokio::sync::Mutex;

use crate::daemon::write_authorized_peers_file;

/// The enrolled peers, in memory and in the state directory. Reading them never waits for the disk, so a lease renewal is not held up by an enrolment.
#[derive(Debug)]
pub(crate) struct EnrolledPeers {
    state_dir: PathBuf,
    known: RwLock<BTreeSet<HostId>>,
    /// Held while the file is written, so that the last change is the one that stays.
    file: Mutex<()>,
}

impl EnrolledPeers {
    pub(crate) fn new(state_dir: PathBuf, known: BTreeSet<HostId>) -> Self {
        Self { state_dir, known: RwLock::new(known), file: Mutex::new(()) }
    }

    pub(crate) fn contains(&self, host_id: &HostId) -> bool {
        self.known.read().unwrap_or_else(PoisonError::into_inner).contains(host_id)
    }

    /// All of them, in the order of their keys.
    pub(crate) fn all(&self) -> BTreeSet<HostId> {
        self.known.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Make `change` and record the result.
    ///
    /// # Errors
    ///
    /// Those of writing the file. The change counts until this host restarts even so.
    pub(crate) async fn change<T>(&self, change: impl FnOnce(&mut BTreeSet<HostId>) -> T) -> FabricResult<()> {
        let _file = self.file.lock().await;
        // One insertion or removal, so a panic leaves none half done.
        change(&mut self.known.write().unwrap_or_else(PoisonError::into_inner));
        write_authorized_peers_file(&self.state_dir, &self.all())
    }
}
