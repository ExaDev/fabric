//! The checkpoint graph of this host, and the snapshots of microVMs that it keeps.

use fabric_checkpoint::{CheckpointDag, Stores};
use fabric_traits::{FabricError, FabricResult};

use crate::daemon::FabricDaemon;

impl FabricDaemon {
    pub(crate) fn checkpoint_stores(&self) -> Stores<'_> {
        Stores { cas: self.cas.as_ref(), snapshots: &self.snapshots.store }
    }

    /// Remove what is left of the snapshots that the graph has no more, once nobody reads or writes one. The next time removes what this one does not.
    pub(crate) fn collect_snapshots(&self) {
        let daemon = self.clone();
        tokio::spawn(async move {
            let collected = daemon.with_checkpoints(|daemon, runtime, dag| {
                let snapshots = &daemon.snapshots;
                runtime.block_on(dag.collect(&snapshots.store, |digests| snapshots.keep_only(digests)))
            });
            if let Err(e) = collected.await {
                eprintln!("fabricd: what is left of old snapshots stays for now: {e}");
            }
        });
    }

    /// Run `work` where it may read and write files, as the store and the graph do on the thread that asks them.
    pub(crate) async fn with_checkpoints<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Self, &tokio::runtime::Handle, &mut CheckpointDag) -> FabricResult<T> + Send + 'static,
    ) -> FabricResult<T> {
        let daemon = self.clone();
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let mut dag = CheckpointDag::open(&daemon.config.state_dir, CheckpointDag::DEFAULT_RING_CAP)?;
            work(&daemon, &runtime, &mut dag)
        })
        .await
        .map_err(|e| FabricError::Transport(format!("work on the checkpoints: {e}")))?
    }
}
