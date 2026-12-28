//! Overlays that show the live files of the session below them (Architecture Section 6.8, `base_view = live-lower`).
//!
//! Every session is a volume of the store, which changes when a command of the session ends. A live overlay follows the volume below while its own command runs. What the command writes or deletes goes to the overlay alone.

use std::convert::Infallible;
use std::path::Path;

use cascade_leasefs::{BaseView, LocalCasLeaseStore, VolumeSubscription};
use fabric_schema::lease::Digest32;
use fabric_traits::{CasLeaseStore, FabricError, FabricResult};
use serde::{Deserialize, Serialize};

// The checkpoint graph refuses an overlay before the store does, so both have to stop at one depth.
const _: () = assert!(cascade_leasefs::MAX_OVERLAY_DEPTH == fabric_checkpoint::MAX_OVERLAY_DEPTH);

/// What a session keeps of its live overlay between two commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveLower {
    /// The tree that the workspace shows, apart from changes that the globs do not admit.
    seen: Digest32,
    include_globs: Vec<String>,
    exclude_globs: Vec<String>,
}

/// The live overlay of a session with the workspace that shows it.
pub struct LiveSession<'a> {
    pub cas: &'a LocalCasLeaseStore,
    pub session_id: &'a str,
    pub workspace: &'a Path,
}

impl LiveSession<'_> {
    /// Make the overlay of this session on the volume `base`, and fill its workspace.
    pub async fn create(
        &self,
        base: &str,
        include_globs: Vec<String>,
        exclude_globs: Vec<String>,
    ) -> FabricResult<LiveLower> {
        self.cas.create_overlay(self.session_id, base, BaseView::LiveLower)?;
        let seen = self.cas.volume_view(self.session_id).snapshot()?;
        self.cas.materialise_tree(seen, self.workspace).await?;
        Ok(LiveLower { seen, include_globs, exclude_globs })
    }

    /// Run `command` on a thread of its own, while the workspace shows each change of the volume below. Returns what `command` does.
    pub async fn run<T: Send + 'static>(
        &self,
        live: &mut LiveLower,
        command: impl FnOnce() -> T + Send + 'static,
    ) -> FabricResult<T> {
        let mut below = self.cas.subscribe_volume(self.session_id)?;
        self.refresh(live)?;
        let mut running = tokio::task::spawn_blocking(command);
        let ended = tokio::select! {
            ended = &mut running => ended,
            followed = self.follow(live, &mut below) => {
                let Err(lost) = followed;
                // The command may still write to the workspace, so nothing else can happen there before it ends.
                let _ = running.await;
                return Err(FabricError::Transport(format!("the files of the session below no longer arrived: {lost}")));
            }
        };
        ended.map_err(|e| FabricError::InvalidState(format!("the command of the overlay: {e}")))
    }

    /// Ends only with the error that stops it.
    async fn follow(&self, live: &mut LiveLower, below: &mut VolumeSubscription<'_>) -> FabricResult<Infallible> {
        loop {
            below.changed().await?;
            self.refresh(live)?;
        }
    }

    fn refresh(&self, live: &mut LiveLower) -> FabricResult<()> {
        let view = self.cas.volume_view(self.session_id);
        (live.seen, _) = view.refresh_directory(self.workspace, live.seen)?;
        Ok(())
    }

    /// Keep what the session changed in its overlay. Returns the tree of everything that the session shows.
    pub async fn commit(&self, live: &mut LiveLower) -> FabricResult<Digest32> {
        let now = self.cas.ingest_tree(self.workspace).await?;
        live.seen = self.cas.commit_overlay(
            self.session_id,
            live.seen,
            now,
            &live.include_globs,
            &live.exclude_globs,
        )?;
        self.cas.volume_view(self.session_id).snapshot()
    }
}
