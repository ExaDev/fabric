//! The `RootRef` that pins the newest `BalanceCheckpoint` between two hosts (Architecture Sections 6.10 and 4, Loop 1).
//!
//! What a checkpoint covers is reclaimed only once nothing can ask for it again: the other host has said itself that it committed the checkpoint (`barrier_cleared`), `T_gc_grace` has passed since, and two more epochs were folded (`gc_epoch >= G_cleared + 2`).

use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::lease::{Digest32, RootRefRecord};
use fabric_traits::FabricResult;

/// How many epochs are folded after `G_cleared` before a reclaim.
const EPOCHS_AFTER_CLEARED: u64 = 2;

/// The root before the first checkpoint, which pins nothing.
#[must_use]
pub fn unpinned(root_id: [u8; 16]) -> RootRefRecord {
    RootRefRecord {
        root_id,
        cas_root: Digest32([0; 32]),
        gc_epoch: 0,
        g_commit: 0,
        g_cleared: 0,
        write_epoch: 0,
        folded_roots: Vec::new(),
        storage_roll_epoch: 0,
        active_rolled_c1_signed: false,
        barrier_cleared: false,
        amnesia_until_boot: BootTime::from_millis(0),
    }
}

/// The root that pins `checkpoint` after `last`, or `None` if `last` pins it.
#[must_use]
pub fn pin(last: &RootRefRecord, checkpoint: Digest32) -> Option<RootRefRecord> {
    if last.folded_roots == [checkpoint] {
        return None;
    }
    let commit = last.gc_epoch + 1;
    Some(RootRefRecord {
        cas_root: checkpoint,
        gc_epoch: commit,
        g_commit: commit,
        // The checkpoint was written before the fold that pins it.
        write_epoch: last.gc_epoch,
        folded_roots: vec![checkpoint],
        ..hold(last)
    })
}

/// `last` without the barrier. A host does this when it starts and when it wakes, because it may have missed what happened meanwhile.
#[must_use]
pub fn hold(last: &RootRefRecord) -> RootRefRecord {
    RootRefRecord { active_rolled_c1_signed: false, barrier_cleared: false, ..last.clone() }
}

/// `last` after the other host said at `now` that it committed what `last` pins.
///
/// # Errors
/// `FabricError::InvalidState` if the clock cannot count to the end of the grace.
pub fn clear(last: &RootRefRecord, now: BootTime, timing: &LeaseTimingPolicy) -> FabricResult<RootRefRecord> {
    Ok(RootRefRecord {
        g_cleared: last.gc_epoch,
        active_rolled_c1_signed: true,
        barrier_cleared: true,
        amnesia_until_boot: timing.gc_amnesia_until(now)?,
        ..last.clone()
    })
}

/// The next epoch of a root whose barrier has passed, or `None` if it has as many as a reclaim needs.
#[must_use]
pub fn fold(last: &RootRefRecord) -> Option<RootRefRecord> {
    let wanted = last.g_cleared.saturating_add(EPOCHS_AFTER_CLEARED);
    (last.gc_epoch < wanted).then(|| RootRefRecord { gc_epoch: last.gc_epoch + 1, ..last.clone() })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: BootTime = BootTime::from_millis(1_000);

    #[test]
    fn a_root_lets_a_reclaim_happen_after_the_answer_the_grace_and_two_epochs() {
        let timing = LeaseTimingPolicy::default();
        let after = NOW.checked_add_ms(timing.t_gc_grace_ms).unwrap();
        let pinned = pin(&unpinned([1; 16]), Digest32([7; 32])).unwrap();
        assert_eq!(pin(&pinned, Digest32([7; 32])), None);
        assert!(pinned.write_epoch < pinned.gc_epoch);
        assert!(!pinned.can_reclaim_unreferenced_chunks(after));

        let cleared = clear(&pinned, NOW, &timing).unwrap();
        let first = fold(&cleared).unwrap();
        let second = fold(&first).unwrap();
        assert_eq!(fold(&second), None);
        let can = |root: &RootRefRecord| root.can_reclaim_unreferenced_chunks(after);
        assert_eq!([&cleared, &first, &second].map(can), [false, false, true]);
        assert!(!second.can_reclaim_unreferenced_chunks(BootTime::from_millis(after.as_millis() - 1)));

        // A wake, or another checkpoint, needs an answer of its own.
        assert!(!can(&hold(&second)));
        let next = pin(&second, Digest32([8; 32])).unwrap();
        assert!(!can(&next));
        assert_eq!((next.gc_epoch, next.folded_roots.len()), (second.gc_epoch + 1, 1));
        let cleared_later = clear(&next, after, &timing).unwrap();
        assert_eq!(cleared_later.g_cleared, next.gc_epoch);
    }
}
