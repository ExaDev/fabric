//! The frames that a guest under `shadow_live` sends, which stay in the worker until the shadow has an epoch that covers them.
//!
//! The gateway of [`net_nat`](crate::core_vmm::net_nat) sends them on from sockets of the worker, so nothing outside of it could hold them. The process that started the worker knows the epochs, and tells it with a [`FrameHoldChange`] what may leave.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use minicbor::{Decode, Encode};

/// What the queue of one network interface keeps at most, in bytes. It drops what comes beyond that, as a full queue of any network does.
pub const HELD_LIMIT: usize = 16 << 20;

/// How it goes on with what a guest sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum FrameHoldChange {
    /// Hold what comes from now on.
    #[n(0)]
    Hold,
    /// What is held up to now leaves with the next [`Self::Release`], and what comes from now on with a later one. The VM is stopped.
    #[n(1)]
    Plug,
    /// Let go of what was held before the last [`Self::Plug`].
    #[n(2)]
    Release,
    /// Let go of everything, and hold nothing from now on.
    #[n(3)]
    Pass,
    /// Throw away what is held, and all that comes from now on.
    #[n(4)]
    Drop,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Later {
    #[default]
    Passes,
    Waits,
    IsDropped,
}

#[derive(Debug, Default)]
struct Frames {
    /// What becomes of a frame that comes now.
    later: Later,
    waiting: VecDeque<Vec<u8>>,
    waiting_bytes: usize,
    /// How many of those the plug covers.
    plugged: usize,
    /// What may leave.
    due: VecDeque<Vec<u8>>,
}

impl Frames {
    fn release(&mut self, count: usize) {
        self.waiting_bytes -= self.waiting.iter().take(count).map(Vec::len).sum::<usize>();
        self.due.extend(self.waiting.drain(..count));
        self.plugged = 0;
    }
}

/// The frames of one VM. A clone has the same ones.
#[derive(Debug, Clone, Default)]
pub struct FrameHold(Arc<Mutex<Frames>>);

impl FrameHold {
    fn frames(&self) -> MutexGuard<'_, Frames> {
        // No change to the frames can panic half way.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn change(&self, change: FrameHoldChange) {
        let mut frames = self.frames();
        match change {
            FrameHoldChange::Hold => frames.later = Later::Waits,
            FrameHoldChange::Plug => {
                frames.later = Later::Waits;
                frames.plugged = frames.waiting.len();
            }
            FrameHoldChange::Release => {
                let plugged = frames.plugged;
                frames.release(plugged);
            }
            FrameHoldChange::Pass => {
                let all = frames.waiting.len();
                frames.release(all);
                frames.later = Later::Passes;
            }
            FrameHoldChange::Drop => *frames = Frames { later: Later::IsDropped, ..Frames::default() },
        }
    }

    /// The guest sent `frame`.
    pub(super) fn send(&self, frame: &[u8]) {
        let mut frames = self.frames();
        match frames.later {
            Later::Passes => frames.due.push_back(frame.to_vec()),
            Later::Waits if frames.waiting_bytes + frame.len() <= HELD_LIMIT => {
                frames.waiting_bytes += frame.len();
                frames.waiting.push_back(frame.to_vec());
            }
            Later::Waits | Later::IsDropped => {}
        }
    }

    /// Take what may leave now, in the order that the guest sent it in.
    pub(super) fn take_due(&self) -> VecDeque<Vec<u8>> {
        std::mem::take(&mut self.frames().due)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn left(hold: &FrameHold) -> Vec<u8> {
        hold.take_due().into_iter().flatten().collect()
    }

    #[test]
    fn a_frame_leaves_with_the_plug_that_covers_it() {
        let hold = FrameHold::default();
        hold.send(&[1]);
        assert_eq!(left(&hold), [1]);

        hold.change(FrameHoldChange::Plug);
        hold.send(&[2]);
        hold.send(&[3]);
        hold.change(FrameHoldChange::Release);
        assert!(left(&hold).is_empty());
        hold.change(FrameHoldChange::Plug);
        hold.send(&[4]);
        assert!(left(&hold).is_empty());
        hold.change(FrameHoldChange::Release);
        assert_eq!(left(&hold), [2, 3]);
        // A release goes with one plug.
        hold.change(FrameHoldChange::Release);
        assert!(left(&hold).is_empty());

        hold.change(FrameHoldChange::Pass);
        hold.send(&[5]);
        assert_eq!(left(&hold), [4, 5]);
    }

    #[test]
    fn nothing_leaves_after_a_takeover() {
        let hold = FrameHold::default();
        hold.change(FrameHoldChange::Hold);
        hold.send(&[1]);
        hold.change(FrameHoldChange::Plug);
        hold.change(FrameHoldChange::Drop);
        hold.send(&[2]);
        hold.change(FrameHoldChange::Release);
        assert!(left(&hold).is_empty());
    }

    #[test]
    fn a_full_queue_drops_what_comes_until_it_has_room() {
        let hold = FrameHold::default();
        hold.change(FrameHoldChange::Hold);
        hold.send(&vec![1; HELD_LIMIT]);
        hold.send(&[2]);
        hold.change(FrameHoldChange::Plug);
        hold.change(FrameHoldChange::Release);
        hold.send(&[3]);
        assert_eq!(left(&hold).len(), HELD_LIMIT);
        hold.change(FrameHoldChange::Pass);
        assert_eq!(left(&hold), [3]);
    }
}
