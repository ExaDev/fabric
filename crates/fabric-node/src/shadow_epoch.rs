//! What a guest under `shadow_live` changed and its shadow has not acknowledged.
//!
//! The dirty logs of a VMM forget a change once they have reported it. So what an epoch carried is kept until the shadow has it, and goes out again with the next epoch if it was lost. An acknowledged epoch then covers everything before it.

use std::collections::BTreeMap;

use crate::daemon_m20::{DiskBlockEntry, RamPageEntry};
use crate::daemon_swap::{HANDOVER_BATCH, HandoverExtent, SwapHandover};

/// Blocks of 1 MiB in one frame to a shadow.
pub(crate) const DISK_BLOCKS_PER_BATCH: usize = 4;

/// What one frame carries of an epoch, or a shadow has of one that is not complete.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct EpochPart {
    pub(crate) ram_pages: Vec<RamPageEntry>,
    pub(crate) disk_blocks: Vec<DiskBlockEntry>,
    pub(crate) swap_extents: Vec<HandoverExtent>,
}

impl EpochPart {
    fn is_empty(&self) -> bool {
        self.ram_pages.is_empty() && self.disk_blocks.is_empty() && self.swap_extents.is_empty()
    }

    pub(crate) fn append(&mut self, more: Self) {
        self.ram_pages.extend(more.ram_pages);
        self.disk_blocks.extend(more.disk_blocks);
        self.swap_extents.extend(more.swap_extents);
    }
}

#[derive(Debug, Default)]
pub(crate) struct Unacknowledged {
    ram_pages: BTreeMap<u64, Vec<u8>>,
    disk_blocks: BTreeMap<u64, Vec<u8>>,
    /// Nothing for an extent that has become empty.
    swap_extents: BTreeMap<u64, Option<Vec<u8>>>,
    /// The version of each swap extent that is here or at the shadow.
    pub(crate) swap_versions: BTreeMap<u64, u64>,
    /// The VMM was asked what changed, and its answer has not arrived.
    is_ram_unknown: bool,
}

impl Unacknowledged {
    /// The shadow has what `handover` sent, and nothing else.
    pub(crate) fn after(handover: SwapHandover) -> Self {
        Self { swap_versions: handover.into_sent(), ..Self::default() }
    }

    /// The VMM is about to forget which pages the guest changed. Returns whether an earlier answer to that was lost, so that every page has to be read, those that are zero included.
    pub(crate) fn take_dirty_log(&mut self) -> bool {
        std::mem::replace(&mut self.is_ram_unknown, true)
    }

    /// The guest changed `pages`, whose earlier contents no longer matter.
    pub(crate) fn add_ram_pages(&mut self, pages: Vec<RamPageEntry>) {
        self.is_ram_unknown = false;
        self.ram_pages.extend(pages.into_iter().map(|page| (page.page_index, page.data)));
    }

    /// The same for blocks of its disk.
    pub(crate) fn add_disk_blocks(&mut self, blocks: Vec<DiskBlockEntry>) {
        self.disk_blocks.extend(blocks.into_iter().map(|block| (block.block_index, block.data)));
    }

    /// The same for extents of its swap.
    pub(crate) fn add_swap_extents(&mut self, extents: Vec<(u64, Option<Vec<u8>>)>) {
        self.swap_extents.extend(extents);
    }

    pub(crate) fn swap_extent_count(&self) -> u64 {
        self.swap_extents.len() as u64
    }

    pub(crate) fn bytes(&self) -> u64 {
        let swap = self.swap_extents.values().flatten();
        self.ram_pages.values().chain(self.disk_blocks.values()).chain(swap).map(|data| data.len() as u64).sum()
    }

    /// Everything in frames of at most `pages` pages each.
    pub(crate) fn frames(&self, pages: usize) -> impl Iterator<Item = EpochPart> + Send + '_ {
        let (mut ram, mut disk, mut swap) = (self.ram_pages.iter(), self.disk_blocks.iter(), self.swap_extents.iter());
        std::iter::from_fn(move || {
            let ram = ram.by_ref().take(pages);
            let disk = disk.by_ref().take(DISK_BLOCKS_PER_BATCH);
            let swap = swap.by_ref().take(HANDOVER_BATCH);
            let part = EpochPart {
                ram_pages: ram.map(|(&page_index, data)| RamPageEntry { page_index, data: data.clone() }).collect(),
                disk_blocks: disk.map(|(&block_index, data)| DiskBlockEntry { block_index, data: data.clone() }).collect(),
                swap_extents: swap.map(|(&extent, data)| HandoverExtent { extent, data: data.clone() }).collect(),
            };
            (!part.is_empty()).then_some(part)
        })
    }

    /// The shadow has all of it.
    pub(crate) fn acknowledge(&mut self) {
        *self = Self { swap_versions: std::mem::take(&mut self.swap_versions), ..Self::default() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(page_index: u64, contents: u8) -> RamPageEntry {
        RamPageEntry { page_index, data: vec![contents; 4] }
    }

    fn block(block_index: u64, contents: u8) -> DiskBlockEntry {
        DiskBlockEntry { block_index, data: vec![contents; 8] }
    }

    #[test]
    fn an_epoch_carries_what_the_lost_ones_before_it_did() {
        let mut changes = Unacknowledged::default();
        changes.add_ram_pages(vec![page(1, 1), page(2, 1)]);
        changes.add_disk_blocks((0..DISK_BLOCKS_PER_BATCH as u64).map(|index| block(index, 1)).collect());
        changes.add_swap_extents(vec![(5, Some(vec![1; 16])), (6, Some(vec![1; 16]))]);
        // That epoch was lost, and the guest has changed page 2 again since.
        changes.add_ram_pages(vec![page(2, 2), page(3, 2)]);
        changes.add_disk_blocks(vec![block(0, 2), block(9, 2)]);
        changes.add_swap_extents(vec![(5, None)]);
        assert_eq!(changes.bytes(), 3 * 4 + 5 * 8 + 16);
        assert_eq!(changes.swap_extent_count(), 2);
        let sent: Vec<_> = changes.frames(2).collect();
        let first = EpochPart {
            ram_pages: vec![page(1, 1), page(2, 2)],
            disk_blocks: vec![block(0, 2), block(1, 1), block(2, 1), block(3, 1)],
            swap_extents: vec![
                HandoverExtent { extent: 5, data: None },
                HandoverExtent { extent: 6, data: Some(vec![1; 16]) },
            ],
        };
        let last = EpochPart { ram_pages: vec![page(3, 2)], disk_blocks: vec![block(9, 2)], swap_extents: Vec::new() };
        assert_eq!(sent, [first, last]);
        changes.acknowledge();
        assert_eq!(changes.bytes(), 0);
        assert_eq!(changes.frames(2).count(), 0);
    }

    #[test]
    fn a_dirty_log_whose_contents_were_lost_makes_the_next_epoch_read_all_pages() {
        let mut changes = Unacknowledged::default();
        assert!(!changes.take_dirty_log());
        changes.add_ram_pages(vec![page(1, 1)]);
        changes.acknowledge();
        assert!(!changes.take_dirty_log());
        assert!(changes.take_dirty_log(), "the answer to the one before is missing");
        changes.add_ram_pages(Vec::new());
        assert!(!changes.take_dirty_log());
    }
}
