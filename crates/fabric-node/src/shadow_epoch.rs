//! What a guest under `shadow_live` changed and its shadow has not acknowledged.
//!
//! The dirty logs of a VMM forget a change once they have reported it. So what an epoch carried is kept until the shadow has it, and goes out again with the next epoch if it was lost. An acknowledged epoch then covers everything before it.

use std::collections::BTreeMap;

use crate::daemon_m20::{DiskBlockEntry, RamPageEntry};

#[derive(Debug, Default)]
pub(crate) struct Unacknowledged {
    ram_pages: BTreeMap<u64, Vec<u8>>,
    disk_blocks: BTreeMap<u64, Vec<u8>>,
    /// The VMM was asked what changed, and its answer has not arrived.
    is_ram_unknown: bool,
}

impl Unacknowledged {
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

    pub(crate) fn bytes(&self) -> u64 {
        self.ram_pages.values().chain(self.disk_blocks.values()).map(|data| data.len() as u64).sum()
    }

    /// Everything in frames of at most `pages` pages and `blocks` blocks each.
    pub(crate) fn frames(&self, pages: usize, blocks: usize) -> impl Iterator<Item = (Vec<RamPageEntry>, Vec<DiskBlockEntry>)> + Send + '_ {
        let (mut ram, mut disk) = (self.ram_pages.iter(), self.disk_blocks.iter());
        std::iter::from_fn(move || {
            let ram: Vec<RamPageEntry> =
                ram.by_ref().take(pages).map(|(&page_index, data)| RamPageEntry { page_index, data: data.clone() }).collect();
            let disk: Vec<DiskBlockEntry> =
                disk.by_ref().take(blocks).map(|(&block_index, data)| DiskBlockEntry { block_index, data: data.clone() }).collect();
            (!ram.is_empty() || !disk.is_empty()).then_some((ram, disk))
        })
    }

    /// The shadow has all of it.
    pub(crate) fn acknowledge(&mut self) {
        *self = Self::default();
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
        changes.add_disk_blocks(vec![block(7, 1)]);
        // That epoch was lost, and the guest has changed page 2 again since.
        changes.add_ram_pages(vec![page(2, 2), page(3, 2)]);
        changes.add_disk_blocks(vec![block(8, 2)]);
        assert_eq!(changes.bytes(), 3 * 4 + 2 * 8);
        let sent: Vec<_> = changes.frames(2, 1).collect();
        assert_eq!(
            sent,
            [
                (vec![page(1, 1), page(2, 2)], vec![block(7, 1)]),
                (vec![page(3, 2)], vec![block(8, 2)]),
            ]
        );
        changes.acknowledge();
        assert_eq!(changes.bytes(), 0);
        assert_eq!(changes.frames(2, 1).count(), 0);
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
