//! The pages of guest RAM that the guest says it does not use, which a live move of the VM leaves out of its first round.
//!
//! `virtio-balloon` learns them through `VIRTIO_BALLOON_F_FREE_PAGE_HINT`. What a page holds matters again once the guest writes to it, so leaving a page out is safe only while the dirty log runs: a later round then carries the write.

use crate::core_vmm::memory::CoreVmmMemory;

const PAGE_BYTES: u64 = 4096;

/// A set of the `4 KiB` pages of one span of guest physical addresses.
struct Span {
    start: u64,
    pages: u64,
    /// A bit for each page.
    free: Vec<u64>,
}

impl Span {
    fn new(start: u64, len: usize) -> Self {
        let pages = len as u64 / PAGE_BYTES;
        Self { start, pages, free: vec![0; pages.div_ceil(64) as usize] }
    }

    /// The numbers of the pages that lie wholly in `gpa..end` and in this span.
    fn within(&self, gpa: u64, end: u64) -> std::ops::Range<u64> {
        let last = self.start + self.pages * PAGE_BYTES;
        let from = gpa.clamp(self.start, last) - self.start;
        let to = end.clamp(self.start, last) - self.start;
        from.div_ceil(PAGE_BYTES)..to / PAGE_BYTES
    }

    fn has(&self, page: u64) -> bool {
        self.free[(page / 64) as usize] & (1 << (page % 64)) != 0
    }

    fn insert(&mut self, gpa: u64, end: u64) {
        for page in self.within(gpa, end) {
            self.free[(page / 64) as usize] |= 1 << (page % 64);
        }
    }
}

/// The free pages that a guest named, of its base RAM and of its `virtio-mem` region.
pub struct FreePages {
    base: Span,
    hotplug: Span,
}

impl FreePages {
    /// None of the pages of `mem`.
    pub fn none_of(mem: &CoreVmmMemory) -> Self {
        Self {
            base: Span::new(mem.ram_base_gpa(), mem.ram_len()),
            hotplug: Span::new(mem.hotplug_base_gpa(), mem.hotplug_len()),
        }
    }

    /// Add the pages that lie wholly in the `len` bytes from `gpa` on. The guest chooses both, so what is outside its RAM is passed over.
    pub fn insert(&mut self, gpa: u64, len: u64) {
        let end = gpa.saturating_add(len);
        self.base.insert(gpa, end);
        self.hotplug.insert(gpa, end);
    }

    /// How many bytes the pages have.
    pub fn bytes(&self) -> u64 {
        let pages: u64 = [&self.base, &self.hotplug].iter().flat_map(|span| &span.free).map(|word| u64::from(word.count_ones())).sum();
        pages * PAGE_BYTES
    }

    /// Whether all of the `len` bytes from `gpa` on are in free pages.
    pub fn covers(&self, gpa: u64, len: usize) -> bool {
        let end = gpa + len as u64;
        [&self.base, &self.hotplug].iter().any(|span| {
            let mut pages = span.within(gpa, end);
            (pages.end.saturating_sub(pages.start)) * PAGE_BYTES == len as u64 && pages.all(|page| span.has(page))
        })
    }

    /// Clear what `content`, the guest RAM from `gpa` on, has of free pages.
    pub fn blank(&self, gpa: u64, content: &mut [u8]) {
        let end = gpa + content.len() as u64;
        for span in [&self.base, &self.hotplug] {
            for page in span.within(gpa, end).filter(|page| span.has(*page)) {
                let at = (span.start + page * PAGE_BYTES - gpa) as usize;
                content[at..at + PAGE_BYTES as usize].fill(0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK: u64 = 2 << 20;

    #[test]
    fn a_page_is_free_only_if_the_guest_named_all_of_it() {
        let mem = CoreVmmMemory::new_mock_with_hotplug(1 << 20, BLOCK as usize);
        for (start, len) in [(mem.ram_base_gpa(), mem.ram_len()), (mem.hotplug_base_gpa(), mem.hotplug_len())] {
            let mut free = FreePages::none_of(&mem);
            free.insert(start + 100, 3 * PAGE_BYTES);
            assert_eq!(free.bytes(), 2 * PAGE_BYTES);
            assert!(free.covers(start + PAGE_BYTES, 2 * PAGE_BYTES as usize));
            assert!(!free.covers(start, PAGE_BYTES as usize));
            assert!(!free.covers(start + PAGE_BYTES, 3 * PAGE_BYTES as usize));
            let mut content = vec![7; 4 * PAGE_BYTES as usize];
            free.blank(start, &mut content);
            let page = |n: usize| content[n * PAGE_BYTES as usize..][..PAGE_BYTES as usize].iter().all(|byte| *byte == 0);
            assert_eq!([0, 1, 2, 3].map(page), [false, true, true, false]);

            // The same pages again are no more pages, and the last page of the span is one.
            free.insert(start + PAGE_BYTES, 2 * PAGE_BYTES);
            // What is behind the span may be the start of the other one, and a part of a page is none.
            free.insert(start + len as u64 - PAGE_BYTES, 2 * PAGE_BYTES - 1);
            assert_eq!(free.bytes(), 3 * PAGE_BYTES);
        }
    }

    #[test]
    fn one_range_can_name_pages_of_the_base_and_of_the_hotplug_region() {
        let mem = CoreVmmMemory::new_mock_with_hotplug(1 << 20, BLOCK as usize);
        let last = mem.ram_base_gpa() + mem.ram_len() as u64 - PAGE_BYTES;
        let mut free = FreePages::none_of(&mem);
        free.insert(last, mem.hotplug_base_gpa() + PAGE_BYTES - last);
        assert_eq!(free.bytes(), 2 * PAGE_BYTES);
        assert!(free.covers(last, PAGE_BYTES as usize) && free.covers(mem.hotplug_base_gpa(), PAGE_BYTES as usize));
        free.insert(last, u64::MAX);
        assert_eq!(free.bytes(), PAGE_BYTES + BLOCK);
    }

    #[test]
    fn what_the_guest_names_outside_its_memory_is_no_page() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let mut free = FreePages::none_of(&mem);
        let end = mem.ram_base_gpa() + mem.ram_len() as u64;
        for (gpa, len) in [(0, PAGE_BYTES), (end, PAGE_BYTES), (u64::MAX, u64::MAX), (mem.ram_base_gpa(), 0)] {
            free.insert(gpa, len);
        }
        assert_eq!(free.bytes(), 0);
        free.insert(0, u64::MAX);
        assert_eq!(free.bytes(), mem.ram_len() as u64);
    }
}
