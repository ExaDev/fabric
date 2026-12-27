//! Reading of a `KVM_GET_DIRTY_LOG` bitmap of a guest whose host has pages larger than 4 KiB.

/// Bytes of the page of the guest that migration and paging track.
pub const GUEST_PAGE_BYTES: u64 = 4096;

/// The 4 KiB guest pages that a `KVM_GET_DIRTY_LOG` bitmap marks, as guest physical addresses in ascending order.
///
/// KVM keeps one bit per page of the host (`PAGE_SIZE`), so on a host of 16 KiB pages each set bit stands for four guest pages. `region_len` is the length of the memory slot in bytes and `base_gpa` its guest physical address; a bit past the end of the slot names nothing.
///
/// Errors when `host_page_size` is not a power of two that is a multiple of [`GUEST_PAGE_BYTES`].
pub fn dirty_bitmap_to_4kb_pages(
    bitmap: &[u64],
    host_page_size: u64,
    region_len: u64,
    base_gpa: u64,
) -> Result<Vec<u64>, String> {
    if !host_page_size.is_power_of_two() || host_page_size < GUEST_PAGE_BYTES {
        return Err(format!("host page size {host_page_size} is not a power of two of at least 4 KiB"));
    }
    let guest_pages_per_host_page = host_page_size / GUEST_PAGE_BYTES;
    let mut dirty = Vec::new();
    for (wi, &word) in bitmap.iter().enumerate() {
        let mut w = word;
        while w != 0 {
            let host_page = (wi as u64) * 64 + u64::from(w.trailing_zeros());
            w &= w - 1;
            let offset = host_page * host_page_size;
            for sub in 0..guest_pages_per_host_page {
                let page_offset = offset + sub * GUEST_PAGE_BYTES;
                if page_offset < region_len {
                    dirty.push(base_gpa + page_offset);
                }
            }
        }
    }
    Ok(dirty)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x4000_0000;

    #[test]
    fn a_4_kib_host_maps_each_bit_to_one_guest_page() {
        let pages = dirty_bitmap_to_4kb_pages(&[0b1010_0001], 4096, 1 << 20, BASE).unwrap();
        assert_eq!(pages, vec![BASE, BASE + 5 * 4096, BASE + 7 * 4096]);
    }

    #[test]
    fn a_16_kib_host_maps_each_bit_to_four_guest_pages() {
        let pages = dirty_bitmap_to_4kb_pages(&[0b10], 16_384, 1 << 20, BASE).unwrap();
        assert_eq!(
            pages,
            vec![BASE + 16_384, BASE + 16_384 + 4096, BASE + 16_384 + 8192, BASE + 16_384 + 12_288]
        );
    }

    #[test]
    fn bits_in_the_second_word_continue_the_page_numbering() {
        let pages = dirty_bitmap_to_4kb_pages(&[0, 1], 16_384, 1 << 24, BASE).unwrap();
        assert_eq!(pages[0], BASE + 64 * 16_384);
        assert_eq!(pages.len(), 4);
    }

    #[test]
    fn a_bit_past_the_end_of_the_slot_names_no_page() {
        // Slot of 20 KiB on a 16 KiB host: host page 1 holds one guest page inside the slot.
        let pages = dirty_bitmap_to_4kb_pages(&[0b10], 16_384, 20_480, BASE).unwrap();
        assert_eq!(pages, vec![BASE + 16_384]);
        assert!(dirty_bitmap_to_4kb_pages(&[1 << 63], 4096, 4096, BASE).unwrap().is_empty());
    }

    #[test]
    fn a_host_page_that_is_not_a_power_of_two_of_4_kib_or_more_is_refused() {
        for page in [0, 1024, 6144, 12_288] {
            assert!(dirty_bitmap_to_4kb_pages(&[1], page, 1 << 20, BASE).is_err(), "{page}");
        }
    }

    #[test]
    fn an_empty_bitmap_marks_nothing() {
        assert!(dirty_bitmap_to_4kb_pages(&[], 16_384, 1 << 20, BASE).unwrap().is_empty());
        assert!(dirty_bitmap_to_4kb_pages(&[0, 0], 4096, 1 << 20, BASE).unwrap().is_empty());
    }
}
