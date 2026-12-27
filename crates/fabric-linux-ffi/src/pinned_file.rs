//! A file in memory, such as the memory of a guest, whose pages stay where they are once they were read here.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;

/// The size of a page of memory on every kernel that this is for.
pub const PAGE_BYTES: usize = 4096;

/// How many words a page has.
const PAGE_WORDS: usize = PAGE_BYTES / size_of::<u64>();

/// A mapping that locks each page when it is first read through it. The kernel then never takes the page away from any process that has it mapped, so what it knows about the page there, such as whether it was written, lasts.
#[derive(Debug)]
pub struct PinnedFile {
    address: NonNull<u64>,
    length: usize,
}

// SAFETY: the mapping belongs to the process and not to a thread, and it is only read.
unsafe impl Send for PinnedFile {}
// SAFETY: as above.
unsafe impl Sync for PinnedFile {}

impl PinnedFile {
    /// Map all of `file`.
    ///
    /// # Errors
    ///
    /// When the file is empty or no file in memory, and when this process may not lock so much memory.
    pub fn map(file: &File) -> io::Result<Self> {
        let length = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
        // SAFETY: the kernel chooses an address that nothing else uses, and the arguments are checked by it.
        let address = unsafe {
            libc::mmap(std::ptr::null_mut(), length, libc::PROT_READ, libc::MAP_SHARED, file.as_raw_fd(), 0)
        };
        if address == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let address = NonNull::new(address.cast()).ok_or_else(|| io::Error::other("a mapping at address zero"))?;
        let mapping = Self { address, length };
        // SAFETY: the range is the mapping that was just made.
        if unsafe { libc::mlock2(address.as_ptr().cast(), length, libc::MLOCK_ONFAULT) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(mapping)
    }

    pub fn pages(&self) -> usize {
        self.length / PAGE_BYTES
    }

    /// Copy the page `number`, which stays in memory from then on. Where another process writes meanwhile, each word is the one from before or after.
    ///
    /// # Panics
    ///
    /// When the file has no such page.
    pub fn read_page(&self, number: usize) -> Vec<u8> {
        assert!(number < self.pages(), "page {number} of {}", self.pages());
        let mut page = Vec::with_capacity(PAGE_BYTES);
        for word in number * PAGE_WORDS..(number + 1) * PAGE_WORDS {
            // SAFETY: the word is in the mapping, as checked above, and aligned to its size, as the mapping starts at a page. Other processes can change it, which a volatile read allows for.
            let word = unsafe { self.address.add(word).read_volatile() };
            page.extend_from_slice(&word.to_ne_bytes());
        }
        page
    }
}

impl Drop for PinnedFile {
    fn drop(&mut self) {
        // SAFETY: the range is the mapping of this value, which nothing refers to any more.
        unsafe { libc::munmap(self.address.as_ptr().cast(), self.length) };
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn a_page_is_what_the_file_has_there_now() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[1; PAGE_BYTES]).unwrap();
        file.write_all(&[2; PAGE_BYTES]).unwrap();
        let pinned = PinnedFile::map(&file).unwrap();
        assert_eq!(pinned.pages(), 2);
        assert_eq!(pinned.read_page(1), [2; PAGE_BYTES]);
        std::os::unix::fs::FileExt::write_all_at(&file, &[3; PAGE_BYTES], PAGE_BYTES as u64).unwrap();
        assert_eq!(pinned.read_page(1), [3; PAGE_BYTES]);
        assert_eq!(pinned.read_page(0), [1; PAGE_BYTES]);
    }

    #[test]
    fn a_file_without_pages_is_refused() {
        PinnedFile::map(&tempfile::tempfile().unwrap()).unwrap_err();
    }
}
