//! A file of the host that a guest maps without a copy of its own (`virtio-pmem`).
//!
//! The guest reads the pages in which the host caches the file, so VMs with the same file share them. It cannot write them.

use std::fs::File;

use crate::core_vmm::memory::CoreVmmMemory;
use crate::core_vmm::virtio::{VirtQueue, VirtioDeviceBackend, write_chain_writable};

/// The kernel of a guest describes persistent memory in sections of this size.
pub const IMAGE_ALIGN_BYTES: u64 = 2 * 1024 * 1024;

const REQUEST_FLUSH: u32 = 0;
const RESPONSE_OK: u32 = 0;
const RESPONSE_ERROR: u32 = 1;

/// The bytes of a guest's address space that `image` takes, if they fit the `dax_window_max` bytes that the guest may have mapped.
///
/// # Errors
///
/// If they do not, or no guest could use an image of this length.
pub fn image_len(image: &File, dax_window_max: u64) -> Result<u64, String> {
    let len = image.metadata().map_err(|e| format!("the DAX image: {e}"))?.len();
    if len == 0 || !len.is_multiple_of(IMAGE_ALIGN_BYTES) {
        return Err(format!("a DAX image has a multiple of {IMAGE_ALIGN_BYTES} bytes, and not {len}"));
    }
    if len > dax_window_max.saturating_mul(2) {
        return Err(format!("a DAX image of {len} bytes for a guest that may map {dax_window_max}"));
    }
    Ok(len)
}

/// Tells the guest where its image is.
pub struct VirtioPmemDevice {
    start: u64,
    len: u64,
}

impl VirtioPmemDevice {
    /// The guest has the image in the `len` bytes at `start`.
    pub const fn new(start: u64, len: u64) -> Self {
        Self { start, len }
    }
}

impl VirtioDeviceBackend for VirtioPmemDevice {
    fn device_id(&self) -> u32 {
        27
    }

    fn device_features(&self) -> u64 {
        0
    }

    fn queue_count(&self) -> usize {
        1
    }

    fn read_config(&self, off: u64, out: &mut [u8]) {
        let config = [self.start.to_le_bytes(), self.len.to_le_bytes()].concat();
        for (at, byte) in (off as usize..).zip(out) {
            *byte = config.get(at).copied().unwrap_or(0);
        }
    }

    /// The only request is to make safe what was written, and nothing was.
    fn handle_queue_notify(&mut self, queue_idx: usize, queues: &mut [VirtQueue], mem: &CoreVmmMemory) -> bool {
        let Some(queue) = queues.get_mut(queue_idx) else {
            return false;
        };
        let mut answered = false;
        while let Some((head, chain)) = queue.pop_chain(mem) {
            let kind = chain.first().filter(|part| !part.is_write && part.len == 4);
            let flush = kind.is_some_and(|part| mem.read_u32(part.addr) == Ok(REQUEST_FLUSH));
            let response = if flush { RESPONSE_OK } else { RESPONSE_ERROR };
            let written = write_chain_writable(mem, &chain, &response.to_le_bytes()).unwrap_or(0);
            answered |= queue.push_used(mem, head, written);
        }
        answered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use fabric_schema::arm64_state::CORE_VMM_RAM_BASE_GPA;

    #[test]
    fn an_image_is_mapped_only_into_a_window_that_holds_it() {
        let image = tempfile::tempfile().unwrap();
        assert!(image_len(&image, u64::MAX).is_err());
        image.set_len(2 * IMAGE_ALIGN_BYTES).unwrap();
        assert_eq!(image_len(&image, 2 * IMAGE_ALIGN_BYTES), Ok(2 * IMAGE_ALIGN_BYTES));
        assert!(image_len(&image, 2 * IMAGE_ALIGN_BYTES - 1).is_err());
        assert!(image_len(&image, 0).is_err(), "a guest that may map nothing");
        image.set_len(IMAGE_ALIGN_BYTES + 4096).unwrap();
        assert!(image_len(&image, u64::MAX).is_err());
    }

    #[test]
    fn a_guest_learns_where_its_image_is_and_that_it_is_safe() {
        const REQUESTS: [(u32, u32); 2] = [(REQUEST_FLUSH, RESPONSE_OK), (7, RESPONSE_ERROR)];
        let mut device = VirtioPmemDevice::new(0x4_0000_0000, IMAGE_ALIGN_BYTES);
        let mut config = [0; 16];
        device.read_config(0, &mut config);
        assert_eq!(config[..8], 0x4_0000_0000_u64.to_le_bytes());
        assert_eq!(config[8..], IMAGE_ALIGN_BYTES.to_le_bytes());

        let mem = CoreVmmMemory::new_mock(1 << 20);
        let [descriptors, available, used, data] = [0, 0x1000, 0x2000, 0x3000].map(|at| CORE_VMM_RAM_BASE_GPA + at);
        let mut queue = VirtQueue { size: 8, ready: true, desc_table: descriptors, avail_ring: available, used_ring: used, ..VirtQueue::default() };
        for (number, (kind, _)) in (0..).zip(REQUESTS) {
            let (head, at) = (2 * number, data + 8 * u64::from(number));
            mem.write_u32(at, kind).unwrap();
            mem.write_u32(at + 4, u32::MAX).unwrap();
            for (index, addr, flags, next) in [(head, at, 1, head + 1), (head + 1, at + 4, 2, 0)] {
                let descriptor = descriptors + 16 * u64::from(index);
                mem.write_u64(descriptor, addr).unwrap();
                mem.write_u32(descriptor + 8, 4).unwrap();
                mem.write_u16(descriptor + 12, flags).unwrap();
                mem.write_u16(descriptor + 14, next).unwrap();
            }
            mem.write_u16(available + 4 + 2 * u64::from(number), head).unwrap();
        }
        mem.write_u16(available + 2, 2).unwrap();
        assert!(device.handle_queue_notify(0, std::slice::from_mut(&mut queue), &mem));
        assert_eq!(mem.read_u16(used + 2), Ok(2));
        for (number, (_, response)) in (0..).zip(REQUESTS) {
            assert_eq!(mem.read_u32(data + 8 * number + 4), Ok(response));
        }
    }
}
