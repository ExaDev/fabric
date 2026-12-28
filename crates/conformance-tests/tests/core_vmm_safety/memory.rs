//! Contracts 1 and 5: the host takes memory of a guest only where the guest cannot miss it, and gives it back before anything uses it.

use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fabric_schema::arm64_state::{CORE_VMM_RAM_BASE_GPA, CORE_VMM_VIRTIO_MEM_BLOCK_BYTES};
use fabric_vmm::core_vmm::memory::BackendRam;
use fabric_vmm::core_vmm::virtio::{VirtioBalloonDevice, VirtioBlkDevice, VirtioMemDevice};
use fabric_vmm::core_vmm::{CoreVmmMemory, InMemoryRamPager, RemoteRamPager};

use crate::driver::{DISK_ERROR, DISK_OK, DISK_READ, DISK_WRITE, DRIVER_BYTES, Driver, Part, disk_header};

/// What the pages of a guest and of a balloon have, whatever the pages of the host.
const PAGE: u64 = 4_096;
const PAGE_16K: u64 = 16_384;
const PAGE_64K: u64 = 65_536;

const MUST_TELL_HOST: u64 = 1 << 0;
const INFLATE: u32 = 0;
const DEFLATE: u32 = 1;

const SECTOR: usize = 512;

/// Write to every page of the memory from `gpa` on what none of the 254 pages beside it has, and return it.
fn fill(mem: &CoreVmmMemory, gpa: u64, len: u64) -> Vec<u8> {
    let content: Vec<u8> = (gpa / PAGE..(gpa + len) / PAGE).flat_map(|page| [(page % 255) as u8 + 1; PAGE as usize]).collect();
    mem.write_guest(gpa, &content).unwrap();
    content
}

fn read(mem: &CoreVmmMemory, gpa: u64, len: u64) -> Vec<u8> {
    let mut content = vec![0; len as usize];
    mem.read_guest(gpa, &mut content).unwrap();
    content
}

/// What is in the memory of the host, without the page that a guest would get back by reading it.
fn in_host_memory(mem: &CoreVmmMemory, gpa: u64, len: u64) -> Vec<u8> {
    let BackendRam::Mock(ram) = mem.backend() else {
        panic!("memory without a hypervisor and without hotplug memory");
    };
    let at = (gpa - CORE_VMM_RAM_BASE_GPA) as usize;
    ram.lock().unwrap()[at..at + len as usize].to_vec()
}

/// Name `pages` to a queue of the balloon by their frame numbers.
fn tell(balloon: &mut Driver, queue: u32, pages: &[u64]) {
    let numbers: Vec<u8> = pages.iter().flat_map(|gpa| ((gpa / PAGE) as u32).to_le_bytes()).collect();
    balloon.request(queue, &[Part::Give(&numbers)]);
}

fn balloon(mem: &Arc<CoreVmmMemory>, slot: u32) -> Driver {
    Driver::bind(mem, slot, Box::new(VirtioBalloonDevice::default()), MUST_TELL_HOST).unwrap()
}

/// Contract 1: without `VIRTIO_BALLOON_F_MUST_TELL_HOST` a guest would use a page again that the host has taken.
#[test]
fn a_driver_that_does_not_tell_the_host_gets_no_balloon() {
    let mem = CoreVmmMemory::new_mock(DRIVER_BYTES as usize);
    let bind = |accepts| Driver::bind(&mem, 0, Box::new(VirtioBalloonDevice::default()), accepts);
    assert!(bind(0).is_none());
    assert!(bind(!MUST_TELL_HOST).is_none());
    assert!(bind(MUST_TELL_HOST).is_some());
}

/// Contract 1: the frame numbers count from address zero, and a page of the host can hold several pages of the balloon.
#[test]
fn the_host_takes_a_page_of_its_own_once_the_guest_has_given_all_of_it() {
    for host_page in [PAGE, PAGE_16K, PAGE_64K] {
        let ram = DRIVER_BYTES + 3 * host_page;
        let mem = CoreVmmMemory::new_mock_with_host_page_size(ram as usize, 0, host_page);
        let mut balloon = balloon(&mem, 0);
        let before = CORE_VMM_RAM_BASE_GPA + DRIVER_BYTES;
        let frame = before + host_page;
        let content = fill(&mem, before, 3 * host_page);
        let (first, rest) = content.split_at(host_page as usize);
        let (own, last) = rest.split_at(host_page as usize);
        let pages: Vec<u64> = (frame..frame + host_page).step_by(PAGE as usize).collect();

        let (final_page, others) = pages.split_last().unwrap();
        for page in others {
            tell(&mut balloon, INFLATE, &[*page]);
            // The same page twice is still one page.
            tell(&mut balloon, INFLATE, &[*page]);
            assert!(!mem.is_frame_reclaimed(frame));
            assert_eq!(read(&mem, frame, host_page), own, "the guest uses the other pages, of {host_page} bytes");
        }
        tell(&mut balloon, INFLATE, &[*final_page]);
        assert!(mem.is_frame_reclaimed(frame), "all of {host_page} bytes");
        assert_eq!(in_host_memory(&mem, before, host_page), first);
        assert_eq!(in_host_memory(&mem, frame, host_page), vec![0; host_page as usize]);
        assert_eq!(in_host_memory(&mem, frame + host_page, host_page), last);

        // One page back brings the frame back, before the guest writes to it.
        tell(&mut balloon, DEFLATE, &[pages[0]]);
        assert!(!mem.is_frame_reclaimed(frame));
        let written = fill(&mem, pages[0], PAGE);
        if others.is_empty() {
            continue;
        }
        tell(&mut balloon, INFLATE, &pages[1..]);
        assert_eq!(read(&mem, pages[0], PAGE), written, "the first page is in use");
        tell(&mut balloon, INFLATE, &pages[..1]);
        assert!(mem.is_frame_reclaimed(frame));
    }
}

/// Contract 1: hotplug memory lies apart from base memory, and only what is plugged is there to give.
#[test]
fn a_balloon_and_hotplug_memory_agree_on_what_is_there() {
    const BLOCK: u64 = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES;
    const PLUG: u16 = 0;
    const UNPLUG: u16 = 1;
    const ACK: u16 = 0;
    /// Where the configuration has the size of what is plugged.
    const PLUGGED: u64 = 40;
    let mem = CoreVmmMemory::new_mock_with_host_page_size(2 * DRIVER_BYTES as usize, 3 * BLOCK as usize, PAGE_16K);
    let base = mem.hotplug_base_gpa();
    let mut hotplug = Driver::bind(&mem, 0, Box::new(VirtioMemDevice::new(base, 3 * BLOCK, BLOCK)), !0).unwrap();
    let mut balloon = balloon(&mem, 1);
    let mut change = |kind: u16, block: u64| {
        let mut request = [0; 24];
        request[..2].copy_from_slice(&kind.to_le_bytes());
        request[8..16].copy_from_slice(&(base + block * BLOCK).to_le_bytes());
        request[16..18].copy_from_slice(&1u16.to_le_bytes());
        let answer = hotplug.request(0, &[Part::Give(&request), Part::Take(16)]);
        assert_eq!(answer[..2], ACK.to_le_bytes());
        hotplug.config_u64(PLUGGED)
    };
    let frame = |block: u64| base + block * BLOCK + PAGE_16K;
    let pages = |block| (frame(block)..frame(block) + PAGE_16K).step_by(PAGE as usize).collect::<Vec<_>>();

    assert_eq!(change(PLUG, 1), BLOCK);
    let content = fill(&mem, frame(1) - PAGE_16K, 3 * PAGE_16K);
    tell(&mut balloon, INFLATE, &pages(1));
    assert!(mem.is_frame_reclaimed(frame(1)));
    let (around, taken) = (PAGE_16K as usize, 2 * PAGE_16K as usize);
    assert_eq!(read(&mem, frame(1) - PAGE_16K, PAGE_16K), content[..around]);
    assert_eq!(read(&mem, frame(1) + PAGE_16K, PAGE_16K), content[taken..]);
    for unplugged in [0, 2] {
        tell(&mut balloon, INFLATE, &pages(unplugged));
        assert!(!mem.is_frame_reclaimed(frame(unplugged)));
    }

    // What is unplugged is no page of the balloon any more, and is empty when it comes back.
    assert_eq!(change(UNPLUG, 1), 0);
    assert!(!mem.is_frame_reclaimed(frame(1)));
    assert_eq!(change(PLUG, 1), BLOCK);
    assert_eq!(read(&mem, base + BLOCK, BLOCK), vec![0; BLOCK as usize]);
}

/// A pager that does not give one page back.
#[derive(Default)]
struct Pager {
    pages: InMemoryRamPager,
    /// Address zero is no guest memory.
    lost: AtomicU64,
}

impl RemoteRamPager for Pager {
    fn store_4kb_page(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
        self.pages.store_4kb_page(gpa, data)
    }

    fn load_4kb_page(&self, gpa: u64) -> Result<Vec<u8>, String> {
        if self.lost.load(Ordering::Relaxed) == gpa {
            return Err(format!("the page at {gpa:#x} is lost"));
        }
        self.pages.load_4kb_page(gpa)
    }
}

/// Memory with a pager, whose `granules` after those of a driver begin at the address that this returns.
fn paged(granule: u64, granules: u64) -> (Arc<CoreVmmMemory>, Arc<Pager>, u64) {
    let mem = CoreVmmMemory::new_mock_with_host_page_size((DRIVER_BYTES + granules * granule) as usize, 0, granule);
    let pager = Arc::new(Pager::default());
    mem.attach_pager(pager.clone()).unwrap();
    (mem, pager, CORE_VMM_RAM_BASE_GPA + DRIVER_BYTES)
}

/// Contract 5: a request of the guest can name memory that is out. The device sees what the guest wrote there, and changes nothing beside its buffer.
#[test]
fn a_device_never_uses_a_page_that_is_out() {
    for granule in [PAGE, PAGE_16K] {
        let (mem, pager, given) = paged(granule, 2);
        let taken = given + granule;
        let mut content = fill(&mem, given, 2 * granule);
        let mut disk = tempfile::tempfile().unwrap();
        disk.write_all(&[0xd1; 2 * SECTOR]).unwrap();
        let mut driver = Driver::bind(&mem, 0, Box::new(VirtioBlkDevice::new(disk.try_clone().unwrap(), false).unwrap()), 0).unwrap();
        // Both buffers lie in the last page of their granule.
        let at = (granule - PAGE) as usize + SECTOR;
        for out in [given, taken] {
            mem.evict_page(out).unwrap();
        }
        assert_eq!(in_host_memory(&mem, given, 2 * granule), vec![0; 2 * granule as usize]);

        // If a part of the granule does not come back, none of it does, and the disk is not written.
        pager.lost.store(given, Ordering::Relaxed);
        let write = disk_header(DISK_WRITE, 0);
        let write = [Part::Give(&write), Part::GiveAt(given + at as u64, SECTOR), Part::Take(1)];
        assert_eq!(driver.request(0, &write), [DISK_ERROR]);
        assert!(mem.is_page_evicted(given + at as u64));
        assert_eq!(in_host_memory(&mem, given, granule), vec![0; granule as usize]);

        pager.lost.store(0, Ordering::Relaxed);
        assert_eq!(driver.request(0, &write), [DISK_OK]);
        let read_second = disk_header(DISK_READ, 1);
        let read_second = [Part::Give(&read_second), Part::TakeAt(taken + at as u64, SECTOR), Part::Take(1)];
        assert_eq!(driver.request(0, &read_second), [DISK_OK]);

        let mut stored = [0; 2 * SECTOR];
        disk.seek(SeekFrom::Start(0)).unwrap();
        disk.read_exact(&mut stored).unwrap();
        assert_eq!(stored[..SECTOR], content[at..at + SECTOR]);
        assert_eq!(stored[SECTOR..], [0xd1; SECTOR]);
        let into = granule as usize + at;
        content[into..into + SECTOR].fill(0xd1);
        assert_eq!(in_host_memory(&mem, given, 2 * granule), content, "granules of {granule} bytes");
    }
}

/// Contract 5: a passed-through device reads and writes any page at any time, and no fault tells the host.
#[test]
fn nothing_is_out_while_a_device_has_all_memory_pinned() {
    let (mem, pager, first) = paged(PAGE_16K, 3);
    let content = fill(&mem, first, 3 * PAGE_16K);
    let granules = [0, 1, 2].map(|index| first + index * PAGE_16K);
    for granule in granules {
        mem.evict_page(granule).unwrap();
    }

    // A device that would find a page missing is not attached, and paging goes on.
    pager.lost.store(granules[2] + PAGE, Ordering::Relaxed);
    assert!(mem.attach_iommu_pinned_device().is_err());
    pager.lost.store(0, Ordering::Relaxed);
    mem.fault_in_page(granules[0]).unwrap();
    mem.evict_page(granules[0]).unwrap();

    let device = mem.attach_iommu_pinned_device().unwrap();
    assert_eq!(in_host_memory(&mem, first, 3 * PAGE_16K), content);
    let another = mem.attach_iommu_pinned_device().unwrap();
    drop(device);
    for granule in granules {
        assert!(mem.evict_page(granule).is_err(), "a device is still there");
    }
    drop(another);
    mem.evict_page(first).unwrap();
}

/// Contract 5: the memory of a request stays while a device uses it, and the whole page of the host with it.
#[test]
fn a_page_stays_as_long_as_a_transfer_uses_it() {
    for granule in [PAGE, PAGE_16K] {
        let (mem, _, first) = paged(granule, 2);
        let content = fill(&mem, first, 2 * granule);
        // The last bytes of the first page, and one of the second.
        let transfer = mem.pin_range(first + granule - 8, 9).unwrap();
        let another = mem.pin_range(first + granule, 1).unwrap();
        for page in [first, first + granule] {
            assert!(mem.evict_page(page).is_err(), "granules of {granule} bytes");
        }
        drop(transfer);
        mem.evict_page(first).unwrap();
        assert!(mem.evict_page(first + granule).is_err(), "a transfer still uses it");
        drop(another);
        mem.evict_page(first + granule).unwrap();
        assert_eq!(read(&mem, first, 2 * granule), content);
    }
}

/// Contracts 1 and 5 together: a page that the balloon has is empty, so the pager must not keep it as the content of the guest. The same goes for a guest with a shadow, whose epochs need every page.
#[test]
fn a_page_leaves_by_one_way_at_a_time() {
    let (mem, _, frame) = paged(PAGE_16K, 1);
    let mut balloon = balloon(&mem, 0);
    let pages: Vec<u64> = (frame..frame + PAGE_16K).step_by(PAGE as usize).collect();
    tell(&mut balloon, INFLATE, &pages);
    assert!(mem.evict_page(frame).is_err());
    tell(&mut balloon, DEFLATE, &pages);
    mem.set_shadow_live_active(true);
    assert!(mem.evict_page(frame).is_err());
    mem.set_shadow_live_active(false);
    mem.set_wired_link_ok(false);
    assert!(mem.evict_page(frame).is_err());
    mem.set_wired_link_ok(true);
    mem.evict_page(frame).unwrap();
}
