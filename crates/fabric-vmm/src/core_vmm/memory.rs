//! Guest RAM abstraction over HVF/KVM/mock backends with DMA pinning (`pin_range`),
//! `shadow_live` eviction exclusion, and wired-only Level 0 remote RAM paging (`M21-3`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use fabric_schema::arm64_state::{
    CORE_VMM_RAM_BASE_GPA, CORE_VMM_VIRTIO_MEM_BASE_GPA, CORE_VMM_VIRTIO_MEM_BLOCK_BYTES,
};
#[cfg(unix)]
use vm_memory::GuestAddress;

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestAddress(pub u64);

#[cfg(not(unix))]
impl GuestAddress {
    pub const fn raw_value(self) -> u64 {
        self.0
    }
}

/// Trait backing evicted `4 KiB` guest RAM pages (in-memory for tests or `SwapStream` over `< 2 ms` wired links).
pub trait RemoteRamPager: Send + Sync {
    fn store_4kb_page(&self, gpa: u64, data: &[u8]) -> Result<(), String>;
    fn load_4kb_page(&self, gpa: u64) -> Result<Vec<u8>, String>;
}

/// Simple in-memory `RemoteRamPager` used for unit tests and local Level 0 paging probes.
#[derive(Debug, Default)]
pub struct InMemoryRamPager {
    pages: Mutex<BTreeMap<u64, Vec<u8>>>,
}

impl RemoteRamPager for InMemoryRamPager {
    fn store_4kb_page(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
        if data.len() != 4096 {
            return Err("expected 4096-byte page".into());
        }
        self.pages
            .lock()
            .map_err(|_| "pager lock".to_string())?
            .insert(gpa & !0xfff, data.to_vec());
        Ok(())
    }

    fn load_4kb_page(&self, gpa: u64) -> Result<Vec<u8>, String> {
        self.pages
            .lock()
            .map_err(|_| "pager lock".to_string())?
            .get(&(gpa & !0xfff))
            .cloned()
            .ok_or_else(|| format!("evicted page 0x{gpa:x} missing from pager"))
    }
}

/// Page size of the host that mock RAM stands for unless a test says otherwise.
const MOCK_HOST_PAGE_SIZE: u64 = 4096;

/// Underlying platform RAM owner.
pub enum BackendRam {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    Hvf(Arc<fabric_macos_ffi::hvf_vmm::HvfArm64Vm>),
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    Kvm(Arc<fabric_linux_ffi::kvm_vmm::KvmArm64Vm>),
    Mock(Arc<Mutex<Vec<u8>>>),
    MockWithHotplug {
        base: Arc<Mutex<Vec<u8>>>,
        hotplug: Arc<Mutex<Vec<u8>>>,
        hotplug_len: usize,
    },
}

/// Thread-safe guest physical memory manager enforcing DMA residency pinning and
/// `shadow_live` remote eviction exclusion.
pub struct CoreVmmMemory {
    backend: BackendRam,
    ram_base: u64,
    ram_len: usize,
    hotplug_base: u64,
    hotplug_len: usize,
    hotplug_plugged: Mutex<Vec<bool>>,
    host_page_size: u64,
    /// Host frames (by guest physical start address) whose backing the host has taken away for `virtio-balloon`.
    reclaimed_frames: Mutex<BTreeSet<u64>>,
    /// Pins, evicted granules and the eviction exclusions share one lock, so an eviction decides on the state that its fault-in, a pin or an exclusion change sees.
    paging: Mutex<PagingState>,
    pager: OnceLock<Arc<dyn RemoteRamPager>>,
    evicted_count: AtomicU64,
    fault_in_count: AtomicU64,
}

/// Everything that decides whether a granule may leave guest RAM.
struct PagingState {
    /// `4 KiB` guest pages that a DMA user holds, with the number of holders.
    pins: BTreeMap<u64, u32>,
    /// Start addresses of the evicted granules.
    evicted: BTreeSet<u64>,
    shadow_live: bool,
    /// Devices attached whose IOMMU pins guest RAM (`vfio-pci` of a `node-bound` lease).
    iommu_attachments: u32,
    wired_link_ok: bool,
}

/// RAII DMA pin guard preventing remote eviction while virtio reads/writes `[start, start+len)`.
pub struct DmaPinGuard<'a> {
    mem: &'a CoreVmmMemory,
    first_page: u64,
    last_page: u64,
}

impl Drop for DmaPinGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.mem.state();
        let mut p = self.first_page;
        while p <= self.last_page {
            if let Some(c) = state.pins.get_mut(&p) {
                if *c <= 1 {
                    state.pins.remove(&p);
                } else {
                    *c -= 1;
                }
            }
            p = p.saturating_add(4096);
        }
    }
}

/// RAII record that a device whose IOMMU pins guest RAM is attached: no granule is evicted while it lives.
pub struct IommuPinGuard {
    mem: Arc<CoreVmmMemory>,
}

impl Drop for IommuPinGuard {
    fn drop(&mut self) {
        let mut state = self.mem.state();
        state.iommu_attachments -= 1;
    }
}

impl CoreVmmMemory {
    pub fn from_backend(backend: BackendRam, ram_base: u64, ram_len: usize) -> Arc<Self> {
        Self::from_backend_with_hotplug(backend, ram_base, ram_len, 0)
    }

    pub fn from_backend_with_hotplug(
        backend: BackendRam,
        ram_base: u64,
        ram_len: usize,
        hotplug_len: usize,
    ) -> Arc<Self> {
        let host_page_size = match &backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.host_page_size(),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.host_page_size(),
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => MOCK_HOST_PAGE_SIZE,
        };
        Self::with_host_page_size(backend, ram_base, ram_len, hotplug_len, host_page_size)
    }

    fn with_host_page_size(
        backend: BackendRam,
        ram_base: u64,
        ram_len: usize,
        hotplug_len: usize,
        host_page_size: u64,
    ) -> Arc<Self> {
        let hp_blocks = hotplug_len / (CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize);
        Arc::new(Self {
            backend,
            ram_base,
            ram_len,
            hotplug_base: CORE_VMM_VIRTIO_MEM_BASE_GPA,
            hotplug_len,
            hotplug_plugged: Mutex::new(vec![false; hp_blocks]),
            host_page_size,
            reclaimed_frames: Mutex::new(BTreeSet::new()),
            paging: Mutex::new(PagingState {
                pins: BTreeMap::new(),
                evicted: BTreeSet::new(),
                shadow_live: false,
                iommu_attachments: 0,
                wired_link_ok: true,
            }),
            pager: OnceLock::new(),
            evicted_count: AtomicU64::new(0),
            fault_in_count: AtomicU64::new(0),
        })
    }

    pub fn new_mock(ram_len: usize) -> Arc<Self> {
        Self::from_backend(
            BackendRam::Mock(Arc::new(Mutex::new(vec![0u8; ram_len]))),
            CORE_VMM_RAM_BASE_GPA,
            ram_len,
        )
    }

    pub fn new_mock_with_hotplug(ram_len: usize, hotplug_len: usize) -> Arc<Self> {
        Self::from_backend_with_hotplug(
            BackendRam::MockWithHotplug {
                base: Arc::new(Mutex::new(vec![0u8; ram_len])),
                hotplug: Arc::new(Mutex::new(vec![0u8; hotplug_len])),
                hotplug_len,
            },
            CORE_VMM_RAM_BASE_GPA,
            ram_len,
            hotplug_len,
        )
    }

    /// Mock RAM of a host whose page is `host_page_size` bytes (a power of two, at least `4 KiB`), with a `virtio-mem` region of `hotplug_len` bytes.
    pub fn new_mock_with_host_page_size(
        ram_len: usize,
        hotplug_len: usize,
        host_page_size: u64,
    ) -> Arc<Self> {
        assert!(host_page_size.is_power_of_two() && host_page_size >= 4096);
        let backend = if hotplug_len == 0 {
            BackendRam::Mock(Arc::new(Mutex::new(vec![0u8; ram_len])))
        } else {
            BackendRam::MockWithHotplug {
                base: Arc::new(Mutex::new(vec![0u8; ram_len])),
                hotplug: Arc::new(Mutex::new(vec![0u8; hotplug_len])),
                hotplug_len,
            }
        };
        Self::with_host_page_size(backend, CORE_VMM_RAM_BASE_GPA, ram_len, hotplug_len, host_page_size)
    }

    pub fn hotplug_base_gpa(&self) -> u64 {
        self.hotplug_base
    }

    pub fn hotplug_len(&self) -> usize {
        self.hotplug_len
    }

    /// Let the guest read the first `len` bytes of `file` at `gpa`, without a copy in its own memory.
    ///
    /// # Errors
    ///
    /// If the hypervisor refuses.
    pub fn map_image(&self, gpa: u64, file: &File, len: usize) -> Result<(), String> {
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.map_image(gpa, file, len),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.map_image(gpa, file, len),
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => {
                Err(format!("no guest to see {len} bytes of {file:?} at {gpa:#x}"))
            }
        }
    }

    /// Make the contents of `file`, which nothing may ever change, the base memory of a guest that does not run yet, and share what it does not write to with other guests that have it. Returns `false` if this hypervisor has no way to do that.
    ///
    /// # Errors
    ///
    /// If the file does not fit the memory. The guest cannot run then.
    pub fn map_base_ram(&self, file: &File) -> Result<bool, String> {
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(_) => Ok(false),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.map_ram(file).map(|()| true),
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => Err(format!("no guest to have {file:?} as its memory")),
        }
    }

    /// Let the guest read `content` at `gpa`, in memory of its own.
    ///
    /// # Errors
    ///
    /// If the hypervisor refuses.
    pub fn map_content(&self, gpa: u64, content: &[u8]) -> Result<(), String> {
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.map_content(gpa, content),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.map_content(gpa, content),
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => {
                Err(format!("no guest to see {} bytes at {gpa:#x}", content.len()))
            }
        }
    }

    pub fn hotplug_plugged_bitmap(&self) -> Vec<bool> {
        self.hotplug_plugged
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Plug a `2 MiB`-aligned slice of the secondary `virtio-mem` region.
    pub fn plug_hotplug_range(&self, gpa: u64, len: usize) -> Result<(), String> {
        let off = gpa
            .checked_sub(self.hotplug_base)
            .ok_or_else(|| format!("hotplug GPA 0x{gpa:x} below base"))? as usize;
        if len == 0 || off + len > self.hotplug_len {
            return Err(format!("invalid hotplug plug range 0x{gpa:x}+{len}"));
        }
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.plug_hotplug_range(gpa, len)?,
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.plug_hotplug_range(gpa, len)?,
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => {
                let _ = gpa;
            }
        }
        let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
        if let Ok(mut bm) = self.hotplug_plugged.lock() {
            let b0 = off / bs;
            let b1 = (off + len) / bs;
            let end = b1.min(bm.len());
            for slot in &mut bm[b0..end] {
                *slot = true;
            }
        }
        Ok(())
    }

    /// Unplug and reclaim a `2 MiB`-aligned slice of the secondary `virtio-mem` region.
    pub fn unplug_hotplug_range(&self, gpa: u64, len: usize) -> Result<(), String> {
        let off = gpa
            .checked_sub(self.hotplug_base)
            .ok_or_else(|| format!("hotplug GPA 0x{gpa:x} below base"))? as usize;
        if len == 0 || off + len > self.hotplug_len {
            return Err(format!("invalid hotplug unplug range 0x{gpa:x}+{len}"));
        }
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.unplug_hotplug_range(gpa, len)?,
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.unplug_hotplug_range(gpa, len)?,
            BackendRam::Mock(_) => {}
            BackendRam::MockWithHotplug { hotplug, .. } => {
                if let Ok(mut g) = hotplug.lock() {
                    g[off..off + len].fill(0);
                }
            }
        }
        let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
        if let Ok(mut bm) = self.hotplug_plugged.lock() {
            let b0 = off / bs;
            let b1 = (off + len) / bs;
            let end = b1.min(bm.len());
            for slot in &mut bm[b0..end] {
                *slot = false;
            }
        }
        // The unplug took the backing of the range, which includes any frame that `virtio-balloon` had taken.
        if let Ok(mut reclaimed) = self.reclaimed_frames.lock() {
            reclaimed.retain(|&f| f < gpa || f >= gpa + len as u64);
        }
        Ok(())
    }

    /// Size of one page of the host, which is the granule in which the host takes memory back from the guest.
    pub fn host_page_size(&self) -> u64 {
        self.host_page_size
    }

    /// The start of the host frame that holds `gpa`, if the whole frame is guest RAM that the host may reclaim: base RAM, or `virtio-mem` blocks that are plugged. A frame that is only partly inside such memory is not reclaimable.
    pub fn reclaimable_frame_containing(&self, gpa: u64) -> Option<u64> {
        let frame = gpa & !(self.host_page_size - 1);
        let end = frame.checked_add(self.host_page_size)?;
        if frame >= self.ram_base && end <= self.ram_base + self.ram_len as u64 {
            return Some(frame);
        }
        if self.hotplug_len > 0
            && frame >= self.hotplug_base
            && end <= self.hotplug_base + self.hotplug_len as u64
        {
            let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES;
            let first = (frame - self.hotplug_base) / bs;
            let last = (end - 1 - self.hotplug_base) / bs;
            let plugged = self.hotplug_plugged.lock().ok()?;
            let all = (first..=last).all(|b| plugged.get(b as usize).copied().unwrap_or(false));
            return all.then_some(frame);
        }
        None
    }

    /// Take the backing of the host frame that starts at `frame_gpa` away from the guest (`virtio-balloon` inflate of every `4 KiB` page in it). The contents of the frame are lost until [`Self::restore_host_frame`].
    pub fn reclaim_host_frame(&self, frame_gpa: u64) -> Result<(), String> {
        if self.reclaimable_frame_containing(frame_gpa) != Some(frame_gpa) {
            return Err(format!(
                "0x{frame_gpa:x} is not a host frame of reclaimable guest RAM"
            ));
        }
        let len = self.host_page_size as usize;
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.reclaim_host_frame(frame_gpa, len)?,
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.reclaim_host_frame(frame_gpa, len)?,
            BackendRam::Mock(buf) => {
                let off = (frame_gpa - self.ram_base) as usize;
                buf.lock().map_err(|_| "mock ram lock".to_string())?[off..off + len].fill(0);
            }
            BackendRam::MockWithHotplug { base, hotplug, .. } => {
                if frame_gpa >= self.hotplug_base {
                    let off = (frame_gpa - self.hotplug_base) as usize;
                    hotplug.lock().map_err(|_| "mock hp lock".to_string())?[off..off + len].fill(0);
                } else {
                    let off = (frame_gpa - self.ram_base) as usize;
                    base.lock().map_err(|_| "mock ram lock".to_string())?[off..off + len].fill(0);
                }
            }
        }
        self.reclaimed_frames
            .lock()
            .map_err(|_| "reclaimed lock".to_string())?
            .insert(frame_gpa);
        Ok(())
    }

    /// Give the host frame at `frame_gpa` back to the guest before the guest uses it again (`virtio-balloon` deflate, which the driver announces first because `VIRTIO_BALLOON_F_MUST_TELL_HOST` is negotiated). Returns whether the frame had been reclaimed.
    pub fn restore_host_frame(&self, frame_gpa: u64) -> Result<bool, String> {
        let mut reclaimed = self
            .reclaimed_frames
            .lock()
            .map_err(|_| "reclaimed lock".to_string())?;
        if !reclaimed.contains(&frame_gpa) {
            return Ok(false);
        }
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.restore_host_frame(frame_gpa, self.host_page_size as usize)?,
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(_) => {}
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => {}
        }
        reclaimed.remove(&frame_gpa);
        Ok(true)
    }

    /// Give every reclaimed host frame back (`virtio-balloon` device reset: the driver that held the frames is gone).
    pub fn restore_all_reclaimed_frames(&self) -> Result<usize, String> {
        let frames: Vec<u64> = self
            .reclaimed_frames
            .lock()
            .map_err(|_| "reclaimed lock".to_string())?
            .iter()
            .copied()
            .collect();
        let n = frames.len();
        for frame in frames {
            self.restore_host_frame(frame)?;
        }
        Ok(n)
    }

    pub fn is_frame_reclaimed(&self, frame_gpa: u64) -> bool {
        self.reclaimed_frames
            .lock()
            .is_ok_and(|s| s.contains(&frame_gpa))
    }

    /// Return `true` if `gpa` lies inside base RAM or the secondary `virtio-mem` region.
    fn in_any_ram(&self, gpa: u64, end: u64) -> bool {
        let in_base = gpa >= self.ram_base && end < self.ram_base + self.ram_len as u64;
        let in_hp = self.hotplug_len > 0
            && gpa >= self.hotplug_base
            && end < self.hotplug_base + self.hotplug_len as u64;
        in_base || in_hp
    }

    pub fn backend(&self) -> &BackendRam {
        &self.backend
    }

    pub fn ram_base(&self) -> GuestAddress {
        GuestAddress(self.ram_base)
    }

    pub fn ram_base_gpa(&self) -> u64 {
        self.ram_base
    }

    pub fn ram_len(&self) -> usize {
        self.ram_len
    }

    /// The paging state. Its fields stay consistent at every await-free step, so a lock that a panicking thread poisoned is still usable.
    fn state(&self) -> MutexGuard<'_, PagingState> {
        self.paging.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Give the memory the pager that holds its evicted pages. Errors when one is attached already.
    pub fn attach_pager(&self, pager: Arc<dyn RemoteRamPager>) -> Result<(), String> {
        self.pager
            .set(pager)
            .map_err(|_| "a remote RAM pager is attached already".to_string())
    }

    fn pager(&self) -> Result<&Arc<dyn RemoteRamPager>, String> {
        self.pager.get().ok_or_else(|| "no remote RAM pager is attached".to_string())
    }

    /// Set whether `shadow_live` is active. Waits for an eviction in progress, and no eviction starts while it is.
    pub fn set_shadow_live_active(&self, active: bool) {
        self.state().shadow_live = active;
    }

    /// Set whether the link to the pager is a wired link; no granule is evicted over any other.
    pub fn set_wired_link_ok(&self, ok: bool) {
        self.state().wired_link_ok = ok;
    }

    pub fn evicted_count(&self) -> u64 {
        self.evicted_count.load(Ordering::Relaxed)
    }

    pub fn fault_in_count(&self) -> u64 {
        self.fault_in_count.load(Ordering::Relaxed)
    }

    /// Number of granules that are out of guest RAM now.
    pub fn evicted_page_count(&self) -> usize {
        self.state().evicted.len()
    }

    /// Bytes of the unit in which guest RAM leaves and returns: the host page on a Linux host, and the IPA granule of the hypervisor on macOS (a `16 KiB` granule must go and come back whole, since the hypervisor cannot map or unmap a part of it). Never below `4 KiB`.
    pub fn paging_granule(&self) -> u64 {
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.ipa_granule_bytes(),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.host_page_size(),
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => self.host_page_size,
        }
    }

    /// Record that a device whose IOMMU pins guest RAM is about to attach (`vfio-pci` of a `node-bound` lease).
    ///
    /// The exclusion is set first and every evicted granule is faulted in before this returns, all under the paging lock, so the device never sees a page that is out and no granule goes out while the guard lives. On a pager error nothing stays attached.
    pub fn attach_iommu_pinned_device(self: &Arc<Self>) -> Result<IommuPinGuard, String> {
        let mut state = self.state();
        state.iommu_attachments += 1;
        let evicted: Vec<u64> = state.evicted.iter().copied().collect();
        for base in evicted {
            if let Err(e) = self.fault_in_locked(&mut state, base) {
                state.iommu_attachments -= 1;
                return Err(e);
            }
        }
        drop(state);
        Ok(IommuPinGuard { mem: Arc::clone(self) })
    }

    /// Pin `[gpa, gpa + len)` in guest RAM so remote RAM eviction skips DMA-active pages.
    ///
    /// A granule of the range that is evicted is faulted in first, before the pin is taken, so a DMA user never reads or writes a page that is out. Errors when that fault-in fails.
    pub fn pin_range(&self, gpa: u64, len: usize) -> Result<DmaPinGuard<'_>, String> {
        if len == 0 {
            return Ok(DmaPinGuard {
                mem: self,
                first_page: 1,
                last_page: 0,
            });
        }
        let end = gpa
            .checked_add(len as u64 - 1)
            .ok_or_else(|| "pin_range overflow".to_string())?;
        if !self.in_any_ram(gpa, end) {
            return Err(format!("pin_range 0x{gpa:x}+{len} out of guest RAM"));
        }
        let first = gpa & !0xfff;
        let last = end & !0xfff;
        let granule = self.paging_granule();
        let mut state = self.state();
        let mut base = gpa & !(granule - 1);
        while base <= end {
            if state.evicted.contains(&base) {
                self.fault_in_locked(&mut state, base)?;
            }
            base += granule;
        }
        let mut p = first;
        while p <= last {
            *state.pins.entry(p).or_insert(0) += 1;
            p = p.saturating_add(4096);
        }
        Ok(DmaPinGuard {
            mem: self,
            first_page: first,
            last_page: last,
        })
    }

    /// Read guest RAM through its pin, so no granule of the range is evicted meanwhile.
    pub fn read_guest(&self, gpa: u64, out: &mut [u8]) -> Result<(), String> {
        let _pin = self.pin_range(gpa, out.len())?;
        self.read_raw(gpa, out)
    }

    /// Read guest RAM without a pin. The caller holds the paging lock or a pin, or does not mind that the range may go out.
    fn read_raw(&self, gpa: u64, out: &mut [u8]) -> Result<(), String> {
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.read_guest(gpa, out),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.read_guest(gpa, out),
            BackendRam::Mock(buf) => {
                let off = (gpa - self.ram_base) as usize;
                let g = buf.lock().map_err(|_| "mock ram lock".to_string())?;
                out.copy_from_slice(&g[off..off + out.len()]);
                Ok(())
            }
            BackendRam::MockWithHotplug { base, hotplug, hotplug_len } => {
                if gpa >= self.hotplug_base && gpa < self.hotplug_base + *hotplug_len as u64 {
                    let off = (gpa - self.hotplug_base) as usize;
                    let g = hotplug.lock().map_err(|_| "mock hp lock".to_string())?;
                    out.copy_from_slice(&g[off..off + out.len()]);
                } else {
                    let off = (gpa - self.ram_base) as usize;
                    let g = base.lock().map_err(|_| "mock ram lock".to_string())?;
                    out.copy_from_slice(&g[off..off + out.len()]);
                }
                Ok(())
            }
        }
    }

    pub fn write_guest(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
        let _pin = self.pin_range(gpa, data.len())?;
        self.write_raw(gpa, data)
    }

    /// Write guest RAM without a pin; see [`Self::read_raw`].
    fn write_raw(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.write_guest(gpa, data),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.write_guest(gpa, data),
            BackendRam::Mock(buf) => {
                let off = (gpa - self.ram_base) as usize;
                let mut g = buf.lock().map_err(|_| "mock ram lock".to_string())?;
                g[off..off + data.len()].copy_from_slice(data);
                Ok(())
            }
            BackendRam::MockWithHotplug { base, hotplug, hotplug_len } => {
                if gpa >= self.hotplug_base && gpa < self.hotplug_base + *hotplug_len as u64 {
                    let off = (gpa - self.hotplug_base) as usize;
                    let mut g = hotplug.lock().map_err(|_| "mock hp lock".to_string())?;
                    g[off..off + data.len()].copy_from_slice(data);
                } else {
                    let off = (gpa - self.ram_base) as usize;
                    let mut g = base.lock().map_err(|_| "mock ram lock".to_string())?;
                    g[off..off + data.len()].copy_from_slice(data);
                }
                Ok(())
            }
        }
    }

    /// Evict the granule that holds `gpa` to the pager (see [`Self::paging_granule`]).
    ///
    /// Errors, leaving the granule in place, when the link is not wired, `shadow_live` is active, a device whose IOMMU pins guest RAM is attached, any page of the granule is DMA-pinned or reclaimed by `virtio-balloon`, the granule is already out, or it is not inside base RAM.
    pub fn evict_page(&self, gpa: u64) -> Result<(), String> {
        let pager = self.pager()?;
        let granule = self.paging_granule();
        let base = gpa & !(granule - 1);
        let mut state = self.state();
        if !state.wired_link_ok {
            return Err("Level 0 remote RAM paging restricted strictly to wired < 2 ms links".into());
        }
        if state.shadow_live {
            return Err("remote RAM eviction excluded while shadow_live is active".into());
        }
        if state.iommu_attachments > 0 {
            return Err("remote RAM eviction excluded while a device that the IOMMU pins guest RAM for is attached".into());
        }
        if base < self.ram_base || base + granule > self.ram_base + self.ram_len as u64 {
            return Err(format!("granule 0x{base:x} is not inside base RAM"));
        }
        if state.evicted.contains(&base) {
            return Err(format!("granule 0x{base:x} is evicted already"));
        }
        if state.pins.range(base..base + granule).next().is_some() {
            return Err(format!("granule 0x{base:x} is DMA-pinned; refusing eviction"));
        }
        if self.is_frame_reclaimed(base & !(self.host_page_size - 1)) {
            return Err(format!("granule 0x{base:x} was taken by virtio-balloon; refusing eviction"));
        }
        let mut data = vec![0u8; granule as usize];
        self.read_raw(base, &mut data)?;
        for (i, piece) in data.as_chunks::<4096>().0.iter().enumerate() {
            pager.store_4kb_page(base + (i as u64) * 4096, piece)?;
        }
        self.backend_evict_granule(base)?;
        state.evicted.insert(base);
        self.evicted_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Fault in the granule that holds `gpa` if it is evicted; nothing happens when it is in.
    ///
    /// Every page of the granule is loaded from the pager before the guest sees any of it, so a pager error leaves the granule out.
    pub fn fault_in_page(&self, gpa: u64) -> Result<(), String> {
        let base = gpa & !(self.paging_granule() - 1);
        let mut state = self.state();
        self.fault_in_locked(&mut state, base)
    }

    /// Evict the granule that holds `gpa`, fault it in again, and say whether the 4 KiB page at `gpa` came back with what was written to it before. The page has its old content afterwards, also when the granule could not leave.
    ///
    /// Only for a page that nothing else writes meanwhile, as in a VM that is paused.
    ///
    /// # Errors
    ///
    /// Those of [`Self::evict_page`] and [`Self::fault_in_page`].
    pub fn round_trip_page(&self, gpa: u64) -> Result<bool, String> {
        const MARKER: &[u8] = b"FABRIC_L0_PAGE_ROUNDTRIP_OK_2026";
        let mut original = [0; 4096];
        self.read_guest(gpa, &mut original)?;
        let mut marked = original;
        marked[..MARKER.len()].copy_from_slice(MARKER);
        self.write_guest(gpa, &marked)?;
        let returned = self.evict_page(gpa).and_then(|()| self.fault_in_page(gpa)).and_then(|()| {
            let mut returned = [0; 4096];
            self.read_guest(gpa, &mut returned)?;
            Ok(returned == marked)
        });
        self.write_guest(gpa, &original)?;
        returned
    }

    fn fault_in_locked(&self, state: &mut PagingState, base: u64) -> Result<(), String> {
        if !state.evicted.contains(&base) {
            return Ok(());
        }
        let granule = self.paging_granule();
        let pager = self.pager()?;
        let mut data = Vec::with_capacity(granule as usize);
        for i in 0..granule / 4096 {
            let piece = pager.load_4kb_page(base + i * 4096)?;
            if piece.len() != 4096 {
                return Err(format!("pager returned {} bytes for page 0x{:x}", piece.len(), base + i * 4096));
            }
            data.extend_from_slice(&piece);
        }
        self.backend_fault_in_granule(base, &data)?;
        state.evicted.remove(&base);
        self.fault_in_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Take the backing of one granule away so that the next guest access faults.
    fn backend_evict_granule(&self, base: u64) -> Result<(), String> {
        let granule = self.paging_granule() as usize;
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.evict_granule(base),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.evict_host_page(base),
            BackendRam::Mock(buf) | BackendRam::MockWithHotplug { base: buf, .. } => {
                let off = (base - self.ram_base) as usize;
                let mut g = buf.lock().map_err(|_| "mock ram lock".to_string())?;
                g[off..off + granule].fill(0);
                Ok(())
            }
        }
    }

    /// Put the whole content of one granule back, as one step for the guest.
    fn backend_fault_in_granule(&self, base: u64, data: &[u8]) -> Result<(), String> {
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.fault_in_granule(base, data),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.resolve_uffd_page(base, data),
            BackendRam::Mock(buf) | BackendRam::MockWithHotplug { base: buf, .. } => {
                let off = (base - self.ram_base) as usize;
                let mut g = buf.lock().map_err(|_| "mock ram lock".to_string())?;
                g[off..off + data.len()].copy_from_slice(data);
                Ok(())
            }
        }
    }

    /// Fault in every evicted granule before live migration cutover or snapshot (`M21-3`/`M21-4`); returns how many.
    pub fn prefault_all_evicted(&self) -> Result<usize, String> {
        let mut state = self.state();
        let evicted: Vec<u64> = state.evicted.iter().copied().collect();
        let n = evicted.len();
        for base in evicted {
            self.fault_in_locked(&mut state, base)?;
        }
        Ok(n)
    }

    /// Whether the granule that holds `gpa` is out of guest RAM.
    pub fn is_page_evicted(&self, gpa: u64) -> bool {
        let base = gpa & !(self.paging_granule() - 1);
        self.state().evicted.contains(&base)
    }

    pub fn read_u8(&self, gpa: u64) -> Result<u8, String> {
        let mut b = [0u8; 1];
        self.read_guest(gpa, &mut b)?;
        Ok(b[0])
    }

    pub fn read_u16(&self, gpa: u64) -> Result<u16, String> {
        let mut b = [0u8; 2];
        self.read_guest(gpa, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    pub fn read_u32(&self, gpa: u64) -> Result<u32, String> {
        let mut b = [0u8; 4];
        self.read_guest(gpa, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn read_u64(&self, gpa: u64) -> Result<u64, String> {
        let mut b = [0u8; 8];
        self.read_guest(gpa, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn write_u16(&self, gpa: u64, val: u16) -> Result<(), String> {
        self.write_guest(gpa, &val.to_le_bytes())
    }

    pub fn write_u32(&self, gpa: u64, val: u32) -> Result<(), String> {
        self.write_guest(gpa, &val.to_le_bytes())
    }

    pub fn write_u64(&self, gpa: u64, val: u64) -> Result<(), String> {
        self.write_guest(gpa, &val.to_le_bytes())
    }
}

#[cfg(test)]
mod paging_tests {
    use super::*;

    const GRANULE_16K: u64 = 16_384;

    /// A pager that refuses to load one chosen page, to prove that a granule comes back whole or not at all.
    #[derive(Default)]
    struct FlakyPager {
        inner: InMemoryRamPager,
        refuse_load: Mutex<Option<u64>>,
    }

    impl RemoteRamPager for FlakyPager {
        fn store_4kb_page(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
            self.inner.store_4kb_page(gpa, data)
        }
        fn load_4kb_page(&self, gpa: u64) -> Result<Vec<u8>, String> {
            if *self.refuse_load.lock().unwrap() == Some(gpa & !0xfff) {
                return Err(format!("pager refuses 0x{gpa:x}"));
            }
            self.inner.load_4kb_page(gpa)
        }
    }

    fn mem_with_pager(host_page_size: u64) -> (Arc<CoreVmmMemory>, Arc<FlakyPager>) {
        let mem = CoreVmmMemory::new_mock_with_host_page_size(256 * 1024, 0, host_page_size);
        let pager = Arc::new(FlakyPager::default());
        mem.attach_pager(pager.clone()).unwrap();
        (mem, pager)
    }

    fn fill(mem: &CoreVmmMemory, gpa: u64, len: usize, seed: u8) -> Vec<u8> {
        let data: Vec<u8> = (0..len).map(|i| seed.wrapping_add((i / 4096) as u8).wrapping_add(1)).collect();
        mem.write_guest(gpa, &data).unwrap();
        data
    }

    fn peek(mem: &CoreVmmMemory, gpa: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        mem.read_raw(gpa, &mut out).unwrap();
        out
    }

    #[test]
    fn pinning_a_range_faults_in_the_evicted_page_first() {
        let (mem, _pager) = mem_with_pager(4096);
        let gpa = CORE_VMM_RAM_BASE_GPA + 8192;
        let data = fill(&mem, gpa, 4096, 0x40);
        mem.evict_page(gpa).unwrap();
        assert!(peek(&mem, gpa, 4096).iter().all(|&b| b == 0));

        let guard = mem.pin_range(gpa + 100, 8).unwrap();
        assert!(!mem.is_page_evicted(gpa));
        assert_eq!(peek(&mem, gpa, 4096), data);
        assert!(mem.evict_page(gpa).is_err(), "the page is pinned now");
        drop(guard);
        mem.evict_page(gpa).unwrap();
    }

    #[test]
    fn a_page_that_makes_the_round_trip_keeps_its_content_also_when_it_cannot_leave() {
        let (mem, _pager) = mem_with_pager(4096);
        let gpa = CORE_VMM_RAM_BASE_GPA + 4096;
        let data = fill(&mem, gpa, 4096, 0x50);
        assert_eq!(mem.round_trip_page(gpa), Ok(true));
        assert_eq!((peek(&mem, gpa, 4096), mem.evicted_count(), mem.fault_in_count()), (data.clone(), 1, 1));

        let _pin = mem.pin_range(gpa, 1).unwrap();
        assert!(mem.round_trip_page(gpa).is_err());
        assert_eq!(peek(&mem, gpa, 4096), data);
    }

    #[test]
    fn reading_guest_memory_for_dma_sees_the_content_of_an_evicted_page() {
        let (mem, _pager) = mem_with_pager(4096);
        let gpa = CORE_VMM_RAM_BASE_GPA;
        let data = fill(&mem, gpa, 4096, 7);
        mem.evict_page(gpa).unwrap();
        let mut out = vec![0u8; 4096];
        mem.read_guest(gpa, &mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn a_pin_that_cannot_fault_the_page_in_fails_and_holds_nothing() {
        let (mem, pager) = mem_with_pager(4096);
        let gpa = CORE_VMM_RAM_BASE_GPA + 4096;
        fill(&mem, gpa, 4096, 1);
        mem.evict_page(gpa).unwrap();
        *pager.refuse_load.lock().unwrap() = Some(gpa);
        assert!(mem.pin_range(gpa, 16).is_err());
        assert!(mem.state().pins.is_empty());
        assert!(mem.is_page_evicted(gpa));
    }

    #[test]
    fn a_16_kib_granule_goes_out_and_comes_back_as_one() {
        let (mem, _pager) = mem_with_pager(GRANULE_16K);
        let base = CORE_VMM_RAM_BASE_GPA + GRANULE_16K;
        let data = fill(&mem, base, GRANULE_16K as usize, 0x10);
        // The page named is the third of the four.
        mem.evict_page(base + 2 * 4096).unwrap();
        for sub in 0..4 {
            assert!(mem.is_page_evicted(base + sub * 4096), "sub-page {sub}");
        }
        assert_eq!(mem.evicted_page_count(), 1);
        assert!(peek(&mem, base, GRANULE_16K as usize).iter().all(|&b| b == 0));

        mem.fault_in_page(base + 4096).unwrap();
        for sub in 0..4 {
            assert!(!mem.is_page_evicted(base + sub * 4096), "sub-page {sub}");
        }
        assert_eq!(peek(&mem, base, GRANULE_16K as usize), data);
        assert_eq!((mem.evicted_count(), mem.fault_in_count()), (1, 1));
    }

    #[test]
    fn a_16_kib_granule_whose_page_fails_to_load_stays_out_whole() {
        let (mem, pager) = mem_with_pager(GRANULE_16K);
        let base = CORE_VMM_RAM_BASE_GPA;
        fill(&mem, base, GRANULE_16K as usize, 0x20);
        mem.evict_page(base).unwrap();
        *pager.refuse_load.lock().unwrap() = Some(base + 3 * 4096);
        assert!(mem.fault_in_page(base).is_err());
        assert!(mem.is_page_evicted(base));
        assert!(peek(&mem, base, GRANULE_16K as usize).iter().all(|&b| b == 0), "no sub-page may reach the guest alone");
        *pager.refuse_load.lock().unwrap() = None;
        mem.fault_in_page(base).unwrap();
        assert!(!mem.is_page_evicted(base));
    }

    #[test]
    fn a_pinned_page_keeps_its_whole_16_kib_granule_in() {
        let (mem, _pager) = mem_with_pager(GRANULE_16K);
        let base = CORE_VMM_RAM_BASE_GPA;
        fill(&mem, base, GRANULE_16K as usize, 3);
        let pin = mem.pin_range(base + 3 * 4096, 1).unwrap();
        assert!(mem.evict_page(base).is_err());
        drop(pin);
        mem.evict_page(base).unwrap();
    }

    #[test]
    fn a_device_that_the_iommu_pins_ram_for_gets_every_evicted_page_back_and_stops_eviction() {
        let (mem, _pager) = mem_with_pager(4096);
        let pages: Vec<(u64, Vec<u8>)> = (0..3u64)
            .map(|i| {
                let gpa = CORE_VMM_RAM_BASE_GPA + i * 4096;
                (gpa, fill(&mem, gpa, 4096, 0x30 + i as u8))
            })
            .collect();
        for (gpa, _) in &pages {
            mem.evict_page(*gpa).unwrap();
        }
        assert_eq!(mem.evicted_page_count(), 3);

        let attachment = mem.attach_iommu_pinned_device().unwrap();
        assert_eq!(mem.evicted_page_count(), 0);
        for (gpa, data) in &pages {
            assert_eq!(&peek(&mem, *gpa, 4096), data);
            assert!(mem.evict_page(*gpa).is_err(), "no eviction while the device is attached");
        }
        let second = mem.attach_iommu_pinned_device().unwrap();
        drop(attachment);
        assert!(mem.evict_page(pages[0].0).is_err(), "one attachment is still there");
        drop(second);
        mem.evict_page(pages[0].0).unwrap();
    }

    #[test]
    fn an_attachment_that_cannot_bring_a_page_back_attaches_nothing() {
        let (mem, pager) = mem_with_pager(4096);
        let gpa = CORE_VMM_RAM_BASE_GPA;
        fill(&mem, gpa, 4096, 9);
        mem.evict_page(gpa).unwrap();
        *pager.refuse_load.lock().unwrap() = Some(gpa);
        assert!(mem.attach_iommu_pinned_device().is_err());
        assert_eq!(mem.state().iommu_attachments, 0);
        *pager.refuse_load.lock().unwrap() = None;
        mem.fault_in_page(gpa).unwrap();
        mem.evict_page(gpa).unwrap();
    }

    #[test]
    fn eviction_needs_a_pager_and_refuses_a_granule_that_is_out_or_outside_base_ram() {
        let bare = CoreVmmMemory::new_mock_with_host_page_size(64 * 1024, 4 * 1024 * 1024, 4096);
        assert!(bare.evict_page(CORE_VMM_RAM_BASE_GPA).is_err(), "no pager attached");
        bare.attach_pager(Arc::new(InMemoryRamPager::default())).unwrap();
        assert!(bare.attach_pager(Arc::new(InMemoryRamPager::default())).is_err());
        bare.evict_page(CORE_VMM_RAM_BASE_GPA).unwrap();
        assert!(bare.evict_page(CORE_VMM_RAM_BASE_GPA).is_err(), "already out");
        assert!(bare.evict_page(bare.hotplug_base_gpa()).is_err(), "virtio-mem is not evictable");
        assert!(bare.evict_page(CORE_VMM_RAM_BASE_GPA + 64 * 1024).is_err(), "past the end of RAM");
    }

    #[test]
    fn a_granule_that_virtio_balloon_took_is_not_evicted() {
        let (mem, _pager) = mem_with_pager(GRANULE_16K);
        let base = CORE_VMM_RAM_BASE_GPA;
        mem.reclaim_host_frame(base).unwrap();
        assert!(mem.evict_page(base).is_err());
    }
}
