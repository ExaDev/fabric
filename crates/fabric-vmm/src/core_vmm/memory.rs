//! Guest RAM abstraction over HVF/KVM/mock backends with DMA pinning (`pin_range`),
//! `shadow_live` eviction exclusion, and wired-only Level 0 remote RAM paging (`M21-3`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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
    pinned_pages: Mutex<BTreeMap<u64, u32>>,
    evicted_pages: Mutex<BTreeSet<u64>>,
    shadow_live_active: AtomicBool,
    wired_link_ok: AtomicBool,
    evicted_count: AtomicU64,
    fault_in_count: AtomicU64,
}

/// RAII DMA pin guard preventing remote eviction while virtio reads/writes `[start, start+len)`.
pub struct DmaPinGuard<'a> {
    mem: &'a CoreVmmMemory,
    first_page: u64,
    last_page: u64,
}

impl Drop for DmaPinGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut pins) = self.mem.pinned_pages.lock() {
            let mut p = self.first_page;
            while p <= self.last_page {
                if let Some(c) = pins.get_mut(&p) {
                    if *c <= 1 {
                        pins.remove(&p);
                    } else {
                        *c -= 1;
                    }
                }
                p = p.saturating_add(4096);
            }
        }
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
            pinned_pages: Mutex::new(BTreeMap::new()),
            evicted_pages: Mutex::new(BTreeSet::new()),
            shadow_live_active: AtomicBool::new(false),
            wired_link_ok: AtomicBool::new(true),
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

    pub fn set_shadow_live_active(&self, active: bool) {
        self.shadow_live_active.store(active, Ordering::SeqCst);
    }

    pub fn set_wired_link_ok(&self, ok: bool) {
        self.wired_link_ok.store(ok, Ordering::SeqCst);
    }

    pub fn evicted_count(&self) -> u64 {
        self.evicted_count.load(Ordering::Relaxed)
    }

    pub fn fault_in_count(&self) -> u64 {
        self.fault_in_count.load(Ordering::Relaxed)
    }

    pub fn evicted_page_count(&self) -> usize {
        self.evicted_pages.lock().map(|s| s.len()).unwrap_or(0)
    }

    /// Pin `[gpa, gpa + len)` in guest RAM so remote RAM eviction skips DMA-active pages.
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
        let mut pins = self
            .pinned_pages
            .lock()
            .map_err(|_| "pin lock poisoned".to_string())?;
        let mut p = first;
        while p <= last {
            *pins.entry(p).or_insert(0) += 1;
            p = p.saturating_add(4096);
        }
        Ok(DmaPinGuard {
            mem: self,
            first_page: first,
            last_page: last,
        })
    }

    pub fn read_guest(&self, gpa: u64, out: &mut [u8]) -> Result<(), String> {
        let _pin = self.pin_range(gpa, out.len())?;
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

    /// Evict one `4 KiB` guest RAM page to `pager` (wired `< 2 ms` links only; denied when
    /// pinned or while `shadow_live` is active).
    pub fn evict_4kb_page(&self, gpa: u64, pager: &dyn RemoteRamPager) -> Result<(), String> {
        if !self.wired_link_ok.load(Ordering::SeqCst) {
            return Err("Level 0 remote RAM paging restricted strictly to wired < 2 ms links".into());
        }
        if self.shadow_live_active.load(Ordering::SeqCst) {
            return Err("remote RAM eviction excluded while shadow_live is active".into());
        }
        let aligned = gpa & !0xfff;
        if self
            .pinned_pages
            .lock()
            .map_err(|_| "pin lock".to_string())?
            .contains_key(&aligned)
        {
            return Err(format!("page 0x{aligned:x} is DMA-pinned; refusing eviction"));
        }
        let mut page = vec![0u8; 4096];
        self.read_guest(aligned, &mut page)?;
        pager.store_4kb_page(aligned, &page)?;

        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => {
                let _ = vm.evict_4kb_subpage(aligned)?;
            }
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => {
                vm.evict_4kb_page(aligned)?;
            }
            BackendRam::Mock(buf) => {
                let off = (aligned - self.ram_base) as usize;
                let mut g = buf.lock().map_err(|_| "mock ram lock".to_string())?;
                g[off..off + 4096].fill(0);
            }
            BackendRam::MockWithHotplug { base, .. } => {
                let off = (aligned - self.ram_base) as usize;
                let mut g = base.lock().map_err(|_| "mock ram lock".to_string())?;
                g[off..off + 4096].fill(0);
            }
        }
        self.evicted_pages
            .lock()
            .map_err(|_| "evicted lock".to_string())?
            .insert(aligned);
        self.evicted_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Fault in a previously evicted `4 KiB` guest RAM page from `pager`.
    pub fn fault_in_4kb_page(&self, gpa: u64, pager: &dyn RemoteRamPager) -> Result<(), String> {
        let aligned = gpa & !0xfff;
        let data = pager.load_4kb_page(aligned)?;
        match &self.backend {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.fault_in_4kb_subpage(aligned, &data)?,
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.resolve_uffd_page(aligned, &data)?,
            BackendRam::Mock(buf) => {
                let off = (aligned - self.ram_base) as usize;
                let mut g = buf.lock().map_err(|_| "mock ram lock".to_string())?;
                g[off..off + 4096].copy_from_slice(&data);
            }
            BackendRam::MockWithHotplug { base, .. } => {
                let off = (aligned - self.ram_base) as usize;
                let mut g = base.lock().map_err(|_| "mock ram lock".to_string())?;
                g[off..off + 4096].copy_from_slice(&data);
            }
        }
        self.evicted_pages
            .lock()
            .map_err(|_| "evicted lock".to_string())?
            .remove(&aligned);
        self.fault_in_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Pre-fault every evicted page before live migration cutover or snapshot (`M21-3`/`M21-4`).
    pub fn prefault_all_evicted(&self, pager: &dyn RemoteRamPager) -> Result<usize, String> {
        let pages: Vec<u64> = self
            .evicted_pages
            .lock()
            .map_err(|_| "evicted lock".to_string())?
            .iter()
            .copied()
            .collect();
        let n = pages.len();
        for gpa in pages {
            self.fault_in_4kb_page(gpa, pager)?;
        }
        Ok(n)
    }

    pub fn is_page_evicted(&self, gpa: u64) -> bool {
        self.evicted_pages
            .lock()
            .map(|s| s.contains(&(gpa & !0xfff)))
            .unwrap_or(false)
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
