//! Shared pure-Rust ARM64 `core.vmm` execution engine coordinating vCPU threads,
//! barrier pause/resume, MMIO dispatch, dirty-page tracking, Level 0 paging, and
//! portable cross-OS snapshot/restore across `hvf` and `kvm` backends.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fabric_schema::arm64_state::{
    Arm64FeatureBaseline, Arm64VcpuState, CORE_VMM_HOTPLUG_PAGE_BIT, CORE_VMM_PL011_BASE,
    CORE_VMM_PL031_BASE, CORE_VMM_RAM_BASE_GPA, CORE_VMM_SNAPSHOT_MAGIC, CORE_VMM_TIMER_CTL_BASE,
    CORE_VMM_TIMER_FRAME_BASE, CORE_VMM_TIMER_FRAME_STRIDE, CORE_VMM_TIMER_MAX_FRAMES,
    CORE_VMM_VIRTIO_MEM_BASE_GPA, CORE_VMM_VIRTIO_MEM_BLOCK_BYTES,
    CORE_VMM_VIRTIO_MMIO_BASE, CORE_VMM_VIRTIO_MMIO_SIZE,
    CoreVmmHostProfile, CoreVmmSnapshot, GicV3IccSnapshot,
    GicV3RedistSnapshot, GicV3Snapshot, MotherboardDeviceSnapshot,
};
#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
use fabric_schema::arm64_state::CORE_VMM_VMGENID_BASE;
#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
use fabric_schema::cpu_abi::{Arm64GuestCpu, UntrappedFeatures};
use fabric_schema::guest_rpc::BINDS_TAG;

use crate::core_vmm::devices::{
    ArmV7TimerMem, GicSpiShadow, Pl011Uart, Pl031Rtc, VmGenIdDevice,
};
#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
use crate::core_vmm::clock::resume_counter;
use crate::core_vmm::clock::resume_timers;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use crate::core_vmm::devices::{ClockSample, PsciOutcome, handle_psci_or_smccc};
#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
use crate::core_vmm::fdt::{Arm64FdtSpec, build_arm64_fdt};
#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
use crate::core_vmm::memory::InMemoryRamPager;
use crate::core_vmm::frame_hold::FrameHold;
use crate::core_vmm::free_pages::FreePages;
use crate::core_vmm::memory::{BackendRam, CoreVmmMemory, RemoteRamPager};
use crate::core_vmm::nameservers::Nameservers;
use crate::core_vmm::plan::{VmPlan, boot_cmdline, plan_boot, plan_restore};
use crate::core_vmm::pmem::VirtioPmemDevice;
use crate::core_vmm::protocol::CoreVmmBootSpec;
use crate::core_vmm::requests::{HostFile, HostFiles};
use crate::core_vmm::shares::{HostShares, HostSharesDevice};
use crate::core_vmm::swap::{DeviceThread, VirtioSwapDevice};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use crate::core_vmm::time_share::Slicer;
use crate::core_vmm::virtio::{
    VirtioBalloonDevice, VirtioBlkDevice, VirtioFsDevice, VirtioMemDevice, VirtioMmioSlot,
    VirtioNetDevice, VirtioRngDevice, VirtioVsockDevice,
};
use crate::core_vmm::vsock_services::VsockServices;
use crate::workspace_changes::WorkspaceLog;

/// Shared motherboard state locked cleanly per MMIO access.
struct Motherboard {
    pl011: Pl011Uart,
    pl031: Pl031Rtc,
    vmgenid: VmGenIdDevice,
    timer_mem: ArmV7TimerMem,
    virtio: Vec<VirtioMmioSlot>,
}

#[cfg_attr(
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
impl Motherboard {
    fn mmio_read(&mut self, ipa: u64, out: &mut [u8]) {
        if (CORE_VMM_PL011_BASE..CORE_VMM_PL011_BASE + 0x1000).contains(&ipa) {
            let v = self.pl011.read(ipa - CORE_VMM_PL011_BASE).to_le_bytes();
            let n = out.len().min(4);
            out[..n].copy_from_slice(&v[..n]);
        } else if (CORE_VMM_PL031_BASE..CORE_VMM_PL031_BASE + 0x1000).contains(&ipa) {
            let v = self.pl031.read(ipa - CORE_VMM_PL031_BASE).to_le_bytes();
            let n = out.len().min(4);
            out[..n].copy_from_slice(&v[..n]);
        } else if (CORE_VMM_TIMER_CTL_BASE..CORE_VMM_TIMER_CTL_BASE + 0x1000).contains(&ipa) {
            let v = self
                .timer_mem
                .read_ctl(ipa - CORE_VMM_TIMER_CTL_BASE)
                .to_le_bytes();
            let n = out.len().min(4);
            out[..n].copy_from_slice(&v[..n]);
        } else if ipa >= CORE_VMM_TIMER_FRAME_BASE
            && ipa < CORE_VMM_TIMER_FRAME_BASE + (CORE_VMM_TIMER_MAX_FRAMES as u64) * CORE_VMM_TIMER_FRAME_STRIDE
        {
            let rel = ipa - CORE_VMM_TIMER_FRAME_BASE;
            let frame_idx = (rel / CORE_VMM_TIMER_FRAME_STRIDE) as usize;
            let off = rel % CORE_VMM_TIMER_FRAME_STRIDE;
            if out.len() == 8 {
                let v = self.timer_mem.read_frame_u64(frame_idx, off).to_le_bytes();
                out.copy_from_slice(&v);
            } else {
                let v = self.timer_mem.read_frame(frame_idx, off).to_le_bytes();
                let n = out.len().min(4);
                out[..n].copy_from_slice(&v[..n]);
            }
        } else if ipa >= CORE_VMM_VIRTIO_MMIO_BASE {
            let rel = ipa - CORE_VMM_VIRTIO_MMIO_BASE;
            let slot = (rel / CORE_VMM_VIRTIO_MMIO_SIZE) as usize;
            let off = rel % CORE_VMM_VIRTIO_MMIO_SIZE;
            if let Some(dev) = self.virtio.get(slot) {
                dev.read(off, out);
            } else {
                out.fill(0);
            }
        } else {
            out.fill(0);
        }
    }

    fn mmio_write(&mut self, ipa: u64, data: &[u8], mem: &CoreVmmMemory) {
        let mut b8 = [0u8; 8];
        let n = data.len().min(8);
        b8[..n].copy_from_slice(&data[..n]);
        let val64 = u64::from_le_bytes(b8);
        let val32 = val64 as u32;

        if (CORE_VMM_PL011_BASE..CORE_VMM_PL011_BASE + 0x1000).contains(&ipa) {
            self.pl011.write(ipa - CORE_VMM_PL011_BASE, val32);
        } else if (CORE_VMM_PL031_BASE..CORE_VMM_PL031_BASE + 0x1000).contains(&ipa) {
            self.pl031.write(ipa - CORE_VMM_PL031_BASE, val32);
        } else if (CORE_VMM_TIMER_CTL_BASE..CORE_VMM_TIMER_CTL_BASE + 0x1000).contains(&ipa) {
            self.timer_mem
                .write_ctl(ipa - CORE_VMM_TIMER_CTL_BASE, val32);
        } else if ipa >= CORE_VMM_TIMER_FRAME_BASE
            && ipa < CORE_VMM_TIMER_FRAME_BASE + (CORE_VMM_TIMER_MAX_FRAMES as u64) * CORE_VMM_TIMER_FRAME_STRIDE
        {
            let rel = ipa - CORE_VMM_TIMER_FRAME_BASE;
            let frame_idx = (rel / CORE_VMM_TIMER_FRAME_STRIDE) as usize;
            let off = rel % CORE_VMM_TIMER_FRAME_STRIDE;
            self.timer_mem.write_frame(frame_idx, off, val64, data.len());
        } else if ipa >= CORE_VMM_VIRTIO_MMIO_BASE {
            let rel = ipa - CORE_VMM_VIRTIO_MMIO_BASE;
            let slot = (rel / CORE_VMM_VIRTIO_MMIO_SIZE) as usize;
            let off = rel % CORE_VMM_VIRTIO_MMIO_SIZE;
            if let Some(dev) = self.virtio.get_mut(slot) {
                dev.write(off, data, mem);
            }
        }
    }

    fn snapshot(&self) -> MotherboardDeviceSnapshot {
        let (virtio_mem_requested_bytes, virtio_mem_region_bytes, virtio_mem_plugged_bitmap) = self
            .virtio
            .iter()
            .find_map(|s| s.backend.virtio_mem_state())
            .map(|(_p, req, reg, bm)| (Some(req), Some(reg), Some(bm)))
            .unwrap_or((None, None, None));
        let virtio_balloon_num_pages = self
            .virtio
            .iter()
            .find_map(|s| s.backend.balloon_pages());
        let virtio_balloon_free_page_request = self.virtio.iter().find_map(|s| s.backend.free_page_request());
        MotherboardDeviceSnapshot {
            pl011: self.pl011.snapshot(),
            pl031: self.pl031.snapshot(),
            vmgenid_uuid: self.vmgenid.snapshot(),
            timer_mem: self.timer_mem.snapshot(),
            virtio_mmio: self.virtio.iter().map(VirtioMmioSlot::snapshot).collect(),
            virtio_mem_requested_bytes,
            virtio_mem_plugged_bitmap,
            virtio_balloon_num_pages,
            virtio_mem_region_bytes,
            virtio_balloon_free_page_request,
        }
    }

    /// # Errors
    ///
    /// If the snapshot has a device that this VM lacks. The guest that is restored would go on to use it.
    fn restore(&mut self, s: &MotherboardDeviceSnapshot, mem: &CoreVmmMemory) -> Result<(), String> {
        self.pl011.restore(&s.pl011);
        self.pl031.restore(&s.pl031);
        self.vmgenid.restore(&s.vmgenid_uuid);
        self.timer_mem.restore(&s.timer_mem);
        for ds in &s.virtio_mmio {
            let slot = self.virtio.get_mut(ds.slot_index as usize);
            slot.filter(|slot| slot.backend.device_id() == ds.device_id)
                .ok_or_else(|| format!("the snapshot has a device {} in slot {}, which this VM lacks", ds.device_id, ds.slot_index))?
                .restore(ds);
        }
        if let (Some(req), Some(ref bm)) = (s.virtio_mem_requested_bytes, &s.virtio_mem_plugged_bitmap)
        {
            for slot in &mut self.virtio {
                if slot.backend.device_id() == 24 {
                    slot.backend.restore_virtio_mem(req, bm, mem);
                }
            }
        }
        if let Some(pages) = s.virtio_balloon_num_pages {
            for slot in &mut self.virtio {
                if slot.backend.device_id() == 5 {
                    let _ = slot.backend.set_balloon_pages(pages);
                }
            }
        }
        if let Some(request) = s.virtio_balloon_free_page_request {
            for slot in &mut self.virtio {
                slot.backend.restore_free_page_request(request);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct PauseState {
    parked_vcpus: u32,
    snap_done_count: u32,
    saved_vcpus: Vec<Option<Arm64VcpuState>>,
    #[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
    saved_redist: Vec<Option<GicV3RedistSnapshot>>,
    #[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
    saved_icc: Vec<Option<GicV3IccSnapshot>>,
    #[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
    pending_cpu_on: Vec<Option<(u64, u64)>>,
}

struct SharedControl {
    vcpus_count: u32,
    stop: AtomicBool,
    pause: AtomicBool,
    snap_seq: AtomicU64,
    pause_lock: Mutex<PauseState>,
    pause_cv: Condvar,
    #[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
    hvf_handles: Mutex<Vec<u64>>,
    /// Holds the vCPUs to the time of those that the VM may use, if it shares time.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    slicer: Option<Slicer>,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    sleep: crate::core_vmm::clock::SleepOfHost,
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    kvm_pthreads: Mutex<Vec<u64>>,
}

impl SharedControl {
    fn wake_all(&self) {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            if let Ok(handles) = self.hvf_handles.lock() {
                // Note: waking HVF vCPUs uses `hv_vcpus_exit` on the VM owner.
                let _ = handles.len();
            }
        }
        self.pause_cv.notify_all();
    }
}

/// Live unified pure-Rust ARM64 microVM instance (`core.vmm`).
pub struct CoreVmmInstance {
    memory: Arc<CoreVmmMemory>,
    mb: Arc<Mutex<Motherboard>>,
    spi: Arc<GicSpiShadow>,
    ctrl: Arc<SharedControl>,
    profile: CoreVmmHostProfile,
    baseline: Arm64FeatureBaseline,
    fdt_bytes: Vec<u8>,
    fdt_gpa: u64,
    level0_unmodified: bool,
    threads: Vec<JoinHandle<()>>,
    io_thread: Option<JoinHandle<()>>,
    shares: HostShares,
    frames: FrameHold,
    workspace: Arc<WorkspaceLog>,
    /// Whether every write to guest RAM since [`Self::enable_dirty_log`] is in the next [`Self::take_dirty_4kb_pages`].
    dirty_log: AtomicBool,
}

#[cfg_attr(
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn load_into_guest(mem: &CoreVmmMemory, files: &mut HostFiles, what: HostFile, gpa: u64) -> Result<Vec<u8>, String> {
    let bytes = read_whole(files, what)?;
    mem.write_guest(gpa, &bytes)?;
    Ok(bytes)
}

fn read_whole(files: &mut HostFiles, what: HostFile) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    files.file(what)?.read_to_end(&mut bytes).map_err(|e| format!("read {what:?}: {e}"))?;
    Ok(bytes)
}

/// The memory of a snapshot.
#[cfg_attr(
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
struct SavedRam {
    base: File,
    /// The memory that was plugged in, if any was.
    hotplug: Option<File>,
}

#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
const STREAM_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// How long a guest has to name its free pages. A guest that answers late or not at all delays the move by this much, and what it has named by then counts.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
const FREE_PAGES_WAIT: Duration = Duration::from_secs(2);

#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
fn is_all_zero_chunk(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    chunks.iter().all(|c| u64::from_ne_bytes(*c) == 0) && rem.iter().all(|&b| b == 0)
}

/// Read the guest RAM from `gpa` on into `buf`, with zeros for the pages of `free`. `None` if that is nothing but zeros.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
fn read_used_ram<'a>(memory: &CoreVmmMemory, gpa: u64, buf: &'a mut [u8], free: Option<&FreePages>) -> Result<Option<&'a [u8]>, String> {
    if free.is_some_and(|free| free.covers(gpa, buf.len())) {
        return Ok(None);
    }
    memory.read_guest(gpa, buf)?;
    if let Some(free) = free {
        free.blank(gpa, buf);
    }
    Ok((!is_all_zero_chunk(buf)).then_some(buf))
}

/// Write the base RAM to `f`, with a hole for each chunk of nothing but zeros. The pages of `free` count as zeros.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
fn write_guest_ram_sparse(memory: &CoreVmmMemory, mut f: File, free: Option<&FreePages>) -> Result<u64, String> {
    f.set_len(0).map_err(|e| format!("empty the memory file: {e}"))?;
    let base = memory.ram_base_gpa();
    let ram_len = memory.ram_len();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES.min(ram_len.max(1))];
    let mut off = 0usize;
    while off < ram_len {
        let take = (ram_len - off).min(STREAM_CHUNK_BYTES);
        match read_used_ram(memory, base + off as u64, &mut buf[..take], free)? {
            None => {
                f.seek(SeekFrom::Current(take as i64))
                    .map_err(|e| format!("seek the memory file: {e}"))?;
            }
            Some(used) => f.write_all(used).map_err(|e| format!("write the memory file: {e}"))?,
        }
        off += take;
    }
    f.set_len(ram_len as u64)
        .map_err(|e| format!("set the length of the memory file: {e}"))?;
    Ok(ram_len as u64)
}

#[cfg_attr(
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn read_ram_sparse_into_guest(
    memory: &CoreVmmMemory,
    mut f: &File,
    aligned_mem: usize,
) -> Result<(), String> {
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES.min(aligned_mem.max(1))];
    let mut off = 0usize;
    while off < aligned_mem {
        let want = (aligned_mem - off).min(STREAM_CHUNK_BYTES);
        let mut filled = 0usize;
        while filled < want {
            match f.read(&mut buf[filled..want]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => return Err(format!("read the memory file: {e}")),
            }
        }
        if filled == 0 {
            break;
        }
        if !is_all_zero_chunk(&buf[..filled]) {
            memory.write_guest(CORE_VMM_RAM_BASE_GPA + off as u64, &buf[..filled])?;
        }
        off += filled;
        if filled < want {
            break;
        }
    }
    Ok(())
}

#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
fn write_virtio_mem_bin(memory: &CoreVmmMemory, mut f: File, free: Option<&FreePages>) -> Result<u64, String> {
    f.set_len(0).map_err(|e| format!("empty virtio-mem.bin: {e}"))?;
    let hp_len = memory.hotplug_len();
    if hp_len == 0 {
        return Ok(0);
    }
    let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
    let base = memory.hotplug_base_gpa();
    let bm = memory.hotplug_plugged_bitmap();
    let plugged_indices: Vec<usize> = bm
        .iter()
        .enumerate()
        .filter_map(|(i, &p)| p.then_some(i))
        .collect();
    if plugged_indices.is_empty() {
        return Ok(0);
    }
    let mut buf = vec![0u8; bs];
    let mut written = 0u64;
    for idx in plugged_indices {
        let gpa = base + (idx as u64) * (bs as u64);
        if let Some(used) = read_used_ram(memory, gpa, &mut buf, free)? {
            let off = (idx as u64) * (bs as u64);
            f.seek(SeekFrom::Start(off))
                .map_err(|e| format!("seek virtio-mem.bin: {e}"))?;
            f.write_all(used)
                .map_err(|e| format!("write virtio-mem block: {e}"))?;
            written = written.saturating_add(bs as u64);
        }
    }
    f.set_len(hp_len as u64)
        .map_err(|e| format!("set_len virtio-mem.bin: {e}"))?;
    Ok(written)
}

#[cfg_attr(
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn read_virtio_mem_bin_into_guest(
    memory: &CoreVmmMemory,
    file: Option<&File>,
    snap: &CoreVmmSnapshot,
) -> Result<(), String> {
    let Some(ref bm) = snap.devices.virtio_mem_plugged_bitmap else {
        return Ok(());
    };
    let hp_len = memory.hotplug_len();
    let Some(mut f) = file.filter(|_| hp_len != 0) else {
        return Ok(());
    };
    let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
    let max_blocks = hp_len / bs;
    let base = memory.hotplug_base_gpa();
    let file_len = f
        .metadata()
        .map_err(|e| format!("stat virtio-mem.bin: {e}"))?
        .len();
    let mut buf = vec![0u8; bs];
    for idx in 0..max_blocks {
        let is_plugged = bm
            .get(idx / 8)
            .is_some_and(|&byte| (byte >> (idx % 8)) & 1 != 0);
        if !is_plugged {
            continue;
        }
        let gpa = base + (idx as u64) * (bs as u64);
        memory.plug_hotplug_range(gpa, bs)?;
        let off = (idx as u64) * (bs as u64);
        if off >= file_len {
            continue;
        }
        f.seek(SeekFrom::Start(off))
            .map_err(|e| format!("seek virtio-mem.bin: {e}"))?;
        let want = bs.min((file_len - off) as usize);
        let mut filled = 0usize;
        while filled < want {
            match f.read(&mut buf[filled..want]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => return Err(format!("read virtio-mem.bin: {e}")),
            }
        }
        if filled > 0 && !is_all_zero_chunk(&buf[..filled]) {
            memory.write_guest(gpa, &buf[..filled])?;
        }
    }
    Ok(())
}

/// Compute the runtime memory footprint of an ARM64 Linux `Image` (including `.bss`)
/// from its 64-byte header so `initrd` and `FDT` are never overwritten by early BSS zeroing.
#[cfg_attr(
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn arm64_kernel_runtime_span(image: &[u8]) -> u64 {
    let file_len = image.len() as u64;
    match image.first_chunk::<64>() {
        Some(header) if &header[56..60] == b"ARMd" => {
            u64::from_le_bytes(header[16..24].try_into().unwrap_or([0; 8])).max(file_len)
        }
        _ => file_len,
    }
}

/// The socket that came for `what`, which never makes the thread that serves the devices wait.
#[cfg_attr(
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn listener(files: &mut HostFiles, what: HostFile) -> Result<Option<UnixListener>, String> {
    let Some(socket) = files.take(what) else {
        return Ok(None);
    };
    let listener = UnixListener::from(socket);
    listener.set_nonblocking(true).map_err(|e| format!("{what:?}: {e}"))?;
    Ok(Some(listener))
}

/// What the devices of a VM have in common with the rest of it.
#[derive(Default)]
struct DeviceLinks {
    shares: HostShares,
    frames: FrameHold,
    /// The thread that looks after the devices.
    device_thread: DeviceThread,
    workspace: Arc<WorkspaceLog>,
}

#[cfg_attr(
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn build_virtio_devices(
    spec: &CoreVmmBootSpec,
    spi: &Arc<GicSpiShadow>,
    hotplug_len: u64,
    links: &DeviceLinks,
    dax_image: Option<VirtioPmemDevice>,
    files: &mut HostFiles,
) -> Result<Vec<VirtioMmioSlot>, String> {
    let mut slots = Vec::new();
    let mut next_slot = 0u32;

    if spec.disk_path.is_some() {
        let blk = VirtioBlkDevice::new(files.file(HostFile::Disk)?, spec.disk_readonly)?;
        slots.push(VirtioMmioSlot::new(next_slot, Box::new(blk), Arc::clone(spi)));
        next_slot += 1;
    }
    if spec.enable_vsock {
        let services = files.take(HostFile::VsockServices).map(VsockServices::new).transpose();
        let host = listener(files, HostFile::Vsock)?.zip(services.map_err(|e| format!("vsock services: {e}"))?);
        let vsock = VirtioVsockDevice::new(spec.guest_cid.max(3), host);
        slots.push(VirtioMmioSlot::new(next_slot, Box::new(vsock), Arc::clone(spi)));
        next_slot += 1;
    }
    if spec.has_network() {
        let mac = [0x02, 0xfa, 0xb0, 0x00, 0x00, 0x01];
        let mut nameservers = Nameservers::new(files.file(HostFile::Nameservers)?.into())
            .map_err(|e| format!("nameservers: {e}"))?;
        let net = VirtioNetDevice::new(mac, links.frames.clone(), listener(files, HostFile::Net)?, move || nameservers.latest());
        slots.push(VirtioMmioSlot::new(next_slot, Box::new(net), Arc::clone(spi)));
        next_slot += 1;
    }
    slots.push(VirtioMmioSlot::new(
        next_slot,
        Box::new(VirtioRngDevice::new(files.file(HostFile::Random)?)),
        Arc::clone(spi),
    ));
    next_slot += 1;
    if spec.workspace_dir.is_some() {
        let fs_dev = VirtioFsDevice::new("workspace", files.tree(HostFile::Workspace)?).logging(Arc::clone(&links.workspace));
        slots.push(VirtioMmioSlot::new(next_slot, Box::new(fs_dev), Arc::clone(spi)));
        next_slot += 1;
    }
    if hotplug_len > 0 && (next_slot as usize) < 7 {
        let mem_dev = VirtioMemDevice::new(
            CORE_VMM_VIRTIO_MEM_BASE_GPA,
            hotplug_len,
            CORE_VMM_VIRTIO_MEM_BLOCK_BYTES,
        );
        slots.push(VirtioMmioSlot::new(next_slot, Box::new(mem_dev), Arc::clone(spi)));
        next_slot += 1;
    }
    if (next_slot as usize) < 8 {
        slots.push(VirtioMmioSlot::new(
            next_slot,
            Box::new(VirtioBalloonDevice::default()),
            Arc::clone(spi),
        ));
        next_slot += 1;
    }
    // This and what follows come last, so that the other devices keep the slots by which a snapshot of a VM without these names them. Only a guest with an agent can mount what is shared.
    if spec.enable_vsock {
        let binds = HostSharesDevice::new(BINDS_TAG, links.shares.clone());
        slots.push(VirtioMmioSlot::new(next_slot, Box::new(binds), Arc::clone(spi)));
        next_slot += 1;
    }
    if let Some(capacity) = spec.swap_bytes {
        let streams = files.file(HostFile::Swap)?.into();
        let swap = VirtioSwapDevice::new(capacity, streams, links.device_thread.clone()).map_err(|e| format!("swap: {e}"))?;
        slots.push(VirtioMmioSlot::new(next_slot, Box::new(swap), Arc::clone(spi)));
        next_slot += 1;
    }
    if let Some(dax_image) = dax_image {
        slots.push(VirtioMmioSlot::new(next_slot, Box::new(dax_image), Arc::clone(spi)));
    }
    Ok(slots)
}

/// The profile that the snapshots of a VM on the host with `host` carry. The snapshots of a VM with an image go only to a host with pages of the same size.
#[cfg(any(
    test,
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
fn profile_of_vm(host: CoreVmmHostProfile, dax_image: Option<&VirtioPmemDevice>) -> CoreVmmHostProfile {
    CoreVmmHostProfile { host_dax_enabled: dax_image.is_some(), ..host }
}

/// What the guest of `vcpu` reads as its counter, and the wall clock. The wall clock is read between two readings of the counter, and belongs to the middle of them.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn sample_clock(vcpu: &fabric_macos_ffi::hvf_vmm::HvfArm64Vcpu) -> Result<ClockSample, String> {
    use fabric_macos_ffi::hvf_vmm::host_counter;

    let offset = vcpu.counter_offset()?;
    let before = host_counter();
    let wall = std::time::SystemTime::now();
    let after = host_counter();
    let since_epoch = wall.duration_since(std::time::UNIX_EPOCH).map_err(|e| format!("the wall clock: {e}"))?;
    Ok(ClockSample {
        counter: (before + (after - before) / 2).wrapping_sub(offset),
        wall_ns: u64::try_from(since_epoch.as_nanos()).map_err(|e| format!("the wall clock: {e}"))?,
    })
}

/// Take each vCPU whose slice has ended out of the guest, until the VM stops.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn end_slices(memory: &CoreVmmMemory, ctrl: &SharedControl, handles: &[u64]) {
    let (Some(slicer), BackendRam::Hvf(vm)) = (&ctrl.slicer, memory.backend()) else { return };
    while !ctrl.stop.load(Ordering::SeqCst) {
        let (late, nap) = slicer.late();
        let late: Vec<u64> = late.into_iter().map(|vcpu| handles[vcpu]).collect();
        if let Err(error) = vm.exit_vcpus(&late) {
            eprintln!("core.vmm: end the slices of the vCPUs: {error}");
        }
        thread::sleep(nap);
    }
}

/// End the threads of the vCPUs.
fn stop_vcpus(memory: &CoreVmmMemory, ctrl: &SharedControl, threads: &mut Vec<JoinHandle<()>>) {
    ctrl.stop.store(true, Ordering::SeqCst);
    ctrl.pause.store(false, Ordering::SeqCst);
    ctrl.pause_cv.notify_all();
    for t in threads.drain(..) {
        // One kick is not enough: a vCPU that has looked at `ctrl` but not yet entered the guest does not notice it.
        while !t.is_finished() {
            kick_vcpus(ctrl, memory);
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = t.join();
    }
}

impl CoreVmmInstance {
    /// Query the current host's `core.vmm` capability profile.
    pub fn probe_host_profile() -> Result<CoreVmmHostProfile, String> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            return fabric_macos_ffi::hvf_vmm::probe_hvf_host_profile();
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            return fabric_linux_ffi::kvm_vmm::probe_kvm_host_profile();
        }
        #[allow(unreachable_code)]
        Err("core.vmm native execution requires macOS or Linux aarch64".to_string())
    }

    /// Cold-boot a real ARM64 Linux kernel directly on HVF or KVM, from the open files that `spec` names.
    pub fn boot(spec: &CoreVmmBootSpec, files: HostFiles) -> Result<Self, String> {
        Self::create_inner(spec, files, None, None, None, true)
    }

    /// Restore a portable `CoreVmmSnapshot` + raw guest RAM image on either OS (`macOS ARM64` <-> `Linux ARM64`). A VM that gets a `generation` is a copy, and its guest learns of it before anything else.
    pub fn restore(
        spec: &CoreVmmBootSpec,
        mut files: HostFiles,
        resume: bool,
        generation: Option<[u8; 16]>,
    ) -> Result<Self, String> {
        let state_raw = read_whole(&mut files, HostFile::State)?;
        let snap: CoreVmmSnapshot = minicbor::decode(&state_raw)
            .map_err(|e| format!("decode CoreVmmSnapshot: {e}"))?;
        if snap.magic != CORE_VMM_SNAPSHOT_MAGIC {
            return Err("invalid CoreVmmSnapshot magic".into());
        }
        if snap.vcpus.len() != snap.vcpus_count as usize {
            return Err(format!(
                "CoreVmmSnapshot vcpu count mismatch: {} != {}",
                snap.vcpus.len(),
                snap.vcpus_count
            ));
        }
        let ram = SavedRam {
            base: files.file(HostFile::Ram)?,
            hotplug: files.take(HostFile::HotplugRam).map(File::from),
        };
        Self::create_inner(spec, files, Some((snap, ram)), generation, None, resume)
    }

    fn create_inner(
        spec: &CoreVmmBootSpec,
        mut files: HostFiles,
        restore: Option<(CoreVmmSnapshot, SavedRam)>,
        generation: Option<[u8; 16]>,
        pager: Option<Arc<dyn RemoteRamPager>>,
        start_running: bool,
    ) -> Result<Self, String> {
        let profile = Self::probe_host_profile()?;
        let plan = match &restore {
            Some((snapshot, _)) => plan_restore(snapshot, &profile)?,
            None => plan_boot(spec, &profile)?,
        };
        let VmPlan { vcpus: vcpus_count, ipa_bits, memory_bytes, hotplug_bytes: hotplug_len, baseline, hidden_coherence } = plan;
        let cmdline = boot_cmdline(spec, vcpus_count)?;
        let aligned_mem = memory_bytes as usize;
        let mut restore = restore;
        if let Some((snapshot, _)) = &mut restore {
            resume_timers(snapshot, profile.cntfrq_hz)?;
        }

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let (backend_ram, spi_sink): (BackendRam, crate::core_vmm::devices::SpiSink) = {
            let vm = Arc::new(fabric_macos_ffi::hvf_vmm::HvfArm64Vm::create(memory_bytes, hotplug_len, ipa_bits)?);
            let vm_s = Arc::clone(&vm);
            (BackendRam::Hvf(vm), Arc::new(move |intid, level| vm_s.set_spi(intid, level)))
        };
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        let (backend_ram, spi_sink): (BackendRam, crate::core_vmm::devices::SpiSink) = {
            let vm = Arc::new(fabric_linux_ffi::kvm_vmm::KvmArm64Vm::create(memory_bytes, hotplug_len, ipa_bits)?);
            let vm_s = Arc::clone(&vm);
            (BackendRam::Kvm(vm), Arc::new(move |intid, level| vm_s.set_spi(intid, level)))
        };
        #[cfg(not(any(
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "linux", target_arch = "aarch64")
        )))]
        {
            let _ = (spec, &mut files, restore, generation, pager, start_running, aligned_mem, baseline, profile, vcpus_count, hotplug_len, ipa_bits, hidden_coherence, cmdline);
            Err("core.vmm requires macOS or Linux aarch64".to_string())
        }

        #[cfg(any(
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "linux", target_arch = "aarch64")
        ))]
        {
            let memory = CoreVmmMemory::from_backend_with_hotplug(
                backend_ram,
                CORE_VMM_RAM_BASE_GPA,
                aligned_mem,
                hotplug_len as usize,
            );
            let spi = GicSpiShadow::new(spi_sink);
            let links = DeviceLinks::default();
            let dax_image = match files.take(HostFile::DaxImage).map(File::from) {
                Some(image) => {
                    let len = crate::core_vmm::pmem::image_len(&image, spec.dax_window_max)?;
                    let gpa = plan.image_gpa(len)?;
                    memory.map_image(gpa, &image, len as usize)?;
                    Some(VirtioPmemDevice::new(gpa, len))
                }
                None => None,
            };
            let profile = profile_of_vm(profile, dax_image.as_ref());
            let virtio = build_virtio_devices(
                spec,
                &spi,
                hotplug_len,
                &links,
                dax_image,
                &mut files,
            )?;
            let DeviceLinks { shares, frames, device_thread, workspace } = links;
            let slot_count = virtio.len();

            let (fdt_bytes, fdt_gpa, kernel_entry_gpa) = if let Some((ref snap, ref ram)) = restore {
                // Copies of one guest have most of its memory in common.
                if generation.is_none() || !memory.map_base_ram(&ram.base)? {
                    read_ram_sparse_into_guest(&memory, &ram.base, aligned_mem)?;
                }
                read_virtio_mem_bin_into_guest(&memory, ram.hotplug.as_ref(), snap)?;
                (snap.fdt_bytes.clone(), snap.fdt_gpa, CORE_VMM_RAM_BASE_GPA + 0x0020_0000)
            } else {
                // ARM64 Linux Image loads cleanly at RAM_BASE + 2 MiB (0x4020_0000).
                let entry_gpa = CORE_VMM_RAM_BASE_GPA + 0x0020_0000;
                let kernel = load_into_guest(&memory, &mut files, HostFile::Kernel, entry_gpa)?;
                let kspan = arm64_kernel_runtime_span(&kernel);
                let mut initrd_range = None;
                let mut next_free = (entry_gpa + kspan + 0x001f_ffff) & !0x001f_ffff;
                if spec.initrd_path.is_some() {
                    let ilen = load_into_guest(&memory, &mut files, HostFile::Initrd, next_free)?.len();
                    initrd_range = Some((next_free, next_free + ilen as u64));
                    next_free = (next_free + ilen as u64 + 0x001f_ffff) & !0x001f_ffff;
                }
                let fdt_bytes = build_arm64_fdt(&Arm64FdtSpec {
                    vcpus: vcpus_count,
                    memory_bytes: aligned_mem as u64,
                    cmdline,
                    initrd_range,
                    virtio_mmio_slots: slot_count,
                    use_mmio_timer_24mhz: spec.use_mmio_timer_24mhz,
                })?;
                let fdt_gpa = next_free;
                memory.write_guest(fdt_gpa, &fdt_bytes)?;
                (fdt_bytes, fdt_gpa, entry_gpa)
            };

            let mut mb_inner = Motherboard {
                pl011: Pl011Uart::new(files.take(HostFile::SerialLog).map(File::from), Arc::clone(&spi)),
                pl031: Pl031Rtc::new(Arc::clone(&spi)),
                vmgenid: VmGenIdDevice::new([0x42; 16], Arc::clone(&spi)),
                timer_mem: ArmV7TimerMem::new(vcpus_count as usize, Arc::clone(&spi)),
                virtio,
            };
            if let Some((ref snap, _)) = restore {
                mb_inner.restore(&snap.devices, &memory)?;
                spi.restore(&snap.gic.spi_line_levels);
            }
            if let Some(generation) = generation {
                mb_inner.vmgenid.restore(&generation);
            }
            memory.map_content(CORE_VMM_VMGENID_BASE, &mb_inner.vmgenid.snapshot())?;
            let mb = Arc::new(Mutex::new(mb_inner));

            let mut init_pause = PauseState {
                parked_vcpus: 0,
                snap_done_count: 0,
                saved_vcpus: vec![None; vcpus_count as usize],
                saved_redist: vec![None; vcpus_count as usize],
                saved_icc: vec![None; vcpus_count as usize],
                pending_cpu_on: vec![None; vcpus_count as usize],
            };
            let _ = &mut init_pause;

            let initial_paused = !start_running || restore.is_some();
            let ctrl = Arc::new(SharedControl {
                vcpus_count,
                stop: AtomicBool::new(false),
                pause: AtomicBool::new(initial_paused),
                snap_seq: AtomicU64::new(0),
                pause_lock: Mutex::new(init_pause),
                pause_cv: Condvar::new(),
                hvf_handles: Mutex::new(Vec::new()),
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                slicer: spec.shares_time().then(|| Slicer::new(vcpus_count as usize, spec.vcpus.max(1))),
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                sleep: crate::core_vmm::clock::SleepOfHost::since(fabric_macos_ffi::hvf_vmm::host_asleep()),
                #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
                kvm_pthreads: Mutex::new(Vec::new()),
            });

            memory.attach_pager(pager.unwrap_or_else(|| Arc::new(InMemoryRamPager::default())))?;

            // Pre-initialize all KVM vCPUs before finalizing GICv3 on Linux ARM64.
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            let (kvm_vcpus, coherence): (Vec<fabric_linux_ffi::kvm_vmm::KvmArm64Vcpu>, _) = {
                fabric_linux_ffi::kvm_vmm::install_pause_signal_handler();
                let BackendRam::Kvm(ref kvm_vm) = *memory.backend() else {
                    return Err("internal KVM backend mismatch".into());
                };
                let mut vs = Vec::with_capacity(vcpus_count as usize);
                let mut coherence = None;
                for i in 0..vcpus_count {
                    let vcpu = kvm_vm.create_vcpu(i, Some(&baseline))?;
                    coherence = Some(vcpu.hide_coherence(hidden_coherence)?);
                    vs.push(vcpu);
                }
                kvm_vm.finalize_gic()?;
                if let Some((ref snap, _)) = restore {
                    kvm_vm.restore_gic_snapshot(&snap.gic)?;
                    vs[0].set_counter(resume_counter(snap)?)?;
                }
                (vs, coherence)
            };
            // Hypervisor.framework shows a guest the CTR_EL0 of the processor.
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            let coherence = {
                let _ = hidden_coherence;
                profile.host_cpu.as_ref().map(|cpu| (cpu.ctr_el0, cpu.clidr_el1))
            };

            let mut threads = Vec::with_capacity(vcpus_count as usize);
            // Each vCPU tells once which it is, its handle in Hypervisor.framework, and what its guest sees, or why it does not run.
            let (starts, started) = mpsc::channel::<Result<(usize, u64, UntrappedFeatures), String>>();

            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            for (idx, mut vcpu) in kvm_vcpus.into_iter().enumerate() {
                let i = idx as u32;
                let mem_t = Arc::clone(&memory);
                let mb_t = Arc::clone(&mb);
                let ctrl_t = Arc::clone(&ctrl);
                let start = starts.clone();
                let restore_vcpu = restore
                    .as_ref()
                    .and_then(|(s, _)| s.vcpus.iter().find(|v| v.vcpu_index == i).cloned());

                threads.push(thread::spawn(move || {
                    let prepared = match restore_vcpu {
                        Some(st) => vcpu.restore_state(&st),
                        None if i == 0 => vcpu
                            .set_boot_regs(kernel_entry_gpa, fdt_gpa)
                            .and_then(|()| vcpu.set_powered_on(true)),
                        None => vcpu.set_powered_on(false),
                    };
                    let prepared = prepared.and_then(|()| vcpu.untrapped_features());
                    if let Ok(mut tids) = ctrl_t.kvm_pthreads.lock() {
                        tids.push(fabric_linux_ffi::kvm_vmm::current_pthread_id());
                    }
                    let failed = prepared.is_err();
                    let _ = start.send(prepared.map(|features| (idx, 0, features)).map_err(|e| format!("vCPU {i}: {e}")));
                    if failed {
                        return;
                    }
                    let mut last_snap = 0u64;
                    while !ctrl_t.stop.load(Ordering::SeqCst) {
                        if ctrl_t.pause.load(Ordering::SeqCst) {
                            let mut g = ctrl_t.pause_lock.lock().unwrap();
                            g.parked_vcpus += 1;
                            let cur_seq = ctrl_t.snap_seq.load(Ordering::SeqCst);
                            if cur_seq > last_snap {
                                last_snap = cur_seq;
                                if let Ok(st) = vcpu.save_state() {
                                    g.saved_vcpus[idx] = Some(st);
                                }
                                g.snap_done_count += 1;
                            }
                            ctrl_t.pause_cv.notify_all();
                            while ctrl_t.pause.load(Ordering::SeqCst)
                                && !ctrl_t.stop.load(Ordering::SeqCst)
                            {
                                let next_seq = ctrl_t.snap_seq.load(Ordering::SeqCst);
                                if next_seq > last_snap {
                                    last_snap = next_seq;
                                    if let Ok(st) = vcpu.save_state() {
                                        g.saved_vcpus[idx] = Some(st);
                                    }
                                    g.snap_done_count += 1;
                                    ctrl_t.pause_cv.notify_all();
                                }
                                g = ctrl_t.pause_cv.wait_timeout(g, Duration::from_millis(10)).unwrap().0;
                            }
                            g.parked_vcpus = g.parked_vcpus.saturating_sub(1);
                            continue;
                        }
                        if i > 0 && !vcpu.is_powered_on() {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        let res = vcpu.run_once_with_mmio(
                            |ipa, data| {
                                if let Ok(mut m) = mb_t.lock() {
                                    m.mmio_read(ipa, data);
                                }
                            },
                            |ipa, data| {
                                if let Ok(mut m) = mb_t.lock() {
                                    m.mmio_write(ipa, data, &mem_t);
                                }
                            },
                        );
                        match res {
                            Ok(fabric_linux_ffi::kvm_vmm::KvmVcpuExitEvent::SystemEvent { .. }) => {
                                ctrl_t.stop.store(true, Ordering::SeqCst);
                                break;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                eprintln!("core.vmm kvm vcpu{i} exit err: {e}");
                                ctrl_t.stop.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                }));
            }

            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            if let BackendRam::Kvm(ref kvm_vm) = *memory.backend() {
                if kvm_vm.uffd_serves_evictions() {
                    let mem_t = Arc::clone(&memory);
                    let ctrl_t = Arc::clone(&ctrl);
                    threads.push(thread::spawn(move || serve_uffd_faults(&mem_t, &ctrl_t)));
                }
            }

            // One reading of the clock of the host for all vCPUs, which then have one counter.
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            let counter_offset = match &restore {
                Some((snapshot, _)) => {
                    Some(fabric_macos_ffi::hvf_vmm::host_counter().wrapping_sub(resume_counter(snapshot)?))
                }
                None => None,
            };
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            for idx in 0..vcpus_count as usize {
                let i = idx as u32;
                let mem_t = Arc::clone(&memory);
                let mb_t = Arc::clone(&mb);
                let ctrl_t = Arc::clone(&ctrl);
                let start = starts.clone();
                let restore_vcpu = restore
                    .as_ref()
                    .and_then(|(s, _)| s.vcpus.iter().find(|v| v.vcpu_index == i).cloned());
                let restore_rd = restore
                    .as_ref()
                    .and_then(|(s, _)| s.gic.redistributors.iter().find(|r| r.vcpu_index == i).cloned());
                let restore_ic = restore
                    .as_ref()
                    .and_then(|(s, _)| s.gic.icc.iter().find(|r| r.vcpu_index == i).cloned());
                let base_copy = baseline;

                threads.push(thread::spawn(move || {
                    let BackendRam::Hvf(ref hvf_vm) = *mem_t.backend() else {
                        return;
                    };
                    let vcpu = match fabric_macos_ffi::hvf_vmm::HvfArm64Vcpu::create(i, Some(&base_copy)) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = start.send(Err(format!("vCPU {i}: {e}")));
                            return;
                        }
                    };
                    let asleep_at_start = ctrl_t.sleep.counted();
                    let handle = vcpu.raw_handle();
                    if let Ok(mut hs) = ctrl_t.hvf_handles.lock() {
                        hs.push(handle);
                    }
                    let leave = || {
                        if let Some(slicer) = &ctrl_t.slicer {
                            slicer.leave(idx);
                        }
                    };
                    let mut powered_on = restore_vcpu.as_ref().map_or(i == 0, |st| st.powered_on);
                    let prepare = || {
                        if let Some(st) = restore_vcpu {
                            if let Some(offset) = counter_offset {
                                vcpu.set_counter_offset(offset)?;
                            }
                            vcpu.restore_state(&st)?;
                            if let (Some(rd), Some(ic)) = (restore_rd, restore_ic) {
                                vcpu.restore_gic_local(&rd, &ic)?;
                            }
                        } else if i == 0 {
                            vcpu.set_reg(0, fdt_gpa)?;
                            vcpu.set_pc(kernel_entry_gpa)?;
                            vcpu.set_cpsr(0x3c5)?;
                        }
                        vcpu.untrapped_features()
                    };
                    let prepared = prepare();
                    let failed = prepared.is_err();
                    let _ = start.send(prepared.map(|features| (idx, handle, features)).map_err(|e| format!("vCPU {i}: {e}")));
                    if failed {
                        return;
                    }
                    let mut last_snap = 0u64;
                    let mut slept = asleep_at_start;
                    while !ctrl_t.stop.load(Ordering::SeqCst) {
                        if ctrl_t.pause.load(Ordering::SeqCst) {
                            leave();
                            let mut g = ctrl_t.pause_lock.lock().unwrap();
                            g.parked_vcpus += 1;
                            let cur_seq = ctrl_t.snap_seq.load(Ordering::SeqCst);
                            if cur_seq > last_snap {
                                last_snap = cur_seq;
                                if let Ok(st) = vcpu.save_state(powered_on) {
                                    g.saved_vcpus[idx] = Some(st);
                                }
                                if let Ok((rd, ic)) = vcpu.save_gic_local() {
                                    g.saved_redist[idx] = Some(rd);
                                    g.saved_icc[idx] = Some(ic);
                                }
                                g.snap_done_count += 1;
                            }
                            ctrl_t.pause_cv.notify_all();
                            while ctrl_t.pause.load(Ordering::SeqCst)
                                && !ctrl_t.stop.load(Ordering::SeqCst)
                            {
                                let next_seq = ctrl_t.snap_seq.load(Ordering::SeqCst);
                                if next_seq > last_snap {
                                    last_snap = next_seq;
                                    if let Ok(st) = vcpu.save_state(powered_on) {
                                        g.saved_vcpus[idx] = Some(st);
                                    }
                                    if let Ok((rd, ic)) = vcpu.save_gic_local() {
                                        g.saved_redist[idx] = Some(rd);
                                        g.saved_icc[idx] = Some(ic);
                                    }
                                    g.snap_done_count += 1;
                                    ctrl_t.pause_cv.notify_all();
                                }
                                g = ctrl_t.pause_cv.wait_timeout(g, Duration::from_millis(10)).unwrap().0;
                            }
                            g.parked_vcpus = g.parked_vcpus.saturating_sub(1);
                            drop(g);
                            let counted = vcpu.counter_offset().and_then(|offset| match ctrl_t.sleep.offset(offset, slept) {
                                Some((offset, counted)) => vcpu.set_counter_offset(offset).map(|()| counted),
                                None => Ok(slept),
                            });
                            match counted {
                                Ok(counted) => slept = counted,
                                Err(e) => {
                                    // The vCPUs would no longer read one counter.
                                    eprintln!("stop the guest: count the sleep of the host for vCPU {i}: {e}");
                                    ctrl_t.stop.store(true, Ordering::SeqCst);
                                }
                            }
                            continue;
                        }
                        if !powered_on {
                            let wake = {
                                let mut g = ctrl_t.pause_lock.lock().unwrap();
                                g.pending_cpu_on[idx].take()
                            };
                            if let Some((entry, ctx)) = wake {
                                powered_on = true;
                                let _ = vcpu.set_reg(0, ctx);
                                let _ = vcpu.set_pc(entry);
                                let _ = vcpu.set_cpsr(0x3c5);
                            } else {
                                thread::sleep(Duration::from_millis(5));
                                continue;
                            }
                        }
                        if let Some(wait) = ctrl_t.slicer.as_ref().and_then(|slicer| slicer.enter(idx)) {
                            thread::sleep(wait);
                            continue;
                        }
                        match vcpu.run_once(hvf_vm) {
                            Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::RemotePageFault { ipa }) => {
                                // The guest cannot run on without the page, so a pager error ends the VM.
                                if let Err(e) = mem_t.fault_in_page(ipa) {
                                    eprintln!("core.vmm hvf vcpu{i} remote page fault at 0x{ipa:x} failed: {e}");
                                    stop_vm(&ctrl_t, &mem_t);
                                    break;
                                }
                            }
                            Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::DirtyWriteFault { ipa }) => {
                                let _ = hvf_vm.mark_dirty_and_unprotect(ipa);
                            }
                            Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::MmioRead { ipa, len, srt, sse }) => {
                                let mut buf = [0u8; 8];
                                if let Ok(mut m) = mb_t.lock() {
                                    m.mmio_read(ipa, &mut buf[..len.min(8)]);
                                }
                                if srt != 31 {
                                    let mut val = u64::from_le_bytes(buf);
                                    if sse {
                                        val = match len {
                                            1 => (val as i8) as i64 as u64,
                                            2 => (val as i16) as i64 as u64,
                                            4 => (val as i32) as i64 as u64,
                                            _ => val,
                                        };
                                    }
                                    let _ = vcpu.set_reg(srt, val);
                                }
                                let _ = vcpu.advance_pc_4();
                            }
                            Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::MmioWrite { ipa, len, val, .. }) => {
                                let bytes = val.to_le_bytes();
                                if let Ok(mut m) = mb_t.lock() {
                                    m.mmio_write(ipa, &bytes[..len.min(8)], &mem_t);
                                }
                                let _ = vcpu.advance_pc_4();
                            }
                            Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::Hvc { .. }) => {
                                let fid = vcpu.get_reg(0).unwrap_or(0) as u32;
                                let x1 = vcpu.get_reg(1).unwrap_or(0);
                                let x2 = vcpu.get_reg(2).unwrap_or(0);
                                let x3 = vcpu.get_reg(3).unwrap_or(0);
                                match handle_psci_or_smccc(fid, x1, x2, x3, || sample_clock(&vcpu)) {
                                    PsciOutcome::Return(ret) => {
                                        let _ = vcpu.set_reg(0, ret);
                                    }
                                    PsciOutcome::Return4(values) => {
                                        for (reg, value) in (0..).zip(values) {
                                            let _ = vcpu.set_reg(reg, u64::from(value));
                                        }
                                    }
                                    PsciOutcome::CpuOn { target_mpidr, entry_gpa, context_id } => {
                                        let ti = fabric_schema::arm64_state::arm64_mpidr_to_vcpu_index(target_mpidr);
                                        if ti < ctrl_t.vcpus_count as usize && ti != idx {
                                            if let Ok(mut g) = ctrl_t.pause_lock.lock() {
                                                g.pending_cpu_on[ti] = Some((entry_gpa, context_id));
                                            }
                                            let _ = vcpu.set_reg(0, 0);
                                        } else {
                                            let _ = vcpu.set_reg(0, u64::MAX);
                                        }
                                    }
                                    PsciOutcome::CpuOff => {
                                        powered_on = false;
                                        leave();
                                    }
                                    PsciOutcome::SystemOff | PsciOutcome::SystemReset => {
                                        ctrl_t.stop.store(true, Ordering::SeqCst);
                                        break;
                                    }
                                }
                            }
                            Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::Wfi) => {
                                let _ = vcpu.advance_pc_4();
                                leave();
                                thread::sleep(Duration::from_millis(1));
                            }
                            Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::SysRegTrap { is_write, rt }) => {
                                if !is_write && rt != 31 {
                                    let _ = vcpu.set_reg(rt, 0);
                                }
                                let _ = vcpu.advance_pc_4();
                            }
                            Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::VTimerActivated)
                            | Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::Canceled)
                            | Ok(fabric_macos_ffi::hvf_vmm::HvfVcpuExitEvent::Unknown(_)) => {}
                            Err(e) => {
                                eprintln!("core.vmm hvf vcpu{i} exit err: {e}");
                                ctrl_t.stop.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                }));
            }

            drop(starts);
            let mut visible = None;
            let mut handles = vec![0; vcpus_count as usize];
            for _ in 0..vcpus_count {
                let start = started.recv().unwrap_or_else(|_| Err("a vCPU thread ended before it started".into()));
                match start {
                    Ok((vcpu, handle, features)) => {
                        handles[vcpu] = handle;
                        visible = Some(features);
                    }
                    Err(e) => {
                        stop_vcpus(&memory, &ctrl, &mut threads);
                        return Err(e);
                    }
                }
            }
            let guest_cpu = match &restore {
                Some((snapshot, _)) => snapshot.source_profile.guest_cpu.clone(),
                None => profile.host_cpu.as_ref().zip(visible).zip(coherence).map(
                    |((cpu, visible), (ctr_el0, clidr_el1))| Arm64GuestCpu {
                        visible,
                        ctr_el0,
                        clidr_el1,
                        ..cpu.guest(vcpus_count, ipa_bits)
                    },
                ),
            };
            // A guest that uses `SSBS` cannot go to a processor without it, which is why it has all its vCPUs online.
            if spec.shares_time() && guest_cpu.as_ref().is_none_or(|guest| guest.visible.ssbs != 0) {
                stop_vcpus(&memory, &ctrl, &mut threads);
                return Err("this host cannot hide SSBS from the guest, which then could not move to other processors".into());
            }
            let profile = CoreVmmHostProfile { guest_cpu, ..profile };
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            if ctrl.slicer.is_some() {
                let memory = Arc::clone(&memory);
                let ctrl = Arc::clone(&ctrl);
                threads.push(thread::spawn(move || end_slices(&memory, &ctrl, &handles)));
            }
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            drop(handles);

            // Restore HVF GICv3 distributor state only after all vCPUs and redistributors exist.
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            if let Some((ref snap, _)) = restore {
                if let BackendRam::Hvf(ref hvf_vm) = *memory.backend() {
                    hvf_vm.restore_gic_dist(&snap.gic)?;
                }
            }

            // The interrupt controller has its state by now, which would have taken the place of this.
            if generation.is_some() {
                mb.lock().map_err(|_| "a vCPU panicked")?.vmgenid.notify();
            }
            if start_running && restore.is_some() {
                ctrl.pause.store(false, Ordering::SeqCst);
                ctrl.wake_all();
            }

            // Background timer & async virtio poll thread (1 ms cadence).
            let mb_io = Arc::clone(&mb);
            let mem_io = Arc::clone(&memory);
            let ctrl_io = Arc::clone(&ctrl);
            let io_thread = thread::spawn(move || {
                device_thread.register();
                while !ctrl_io.stop.load(Ordering::SeqCst) {
                    if let Ok(mut m) = mb_io.lock() {
                        // Asked under the lock, so that no device takes a request after a pause has drained them all.
                        if !ctrl_io.pause.load(Ordering::SeqCst) {
                            m.timer_mem.tick();
                            for dev in &mut m.virtio {
                                dev.poll_async(&mem_io);
                            }
                        }
                    }
                    thread::park_timeout(Duration::from_millis(1));
                }
            });

            Ok(Self {
                memory,
                mb,
                spi,
                ctrl,
                profile,
                baseline,
                fdt_bytes,
                fdt_gpa,
                level0_unmodified: !spec.enable_vsock,
                threads,
                io_thread: Some(io_thread),
                shares,
                frames,
                workspace,
                dirty_log: AtomicBool::new(false),
            })
        }
    }

    /// The profile of the host with what the guest was given of a processor at its boot, here or on another host before.
    pub fn host_profile(&self) -> &CoreVmmHostProfile {
        &self.profile
    }

    /// Let the vCPUs have the time of `active` processors, from the next period on.
    pub fn set_active_vcpus(&self, active: u32) -> Result<(), String> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if let Some(slicer) = &self.ctrl.slicer {
            slicer.set_active(active);
            return Ok(());
        }
        Err(format!("this process does not hold the VM to the time of {active} processors"))
    }

    /// Update `virtio-mem` requested memory ceiling live (`target_memory_bytes` includes base RAM).
    pub fn resize_memory(&self, target_memory_bytes: u64) -> Result<(), String> {
        let base = self.memory.ram_len() as u64;
        let extra = target_memory_bytes.saturating_sub(base);
        let mut mb = self.mb.lock().map_err(|_| "mb lock".to_string())?;
        for slot in &mut mb.virtio {
            if slot.backend.set_virtio_mem_requested(extra) {
                slot.raise_config_irq();
                return Ok(());
            }
            if slot.backend.device_id() == 24 {
                return Ok(());
            }
        }
        Err("virtio-mem slot not attached to VM".into())
    }

    /// The files and directories of the host that the guest finds in its virtio-fs device [`BINDS_TAG`].
    pub fn shares(&self) -> &HostShares {
        &self.shares
    }

    /// What becomes of the frames that the guest sends.
    pub fn frames(&self) -> &FrameHold {
        &self.frames
    }

    /// Update `virtio-balloon` inflation target in bytes.
    pub fn set_balloon_bytes(&self, inflate_bytes: u64) -> Result<(), String> {
        let pages = u32::try_from(inflate_bytes / 4096).unwrap_or(u32::MAX);
        let mut mb = self.mb.lock().map_err(|_| "mb lock".to_string())?;
        for slot in &mut mb.virtio {
            if slot.backend.set_balloon_pages(pages) {
                slot.raise_config_irq();
                return Ok(());
            }
            if slot.backend.device_id() == 5 {
                return Ok(());
            }
        }
        Err("virtio-balloon slot not attached to VM".into())
    }

    /// Return `(base_bytes, plugged_bytes, requested_bytes, max_bytes, balloon_bytes)`.
    pub fn memory_status(&self) -> Result<(u64, u64, u64, u64, u64), String> {
        let base = self.memory.ram_len() as u64;
        let mb = self.mb.lock().map_err(|_| "mb lock".to_string())?;
        let (plugged, requested, region) = mb
            .virtio
            .iter()
            .find_map(|s| s.backend.virtio_mem_state())
            .map(|(p, r, reg, _)| (p, r, reg))
            .unwrap_or((0, 0, 0));
        let balloon = mb
            .virtio
            .iter()
            .find_map(|s| s.backend.balloon_pages())
            .map(|pg| u64::from(pg) * 4096)
            .unwrap_or(0);
        Ok((base, plugged, requested, base.saturating_add(region), balloon))
    }

    fn kick_all_vcpus(&self) {
        kick_vcpus(&self.ctrl, &self.memory);
    }

    pub fn pause(&self) {
        let _ = self.pause_checked();
    }

    pub fn pause_checked(&self) -> Result<(), String> {
        self.ctrl.pause.store(true, Ordering::SeqCst);
        self.kick_all_vcpus();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut g = self.ctrl.pause_lock.lock().unwrap();
        while g.parked_vcpus < self.ctrl.vcpus_count && std::time::Instant::now() < deadline {
            let (ng, timed_out) = self
                .ctrl
                .pause_cv
                .wait_timeout(g, Duration::from_millis(10))
                .unwrap();
            g = ng;
            if timed_out.timed_out() && g.parked_vcpus < self.ctrl.vcpus_count {
                drop(g);
                self.kick_all_vcpus();
                g = self.ctrl.pause_lock.lock().unwrap();
            }
        }
        let parked = g.parked_vcpus;
        drop(g);
        if parked < self.ctrl.vcpus_count {
            return Err(format!(
                "pause timed out: {parked}/{} vCPUs parked",
                self.ctrl.vcpus_count
            ));
        }
        // With the lock, no poll of the devices is under way that writes to the memory of the guest.
        let mut mb = self.mb.lock().map_err(|_| "mb lock poisoned".to_string())?;
        for device in &mut mb.virtio {
            device.drain(&self.memory);
        }
        Ok(())
    }

    pub fn resume(&self) {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        self.ctrl.sleep.count(fabric_macos_ffi::hvf_vmm::host_asleep());
        self.ctrl.pause.store(false, Ordering::SeqCst);
        self.ctrl.wake_all();
    }

    pub fn enable_dirty_log(&self) -> Result<(), String> {
        match self.memory.backend() {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.enable_dirty_log()?,
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.enable_dirty_log()?,
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => {}
        }
        self.dirty_log.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub fn take_dirty_4kb_pages(&self) -> Result<Vec<u64>, String> {
        match self.memory.backend() {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => vm.take_dirty_4kb_pages(),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(vm) => vm.take_dirty_4kb_pages(),
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => Ok(Vec::new()),
        }
    }

    /// Set whether a shadow of the VM is kept. While it is, no memory of the guest is evicted, and [`Self::workspace_log`] is kept.
    pub fn set_shadow_live_active(&self, active: bool) {
        self.memory.set_shadow_live_active(active);
        if active {
            self.workspace.start();
        } else {
            self.workspace.stop();
        }
    }

    /// What the guest changes in its workspace.
    pub fn workspace_log(&self) -> &WorkspaceLog {
        &self.workspace
    }

    /// Exercise Level 0 remote RAM eviction + fault-in on an unused tail page cleanly.
    pub fn test_level0_paging(&self, offset_bytes: u64) -> Result<(u64, u64, bool, String), String> {
        let gpa = self.memory.ram_base_gpa() + (offset_bytes & !0xfff);
        let marker = b"FABRIC_L0_PAGE_ROUNDTRIP_OK_2026";
        let mut orig = vec![0u8; 4096];
        self.memory.read_guest(gpa, &mut orig)?;
        let mut patched = orig.clone();
        patched[..marker.len()].copy_from_slice(marker);
        self.memory.write_guest(gpa, &patched)?;
        self.memory.evict_page(gpa)?;
        self.memory.fault_in_page(gpa)?;
        let mut after = vec![0u8; 4096];
        self.memory.read_guest(gpa, &mut after)?;
        let ok = &after[..marker.len()] == marker;
        // Restore original bytes so guest RAM stays pristine.
        self.memory.write_guest(gpa, &orig)?;
        let detail = match self.memory.backend() {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            BackendRam::Hvf(vm) => format!("hvf ipa_granule={}", vm.ipa_granule_bytes()),
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            BackendRam::Kvm(_) => "kvm userfaultfd".to_string(),
            BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => "mock".to_string(),
        };
        Ok((self.memory.evicted_count(), self.memory.fault_in_count(), ok, detail))
    }

    /// Ask the guest which pages it does not use, and wait up to [`FREE_PAGES_WAIT`] for what it names. `None` if it cannot say.
    ///
    /// The guest uses the pages again when this returns. The dirty log has run since before the guest named the first of them, so the next [`Self::take_dirty_4kb_pages`] has every write that came after.
    fn free_pages(&self) -> Result<Option<FreePages>, String> {
        if !self.dirty_log.load(Ordering::SeqCst) || self.ctrl.pause.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let lock = || self.mb.lock().map_err(|_| "mb lock".to_string());
        let asked = lock()?.virtio.iter_mut().position(|slot| slot.request_free_pages(&self.memory));
        let Some(balloon) = asked else {
            return Ok(None);
        };
        let deadline = Instant::now() + FREE_PAGES_WAIT;
        while !lock()?.virtio[balloon].backend.free_pages_complete() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        let pages = lock()?.virtio[balloon].take_free_pages();
        Ok(pages)
    }

    /// Write the live guest RAM without pausing vCPUs (Round 1 pre-copy), streamed in 4 MiB chunks, and return how many bytes were left out because the guest does not use them.
    ///
    /// Pages are left out only after [`Self::enable_dirty_log`]: a page that the guest takes into use again has to be in a later round.
    pub fn dump_ram_live(&self, mut files: HostFiles) -> Result<u64, String> {
        let free = self.free_pages()?;
        write_guest_ram_sparse(&self.memory, files.file(HostFile::Ram)?, free.as_ref())?;
        write_virtio_mem_bin(&self.memory, files.file(HostFile::HotplugRam)?, free.as_ref())?;
        Ok(free.map_or(0, |free| free.bytes()))
    }

    fn write_dirty_delta_file(&self, mut out: File) -> Result<(u64, u64), String> {
        let base = self.memory.ram_base_gpa();
        let ram_len = self.memory.ram_len() as u64;
        let hp_base = self.memory.hotplug_base_gpa();
        let hp_len = self.memory.hotplug_len() as u64;
        let gpas = self.take_dirty_4kb_pages()?;
        let mut valid_pages: Vec<(u64, u64)> = Vec::with_capacity(gpas.len());
        for gpa in gpas {
            let aligned = gpa & !0xfff;
            if aligned >= base && aligned + 4096 <= base + ram_len {
                valid_pages.push((aligned, (aligned - base) / 4096));
            } else if hp_len > 0 && aligned >= hp_base && aligned + 4096 <= hp_base + hp_len {
                valid_pages.push((
                    aligned,
                    CORE_VMM_HOTPLUG_PAGE_BIT | ((aligned - hp_base) / 4096),
                ));
            }
        }
        let mut buf = Vec::with_capacity(4 + valid_pages.len() * (8 + 4096));
        let count_u32 = u32::try_from(valid_pages.len())
            .map_err(|_| "dirty page count overflow".to_string())?;
        buf.extend_from_slice(&count_u32.to_le_bytes());
        let mut page = [0u8; 4096];
        for &(gpa, page_idx) in &valid_pages {
            self.memory.read_guest(gpa, &mut page)?;
            buf.extend_from_slice(&page_idx.to_le_bytes());
            buf.extend_from_slice(&page);
        }
        out.set_len(0)
            .and_then(|()| out.write_all(&buf))
            .map_err(|e| format!("write the dirty pages: {e}"))?;
        Ok((valid_pages.len() as u64, buf.len() as u64))
    }

    /// Capture dirty `4 KiB` guest RAM pages without pausing vCPUs (`[u32 count]([u64 idx][4096B])*`).
    pub fn take_dirty_ram_delta(&self, mut files: HostFiles) -> Result<(u64, u64), String> {
        self.write_dirty_delta_file(files.file(HostFile::DirtyPages)?)
    }

    /// Pause, pre-fault evicted remote pages, and write portable `core-vmm-state.cbor` + `memory.raw`.
    pub fn snapshot(&self, files: HostFiles) -> Result<(u64, u64, CoreVmmSnapshot), String> {
        self.snapshot_delta(files, false, true)
    }

    /// Pause, pre-fault evicted remote pages, write `core-vmm-state.cbor` plus either full
    /// `memory.raw` (`full_ram = true`) or dirty-page delta `dirty-pages.bin` (`full_ram = false`),
    /// optionally resuming vCPUs immediately afterward for `shadow_live` micro-checkpointing.
    pub fn snapshot_delta(
        &self,
        mut files: HostFiles,
        resume_after: bool,
        full_ram: bool,
    ) -> Result<(u64, u64, CoreVmmSnapshot), String> {
        if let Err(e) = self.pause_checked() {
            if resume_after {
                self.resume();
            }
            return Err(e);
        }
        let mut capture = || -> Result<(u64, u64, CoreVmmSnapshot), String> {
            let _ = self.memory.prefault_all_evicted()?;

            let (vcpus, _redist_opt, _icc_opt) = {
                let mut g = self.ctrl.pause_lock.lock().unwrap();
                g.snap_done_count = 0;
                self.ctrl.snap_seq.fetch_add(1, Ordering::SeqCst);
                self.ctrl.pause_cv.notify_all();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while g.snap_done_count < self.ctrl.vcpus_count
                    && std::time::Instant::now() < deadline
                {
                    g = self
                        .ctrl
                        .pause_cv
                        .wait_timeout(g, Duration::from_millis(10))
                        .unwrap()
                        .0;
                }
                let mut vs: Vec<Arm64VcpuState> =
                    g.saved_vcpus.iter().filter_map(Clone::clone).collect();
                if vs.len() != self.ctrl.vcpus_count as usize {
                    return Err(format!(
                        "snapshot vcpu capture incomplete: {}/{}",
                        vs.len(),
                        self.ctrl.vcpus_count
                    ));
                }
                vs.sort_by_key(|v| v.vcpu_index);
                let rd: Vec<GicV3RedistSnapshot> =
                    g.saved_redist.iter().filter_map(Clone::clone).collect();
                let ic: Vec<GicV3IccSnapshot> =
                    g.saved_icc.iter().filter_map(Clone::clone).collect();
                (vs, rd, ic)
            };

            let gic = match self.memory.backend() {
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                BackendRam::Hvf(vm) => {
                    let mut g = vm.save_gic_dist()?;
                    g.redistributors = _redist_opt;
                    g.icc = _icc_opt;
                    // `hv_gic` has no SPI getter, so the VMM-side shadow is the only record.
                    g.spi_line_levels = self.spi.snapshot();
                    g
                }
                // KVM reads the line levels from the in-kernel GIC itself.
                #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
                BackendRam::Kvm(vm) => vm.save_gic_snapshot(self.ctrl.vcpus_count)?,
                BackendRam::Mock(_) | BackendRam::MockWithHotplug { .. } => GicV3Snapshot {
                    spi_line_levels: self.spi.snapshot(),
                    ..GicV3Snapshot::default()
                },
            };

            let devices = self
                .mb
                .lock()
                .map_err(|_| "mb lock".to_string())?
                .snapshot();

            let snap = CoreVmmSnapshot {
                magic: CORE_VMM_SNAPSHOT_MAGIC.to_vec(),
                version: 1,
                vcpus_count: self.ctrl.vcpus_count,
                memory_bytes: self.memory.ram_len() as u64,
                ram_base_gpa: self.memory.ram_base_gpa(),
                source_profile: self.profile.clone(),
                effective_baseline: self.baseline,
                vcpus,
                gic,
                devices,
                level0_unmodified: self.level0_unmodified,
                fdt_bytes: self.fdt_bytes.clone(),
                fdt_gpa: self.fdt_gpa,
            };
            let state_bytes =
                minicbor::to_vec(&snap).map_err(|e| format!("encode snapshot: {e}"))?;
            let mut state = files.file(HostFile::State)?;
            state
                .set_len(0)
                .and_then(|()| state.write_all(&state_bytes))
                .map_err(|e| format!("write core-vmm-state.cbor: {e}"))?;

            let (ram_bytes, hp_bytes) = if full_ram {
                let len = write_guest_ram_sparse(&self.memory, files.file(HostFile::Ram)?, None)?;
                let hp = write_virtio_mem_bin(&self.memory, files.file(HostFile::HotplugRam)?, None)?;
                let _ = self.take_dirty_4kb_pages();
                (len, hp)
            } else {
                let (_cnt, bytes) = self.write_dirty_delta_file(files.file(HostFile::DirtyPages)?)?;
                (bytes, 0)
            };

            Ok((state_bytes.len() as u64, ram_bytes.saturating_add(hp_bytes), snap))
        };
        let res = capture();
        if resume_after {
            self.resume();
        }
        res
    }

    pub fn shutdown(&mut self) {
        stop_vcpus(&self.memory, &self.ctrl, &mut self.threads);
        if let Some(t) = self.io_thread.take() {
            let _ = t.join();
        }
    }
}

/// Make every vCPU leave its run call so that it sees `ctrl.stop` or `ctrl.pause`.
fn kick_vcpus(ctrl: &SharedControl, memory: &CoreVmmMemory) {
    let _ = (ctrl, memory);
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if let BackendRam::Hvf(ref vm) = *memory.backend() {
        let hs = ctrl.hvf_handles.lock().map(|g| g.clone()).unwrap_or_default();
        let _ = vm.exit_vcpus(&hs);
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        let tids = ctrl.kvm_pthreads.lock().map(|g| g.clone()).unwrap_or_default();
        for tid in tids {
            fabric_linux_ffi::kvm_vmm::kick_vcpu_pthread(tid);
        }
    }
}

/// End the VM because a guest page cannot be brought back: the guest cannot run on without it.
#[cfg_attr(
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn stop_vm(ctrl: &SharedControl, memory: &CoreVmmMemory) {
    ctrl.stop.store(true, Ordering::SeqCst);
    kick_vcpus(ctrl, memory);
}

/// How long the fault server waits for a fault before it looks at `ctrl.stop` again.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const UFFD_WAIT_MS: i32 = 20;

/// Bring evicted pages back for the vCPUs that fault on them, until the VM stops.
///
/// Independent of the pause lock, so a vCPU that faults while the VM is pausing is served and can park. A pager error ends the VM. On exit every page that is still out is faulted in, so no vCPU stays blocked on a registered page.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn serve_uffd_faults(mem: &CoreVmmMemory, ctrl: &SharedControl) {
    let BackendRam::Kvm(ref vm) = *mem.backend() else {
        return;
    };
    while !ctrl.stop.load(Ordering::SeqCst) {
        match vm.wait_uffd_fault_gpa(UFFD_WAIT_MS) {
            Ok(Some(gpa)) => {
                if let Err(e) = mem.fault_in_page(gpa) {
                    eprintln!("core.vmm kvm remote page fault at 0x{gpa:x} failed: {e}");
                    stop_vm(ctrl, mem);
                }
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("core.vmm kvm userfaultfd failed: {e}");
                stop_vm(ctrl, mem);
            }
        }
    }
    if let Err(e) = mem.prefault_all_evicted() {
        eprintln!("core.vmm kvm could not bring every evicted page back at stop: {e}");
    }
}

impl Drop for CoreVmmInstance {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;

    use fabric_schema::arm64_state::{
        CORE_VMM_VIRTIO_MEM_SECTION_BYTES, CORE_VMM_VIRTIO_MMIO_SLOTS, GuestTimerSource, validate_core_vmm_migration_pair,
    };

    use crate::core_vmm::plan::tests::{host, snapshot, spec};
    use crate::core_vmm::pmem;
    use crate::core_vmm::protocol::CoreVmmWorkerReq;
    use crate::core_vmm::virtio::VirtioDeviceBackend;

    /// The tag of a virtio-fs device, as a guest reads it.
    fn tag(slot: &VirtioMmioSlot) -> String {
        let mut tag = [0; 36];
        slot.backend.read_config(0, &mut tag);
        String::from_utf8(tag.to_vec()).unwrap().trim_end_matches('\0').to_owned()
    }

    #[test]
    fn a_vm_with_an_image_moves_only_to_pages_of_the_same_size() {
        let linux = host(40, 8);
        let mac = CoreVmmHostProfile { os: "macos".into(), host_page_size: 16_384, ..linux.clone() };
        let guest = snapshot(&plan_boot(&spec(), &mac).unwrap(), &mac).source_profile;
        let image = VirtioPmemDevice::new(CORE_VMM_VIRTIO_MEM_BASE_GPA, pmem::IMAGE_ALIGN_BYTES);
        let may_move = |image, to| {
            let source = profile_of_vm(guest.clone(), image);
            validate_core_vmm_migration_pair(&source, to, GuestTimerSource::ArchitecturalCounter).is_ok()
        };
        assert!(may_move(None, &linux));
        assert!(!may_move(Some(&image), &linux));
        assert!(may_move(Some(&image), &mac));
    }

    #[test]
    fn a_vm_with_every_device_has_a_slot_for_what_is_bound_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("disk");
        fs::write(&disk, [0; 512]).unwrap();
        fs::write(dir.path().join("kernel"), "").unwrap();
        let text = |name: &str| Some(dir.path().join(name).display().to_string());
        let mut spec = CoreVmmBootSpec {
            kernel_path: dir.path().join("kernel").display().to_string(),
            initrd_path: None,
            cmdline: String::new(),
            vcpus: 1,
            memory_bytes: 0,
            disk_path: text("disk"),
            disk_readonly: false,
            workspace_dir: text("workspace"),
            vsock_socket: text("vsock"),
            net_socket: text("net"),
            serial_log: None,
            guest_cid: 3,
            enable_vsock: true,
            use_mmio_timer_24mhz: false,
            max_vcpus: None,
            max_memory_bytes: None,
            swap_bytes: Some(1 << 30),
            dax_image_path: None,
            dax_window_max: 0,
            pool_limits: None,
            elasticity: None,
        };
        let spi = GicSpiShadow::new(Arc::new(|_, _| Ok(())));
        let devices = |spec: &CoreVmmBootSpec| {
            let hotplug = CORE_VMM_VIRTIO_MEM_SECTION_BYTES;
            let mut files = HostFiles::open(&CoreVmmWorkerReq::Boot { spec: spec.clone() }).unwrap();
            let image = VirtioPmemDevice::new(CORE_VMM_VIRTIO_MEM_BASE_GPA + hotplug, pmem::IMAGE_ALIGN_BYTES);
            build_virtio_devices(spec, &spi, hotplug, &DeviceLinks::default(), Some(image), &mut files).unwrap()
        };

        let slots = devices(&spec);
        assert_eq!(slots.len(), CORE_VMM_VIRTIO_MMIO_SLOTS);
        for (index, slot) in slots.iter().enumerate() {
            assert_eq!(slot.slot_index as usize, index);
        }
        let [.., binds, swap, image] = &slots[..] else { panic!("no slots") };
        assert_eq!(tag(binds), BINDS_TAG);
        let mut capacity = [0; 8];
        swap.read(0x100, &mut capacity);
        assert_eq!((swap.backend.device_id(), u64::from_le_bytes(capacity)), (2, (1 << 30) / 512));
        assert_eq!(image.backend.device_id(), 27);

        spec.enable_vsock = false;
        spec.swap_bytes = None;
        let tags: Vec<_> = devices(&spec).iter().filter(|slot| slot.backend.device_id() == 26).map(tag).collect();
        assert_eq!(tags, ["workspace"], "a guest without an agent mounts nothing");
    }

    #[test]
    fn a_snapshot_is_not_restored_without_a_device_that_it_has() {
        let spi = GicSpiShadow::new(Arc::new(|_, _| Ok(())));
        let motherboard = |devices: Vec<Box<dyn VirtioDeviceBackend>>| Motherboard {
            pl011: Pl011Uart::new(None, Arc::clone(&spi)),
            pl031: Pl031Rtc::new(Arc::clone(&spi)),
            vmgenid: VmGenIdDevice::new([0; 16], Arc::clone(&spi)),
            timer_mem: ArmV7TimerMem::new(1, Arc::clone(&spi)),
            virtio: (0..).zip(devices).map(|(slot, device)| VirtioMmioSlot::new(slot, device, Arc::clone(&spi))).collect(),
        };
        let balloon = || -> Box<dyn VirtioDeviceBackend> { Box::new(VirtioBalloonDevice::default()) };
        let image = || -> Box<dyn VirtioDeviceBackend> { Box::new(VirtioPmemDevice::new(0, pmem::IMAGE_ALIGN_BYTES)) };
        let mem = CoreVmmMemory::new_mock(4096);
        let snapshot = motherboard(vec![balloon(), image()]).snapshot();
        motherboard(vec![balloon(), image(), balloon()]).restore(&snapshot, &mem).unwrap();
        for lacking in [vec![balloon()], vec![balloon(), balloon()]] {
            let refused = motherboard(lacking).restore(&snapshot, &mem).unwrap_err();
            assert!(refused.contains("device 27 in slot 1"), "{refused}");
        }
    }
}

/// The free pages of a guest, from a driver that does what `drivers/virtio/virtio_balloon.c` of Linux does, to the files that a live move sends.
#[cfg(test)]
mod free_page_tests {
    use super::*;

    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;

    use crate::core_vmm::plan::tests::host;
    use crate::core_vmm::protocol::CoreVmmWorkerReq;

    const PAGE: u64 = 4096;
    const MIB: u64 = 1 << 20;
    const RAM_BYTES: usize = 32 * MIB as usize;
    const HOTPLUG_BYTES: usize = 2 * CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;

    const MUST_TELL_HOST: u32 = 1 << 0;
    const STATS_VQ: u32 = 1 << 1;
    const FREE_PAGE_HINT: u32 = 1 << 3;
    const ALL: u32 = MUST_TELL_HOST | STATS_VQ | FREE_PAGE_HINT;

    const FREE_PAGE_QUEUE: u32 = 3;
    const QUEUE_SIZE: u64 = 8;
    const STOP: u32 = 0;
    const DONE: u32 = 1;
    const DEVICE_WRITES: u16 = 2;

    /// A VM of `mem` without vCPUs, whose first device is a balloon.
    fn vm(mem: &Arc<CoreVmmMemory>) -> CoreVmmInstance {
        let spi = GicSpiShadow::new(Arc::new(|_, _| Ok(())));
        let balloon = VirtioMmioSlot::new(0, Box::new(VirtioBalloonDevice::default()), Arc::clone(&spi));
        let profile = host(40, 8);
        CoreVmmInstance {
            memory: Arc::clone(mem),
            mb: Arc::new(Mutex::new(Motherboard {
                pl011: Pl011Uart::new(None, Arc::clone(&spi)),
                pl031: Pl031Rtc::new(Arc::clone(&spi)),
                vmgenid: VmGenIdDevice::new([0; 16], Arc::clone(&spi)),
                timer_mem: ArmV7TimerMem::new(1, Arc::clone(&spi)),
                virtio: vec![balloon],
            })),
            spi,
            ctrl: Arc::new(SharedControl {
                vcpus_count: 0,
                stop: AtomicBool::new(false),
                pause: AtomicBool::new(false),
                snap_seq: AtomicU64::new(0),
                pause_lock: Mutex::new(PauseState::default()),
                pause_cv: Condvar::new(),
                hvf_handles: Mutex::new(Vec::new()),
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                slicer: None,
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                sleep: crate::core_vmm::clock::SleepOfHost::since(fabric_macos_ffi::hvf_vmm::host_asleep()),
                #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
                kvm_pthreads: Mutex::new(Vec::new()),
            }),
            baseline: profile.id_aa64,
            profile,
            fdt_bytes: Vec::new(),
            fdt_gpa: 0,
            level0_unmodified: false,
            threads: Vec::new(),
            io_thread: None,
            shares: HostShares::default(),
            frames: FrameHold::default(),
            workspace: Arc::default(),
            dirty_log: AtomicBool::new(false),
        }
    }

    /// The kernel of a guest.
    struct Guest {
        mem: Arc<CoreVmmMemory>,
        mb: Arc<Mutex<Motherboard>>,
        /// The request that it answers or has answered.
        active: u32,
        /// The number that the device showed last.
        received: u32,
        offered: u16,
        /// The runs of pages that the kernel can allocate, as start and length.
        free: Vec<(u64, u64)>,
        /// The runs that it has named and holds until the device is done.
        held: Vec<(u64, u64)>,
        /// Whether it says when it has named everything.
        stops: bool,
    }

    impl Guest {
        /// Bind the driver to the balloon of `vm`, and accept `features`.
        fn boot(vm: &CoreVmmInstance, features: u32, free: &[(u64, u64)]) -> Self {
            let guest = Self {
                mem: Arc::clone(&vm.memory),
                mb: Arc::clone(&vm.mb),
                active: STOP,
                received: STOP,
                offered: 0,
                free: free.to_vec(),
                held: Vec::new(),
                stops: true,
            };
            guest.set(0x014, 0);
            assert_eq!(features & !guest.get(0x010), 0, "a driver accepts only what the device offers");
            guest.set(0x024, 0);
            guest.set(0x020, features);
            guest.set(0x024, 1);
            guest.set(0x020, 1);
            guest.set(0x070, 1 | 2 | 8);
            assert_eq!(guest.get(0x070) & 8, 8);
            for queue in 0..=FREE_PAGE_QUEUE {
                guest.set(0x030, queue);
                guest.set(0x038, QUEUE_SIZE as u32);
                for (register, part) in [(0x080, 0), (0x090, 0x1000), (0x0a0, 0x2000)] {
                    let gpa = guest.rings(queue) + part;
                    guest.set(register, gpa as u32);
                    guest.set(register + 4, (gpa >> 32) as u32);
                }
                guest.set(0x044, 1);
            }
            guest.set(0x070, 1 | 2 | 8 | 4);
            guest
        }

        fn rings(&self, queue: u32) -> u64 {
            self.mem.ram_base_gpa() + u64::from(queue) * 0x1_0000
        }

        fn set(&self, register: u64, value: u32) {
            let mut mb = self.mb.lock().unwrap();
            mb.mmio_write(CORE_VMM_VIRTIO_MMIO_BASE + register, &value.to_le_bytes(), &self.mem);
        }

        fn get(&self, register: u64) -> u32 {
            let mut value = [0; 4];
            self.mb.lock().unwrap().mmio_read(CORE_VMM_VIRTIO_MMIO_BASE + register, &mut value);
            u32::from_le_bytes(value)
        }

        /// The number that the device shows, which the driver reads only after an interrupt.
        fn request(&mut self) -> u32 {
            if self.get(0x060) & 2 != 0 {
                self.set(0x064, 2);
                self.received = self.get(0x100 + 8);
            }
            self.received
        }

        fn offer(&mut self, gpa: u64, len: u64, flags: u16) {
            let rings = self.rings(FREE_PAGE_QUEUE);
            let index = u64::from(self.offered) % QUEUE_SIZE;
            let descriptor = rings + 16 * index;
            self.mem.write_u64(descriptor, gpa).unwrap();
            self.mem.write_u32(descriptor + 8, len as u32).unwrap();
            self.mem.write_u32(descriptor + 12, u32::from(flags)).unwrap();
            self.mem.write_u16(rings + 0x1000 + 4 + 2 * index, index as u16).unwrap();
            self.offered = self.offered.wrapping_add(1);
            self.mem.write_u16(rings + 0x1002, self.offered).unwrap();
            self.set(0x050, FREE_PAGE_QUEUE);
            assert_eq!(self.mem.read_u16(rings + 0x2002), Ok(self.offered), "the buffer is back");
        }

        fn send(&mut self, command: u32) {
            let gpa = self.rings(FREE_PAGE_QUEUE) + 0x3000;
            self.mem.write_u32(gpa, command).unwrap();
            self.offer(gpa, 4, 0);
        }

        /// Do what the device asks for. Returns the runs that the kernel has back.
        fn work(&mut self) -> Vec<(u64, u64)> {
            let request = self.request();
            if request == DONE {
                let back = std::mem::take(&mut self.held);
                self.free.extend(&back);
                return back;
            }
            if request != STOP && request != self.active {
                self.active = request;
                self.send(request);
                while self.request() == self.active {
                    let Some((gpa, len)) = self.free.pop() else { break };
                    self.offer(gpa, len, DEVICE_WRITES);
                    self.held.push((gpa, len));
                }
                if self.stops {
                    self.send(STOP);
                }
            }
            Vec::new()
        }
    }

    fn pages(runs: &[(u64, u64)]) -> BTreeSet<u64> {
        runs.iter().flat_map(|(gpa, len)| (*gpa..gpa + len).step_by(PAGE as usize)).collect()
    }

    fn page(mem: &CoreVmmMemory, gpa: u64) -> Vec<u8> {
        let mut content = vec![0; PAGE as usize];
        mem.read_guest(gpa, &mut content).unwrap();
        content
    }

    /// Dump the RAM of `vm` while its guest runs, and return the answer, the base RAM and the hotplug RAM.
    fn dump(vm: &CoreVmmInstance, dir: &Path) -> (u64, Vec<u8>, Vec<u8>) {
        let path = dir.join("ram");
        let files = HostFiles::open(&CoreVmmWorkerReq::DumpRamLive { out_path: path.display().to_string() }).unwrap();
        let free_page_bytes = vm.dump_ram_live(files).unwrap();
        (free_page_bytes, fs::read(&path).unwrap(), fs::read(dir.join("virtio-mem.bin")).unwrap())
    }

    /// [`dump`] while `guest` works, which does `with_runs` with the runs that it gets back. The guest works until the dump has ended and once more, so it has seen all that the device told it.
    fn dump_with(
        vm: &CoreVmmInstance,
        dir: &Path,
        mut guest: Guest,
        mut with_runs: impl FnMut(&Guest, Vec<(u64, u64)>) + Send + 'static,
    ) -> (u64, Vec<u8>, Vec<u8>) {
        let over = Arc::new(AtomicBool::new(false));
        let is_over = Arc::clone(&over);
        let kernel = thread::spawn(move || loop {
            let is_last = is_over.load(Ordering::SeqCst);
            let runs = guest.work();
            with_runs(&guest, runs);
            if is_last {
                break;
            }
        });
        let dumped = dump(vm, dir);
        over.store(true, Ordering::SeqCst);
        kernel.join().unwrap();
        dumped
    }

    /// Memory whose every page has content of its own, with one of two hotplug blocks plugged in.
    fn memory() -> Arc<CoreVmmMemory> {
        let mem = CoreVmmMemory::new_mock_with_hotplug(RAM_BYTES, HOTPLUG_BYTES);
        mem.plug_hotplug_range(mem.hotplug_base_gpa(), HOTPLUG_BYTES / 2).unwrap();
        for (start, len) in [(mem.ram_base_gpa() + MIB, RAM_BYTES as u64 - MIB), (mem.hotplug_base_gpa(), HOTPLUG_BYTES as u64 / 2)] {
            for gpa in (start..start + len).step_by(PAGE as usize) {
                mem.write_guest(gpa, &gpa.to_le_bytes().repeat(PAGE as usize / 8)).unwrap();
            }
        }
        mem
    }

    /// Two whole chunks of the dump, a part of one, and a part of a hotplug block.
    fn runs(mem: &CoreVmmMemory) -> Vec<(u64, u64)> {
        let ram = mem.ram_base_gpa();
        vec![(ram + 8 * MIB, 4 * MIB), (ram + 16 * MIB, 4 * MIB), (ram + 25 * MIB, 64 * 1024), (mem.hotplug_base_gpa() + MIB, MIB / 2)]
    }

    #[test]
    fn a_move_leaves_the_free_pages_out_and_carries_what_the_guest_then_writes_to_them() {
        let dir = tempfile::tempdir().unwrap();
        let mem = memory();
        let vm = vm(&mem);
        let named = runs(&mem);
        let guest = Guest::boot(&vm, ALL, &named);
        vm.enable_dirty_log().unwrap();

        // The guest uses the first page of each run again as soon as it has the run back, which can be while the dump is being written.
        let (told, tells) = std::sync::mpsc::channel();
        let (free_page_bytes, ram, hotplug) = dump_with(&vm, dir.path(), guest, move |guest, runs| {
            for (gpa, _) in runs {
                let content = [0xa5; PAGE as usize];
                guest.mem.write_guest(gpa, &content).unwrap();
                told.send((gpa, content.to_vec())).unwrap();
            }
        });
        let later_round: BTreeMap<u64, Vec<u8>> = tells.iter().collect();

        assert_eq!(later_round.len(), named.len(), "the guest has every run back");
        assert_eq!(free_page_bytes, named.iter().map(|(_, len)| len).sum::<u64>());
        let named = pages(&named);
        for (start, content) in [(mem.ram_base_gpa(), &ram), (mem.hotplug_base_gpa(), &hotplug)] {
            for (index, sent) in content.chunks(PAGE as usize).enumerate() {
                let gpa = start + index as u64 * PAGE;
                if gpa < mem.ram_base_gpa() + MIB {
                    continue; // The rings change while the dump is written.
                }
                if named.contains(&gpa) {
                    assert!(sent.iter().all(|byte| *byte == 0), "0x{gpa:x} is free and was sent");
                } else {
                    assert!(sent == page(&mem, gpa), "0x{gpa:x} is in use and was not sent");
                }
            }
        }
        for (gpa, content) in later_round {
            assert!(content == page(&mem, gpa));
        }
        assert_eq!((ram.len(), hotplug.len()), (RAM_BYTES, HOTPLUG_BYTES));
    }

    #[test]
    fn a_guest_that_has_moved_answers_the_next_request_too() {
        let dir = tempfile::tempdir().unwrap();
        let mem = memory();
        let named: u64 = runs(&mem).iter().map(|(_, len)| len).sum();
        let source = vm(&mem);
        let mut guest = Guest::boot(&source, ALL, &runs(&mem));
        let mut current = source;
        for _ in 0..3 {
            current.enable_dirty_log().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = Arc::clone(&stop);
            let kernel = thread::spawn(move || {
                while !stopped.load(Ordering::SeqCst) {
                    guest.work();
                }
                guest
            });
            let (free_page_bytes, ..) = dump(&current, dir.path());
            stop.store(true, Ordering::SeqCst);
            guest = kernel.join().unwrap();
            assert_eq!(free_page_bytes, named);

            // The guest may not have seen the end of the request before it moves, and must see it after.
            let destination = vm(&mem);
            let devices = current.mb.lock().unwrap().snapshot();
            destination.mb.lock().unwrap().restore(&devices, &mem).unwrap();
            guest.mb = Arc::clone(&destination.mb);
            guest.work();
            assert_eq!((guest.get(0x100 + 8), guest.held.len()), (DONE, 0));
            current = destination;
        }
    }

    #[test]
    fn only_a_guest_that_can_answer_is_asked_and_only_while_its_writes_are_logged() {
        let dir = tempfile::tempdir().unwrap();
        let mem = memory();
        let check = |features: u32, prepare: fn(&CoreVmmInstance)| {
            let vm = vm(&mem);
            let guest = Guest::boot(&vm, features, &runs(&mem));
            prepare(&vm);
            let (free_page_bytes, ram, _) = dump(&vm, dir.path());
            assert_eq!((free_page_bytes, guest.get(0x060), guest.get(0x100 + 8)), (0, 0, STOP));
            let used = 8 * MIB;
            assert!(ram[used as usize..][..PAGE as usize] == page(&mem, mem.ram_base_gpa() + used));
        };
        let log = |vm: &CoreVmmInstance| vm.enable_dirty_log().unwrap();
        check(MUST_TELL_HOST, log);
        check(MUST_TELL_HOST | STATS_VQ, log);
        check(MUST_TELL_HOST | FREE_PAGE_HINT, log);
        check(ALL, |_| {});
        check(ALL, |vm| {
            vm.enable_dirty_log().unwrap();
            vm.ctrl.pause.store(true, Ordering::SeqCst);
        });
        check(ALL, |vm| {
            vm.enable_dirty_log().unwrap();
            vm.mb.lock().unwrap().virtio[0].write(0x070, &0u32.to_le_bytes(), &vm.memory);
        });
    }

    #[test]
    fn a_guest_that_does_not_finish_holds_the_move_up_no_further() {
        let dir = tempfile::tempdir().unwrap();
        let mem = memory();
        let vm = vm(&mem);
        let named: u64 = runs(&mem).iter().map(|(_, len)| len).sum();
        let mut guest = Guest::boot(&vm, ALL, &runs(&mem));
        guest.stops = false;
        vm.enable_dirty_log().unwrap();
        let (told, tells) = std::sync::mpsc::channel();
        let dumped = dump_with(&vm, dir.path(), guest, move |_, runs| told.send(runs.len()).unwrap());
        assert_eq!(dumped.0, named);
        assert_eq!(tells.iter().sum::<usize>(), runs(&mem).len(), "the guest has every run back");
    }
}
