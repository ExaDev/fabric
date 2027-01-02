//! Pure-Rust VirtIO MMIO v2 transport and devices (`virtio-blk`, `virtio-vsock`,
//! `virtio-net`, `virtio-rng`, `virtio-fs`) backed by `CoreVmmMemory::pin_range` DMA guards.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use fabric_schema::arm64_state::{
    CORE_VMM_VIRTIO_SPI_BASE, VirtioFsHandle, VirtioFsNamelessFile, VirtioFsNode, VirtioFsOpenedFile, VirtioFsSnapshot,
    VirtioMmioDeviceSnapshot, VirtioQueueSnapshot,
};

use crate::core_vmm::devices::GicSpiShadow;
use crate::core_vmm::frame_hold::FrameHold;
use crate::core_vmm::free_pages::FreePages;
use crate::core_vmm::host_tree::{path_from_bytes, FileIdentity, HostAttributes, HostFileKind, HostTree};
use crate::core_vmm::memory::CoreVmmMemory;
#[cfg(unix)]
use crate::core_vmm::vsock_services::{VsockPorts, VsockServices};
use crate::guest_owner::GuestOwner;
use crate::workspace_changes::{WorkspaceChange, WorkspaceLog};

const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976;
const VIRTIO_MMIO_VERSION: u32 = 2;
const VIRTIO_MMIO_VENDOR: u32 = 0x554d_4551;
const VIRTIO_F_VERSION_1: u64 = 1 << 32;
const VIRTIO_STATUS_DRIVER_OK: u32 = 4;
const VIRTIO_STATUS_FEATURES_OK: u32 = 8;
const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTQ_AVAIL_F_NO_INTERRUPT: u16 = 1;
const QUEUE_MAX_SIZE: u32 = 256;

#[derive(Debug, Clone, Default)]
pub struct VirtQueue {
    pub size: u32,
    pub ready: bool,
    pub desc_table: u64,
    pub avail_ring: u64,
    pub used_ring: u64,
    pub next_avail: u16,
    pub next_used: u16,
}

#[derive(Debug, Clone)]
pub struct DescBuf {
    pub addr: u64,
    pub len: u32,
    pub is_write: bool,
}

impl VirtQueue {
    pub fn pop_chain(&mut self, mem: &CoreVmmMemory) -> Option<(u16, Vec<DescBuf>)> {
        if !self.ready || self.size == 0 {
            return None;
        }
        let avail_idx = mem.read_u16(self.avail_ring + 2).ok()?;
        if avail_idx == self.next_avail {
            return None;
        }
        let ring_idx = (self.next_avail as u32) % self.size;
        let head = mem
            .read_u16(self.avail_ring + 4 + (ring_idx as u64) * 2)
            .ok()?;
        self.next_avail = self.next_avail.wrapping_add(1);

        let mut chain = Vec::new();
        let mut cur = head;
        for _ in 0..self.size.min(64) {
            let base = self.desc_table + (cur as u64) * 16;
            let addr = mem.read_u64(base).ok()?;
            let len = mem.read_u32(base + 8).ok()?;
            let flags = mem.read_u16(base + 12).ok()?;
            let next = mem.read_u16(base + 14).ok()?;
            chain.push(DescBuf {
                addr,
                len,
                is_write: (flags & VIRTQ_DESC_F_WRITE) != 0,
            });
            if (flags & VIRTQ_DESC_F_NEXT) == 0 {
                break;
            }
            cur = next;
        }
        Some((head, chain))
    }

    pub fn push_used(&mut self, mem: &CoreVmmMemory, head: u16, written: u32) -> bool {
        if !self.ready || self.size == 0 {
            return false;
        }
        let ring_idx = (self.next_used as u32) % self.size;
        let elem_addr = self.used_ring + 4 + (ring_idx as u64) * 8;
        if mem.write_u32(elem_addr, u32::from(head)).is_err()
            || mem.write_u32(elem_addr + 4, written).is_err()
        {
            return false;
        }
        self.next_used = self.next_used.wrapping_add(1);
        mem.write_u16(self.used_ring + 2, self.next_used).is_ok()
    }

    /// Whether the driver wants an interrupt for the buffers that it gets back.
    fn wants_interrupt(&self, mem: &CoreVmmMemory) -> bool {
        mem.read_u16(self.avail_ring).is_ok_and(|flags| flags & VIRTQ_AVAIL_F_NO_INTERRUPT == 0)
    }

    pub fn snapshot(&self) -> VirtioQueueSnapshot {
        VirtioQueueSnapshot {
            size: self.size,
            ready: self.ready,
            desc_table: self.desc_table,
            avail_ring: self.avail_ring,
            used_ring: self.used_ring,
            next_avail: self.next_avail,
            next_used: self.next_used,
        }
    }

    pub fn restore(&mut self, s: &VirtioQueueSnapshot) {
        self.size = s.size;
        self.ready = s.ready;
        self.desc_table = s.desc_table;
        self.avail_ring = s.avail_ring;
        self.used_ring = s.used_ring;
        self.next_avail = s.next_avail;
        self.next_used = s.next_used;
    }
}

fn read_chain_readable(mem: &CoreVmmMemory, chain: &[DescBuf]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for d in chain.iter().filter(|d| !d.is_write) {
        if d.len == 0 {
            continue;
        }
        let mut buf = vec![0u8; d.len as usize];
        mem.read_guest(d.addr, &mut buf)?;
        out.extend_from_slice(&buf);
    }
    Ok(out)
}

pub(super) fn chain_writable_len(chain: &[DescBuf]) -> usize {
    chain
        .iter()
        .filter(|d| d.is_write)
        .map(|d| d.len as usize)
        .sum()
}

pub(super) fn write_chain_writable(mem: &CoreVmmMemory, chain: &[DescBuf], data: &[u8]) -> Result<u32, String> {
    let mut off = 0usize;
    for d in chain.iter().filter(|d| d.is_write) {
        if off >= data.len() {
            break;
        }
        let n = (d.len as usize).min(data.len() - off);
        if n > 0 {
            mem.write_guest(d.addr, &data[off..off + n])?;
            off += n;
        }
    }
    Ok(off as u32)
}

/// Backend device logic attached to a VirtIO MMIO v2 slot.
pub trait VirtioDeviceBackend: Send {
    fn device_id(&self) -> u32;
    fn device_features(&self) -> u64;
    fn queue_count(&self) -> usize;
    fn read_config(&self, off: u64, out: &mut [u8]);
    fn write_config(&mut self, _off: u64, _data: &[u8]) {}
    fn handle_queue_notify(
        &mut self,
        queue_idx: usize,
        queues: &mut [VirtQueue],
        mem: &CoreVmmMemory,
    ) -> bool;
    fn poll_async(&mut self, _queues: &mut [VirtQueue], _mem: &CoreVmmMemory) -> bool {
        false
    }
    /// Wait until no request that was taken out of a queue is still without its answer, and take no more. Returns whether one was answered.
    fn drain(&mut self, _queues: &mut [VirtQueue], _mem: &CoreVmmMemory) -> bool {
        false
    }
    fn set_virtio_mem_requested(&mut self, _bytes: u64) -> bool {
        false
    }
    fn virtio_mem_state(&self) -> Option<(u64, u64, u64, Vec<u8>)> {
        None
    }
    fn restore_virtio_mem(&mut self, _requested: u64, _bitmap: &[u8], _mem: &CoreVmmMemory) {}
    fn set_balloon_pages(&mut self, _num_pages: u32) -> bool {
        false
    }
    fn balloon_pages(&self) -> Option<u32> {
        None
    }
    /// Ask a driver that accepted `driver_features` which pages of `mem` it does not use. Returns whether it can answer; its configuration has then changed.
    fn request_free_pages(&mut self, _driver_features: u64, _mem: &CoreVmmMemory) -> bool {
        false
    }
    /// Whether the driver has named every page that it does not use, since the request.
    fn free_pages_complete(&self) -> bool {
        false
    }
    /// End the request, and return the pages that the driver named. Its configuration has then changed, and it uses the pages again.
    fn take_free_pages(&mut self) -> Option<FreePages> {
        None
    }
    /// The number of the last request for free pages, if there was one.
    fn free_page_request(&self) -> Option<u32> {
        None
    }
    fn restore_free_page_request(&mut self, _request: u32) {}
    /// Feature bits that the driver has to accept: the transport refuses `FEATURES_OK` without them.
    fn required_driver_features(&self) -> u64 {
        0
    }
    /// The driver wrote status `0`: the device returns to the state that it had before the driver bound to it, and touches the memory of earlier requests no more.
    fn reset(&mut self, _mem: &CoreVmmMemory) {}
    /// What the guest has open, if the device serves files. Fails if a snapshot cannot carry it.
    fn files(&self) -> Result<Option<VirtioFsSnapshot>, String> {
        Ok(None)
    }
    /// Open the files again that the guest had open. One that is lost costs the guest its descriptor and not the VM, whose source may be gone. Fails if the snapshot is not one of such a device.
    fn restore_files(&mut self, _saved: &VirtioFsSnapshot) -> Result<(), String> {
        Err("the snapshot has open files of a device that serves none".into())
    }
}

/// VirtIO MMIO v2 transport wrapping one device backend.
pub struct VirtioMmioSlot {
    pub slot_index: u32,
    pub device_features_sel: u32,
    pub driver_features: u64,
    pub driver_features_sel: u32,
    pub queue_sel: u32,
    pub interrupt_status: u32,
    pub status: u32,
    pub config_generation: u32,
    pub queues: Vec<VirtQueue>,
    pub backend: Box<dyn VirtioDeviceBackend>,
    spi: Arc<GicSpiShadow>,
}

impl VirtioMmioSlot {
    pub fn new(
        slot_index: u32,
        backend: Box<dyn VirtioDeviceBackend>,
        spi: Arc<GicSpiShadow>,
    ) -> Self {
        let qcount = backend.queue_count();
        Self {
            slot_index,
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            interrupt_status: 0,
            status: 0,
            config_generation: 0,
            queues: vec![VirtQueue::default(); qcount],
            backend,
            spi,
        }
    }

    fn raise_irq(&mut self) {
        self.interrupt_status |= 1;
        self.spi
            .set_spi_level(CORE_VMM_VIRTIO_SPI_BASE + self.slot_index, true);
    }

    pub fn raise_config_irq(&mut self) {
        self.config_generation = self.config_generation.wrapping_add(1);
        self.interrupt_status |= 2;
        self.spi
            .set_spi_level(CORE_VMM_VIRTIO_SPI_BASE + self.slot_index, true);
    }

    /// Ask the guest which pages it does not use. Returns whether the driver of this device runs and can answer.
    pub fn request_free_pages(&mut self, mem: &CoreVmmMemory) -> bool {
        let asked = self.status & VIRTIO_STATUS_DRIVER_OK != 0 && self.backend.request_free_pages(self.driver_features, mem);
        if asked {
            self.raise_config_irq();
        }
        asked
    }

    /// End [`Self::request_free_pages`], and return the pages that the guest named. It uses them again from now on.
    pub fn take_free_pages(&mut self) -> Option<FreePages> {
        let pages = self.backend.take_free_pages()?;
        self.raise_config_irq();
        Some(pages)
    }

    pub fn read(&self, off: u64, out: &mut [u8]) {
        if off >= 0x100 {
            self.backend.read_config(off - 0x100, out);
            return;
        }
        let val = match off {
            0x000 => VIRTIO_MMIO_MAGIC,
            0x004 => VIRTIO_MMIO_VERSION,
            0x008 => self.backend.device_id(),
            0x00c => VIRTIO_MMIO_VENDOR,
            0x010 => {
                let f = self.backend.device_features() | VIRTIO_F_VERSION_1;
                if self.device_features_sel == 0 {
                    f as u32
                } else if self.device_features_sel == 1 {
                    (f >> 32) as u32
                } else {
                    0
                }
            }
            0x034 => {
                if (self.queue_sel as usize) < self.queues.len() {
                    QUEUE_MAX_SIZE
                } else {
                    0
                }
            }
            0x044 => self
                .queues
                .get(self.queue_sel as usize)
                .map_or(0, |q| u32::from(q.ready)),
            0x060 => self.interrupt_status,
            0x070 => self.status,
            0x0b0 | 0x0b4 | 0x0b8 | 0x0bc => u32::MAX,
            0x0fc => self.config_generation,
            _ => 0,
        };
        let bytes = val.to_le_bytes();
        let n = out.len().min(4);
        out[..n].copy_from_slice(&bytes[..n]);
    }

    pub fn write(&mut self, off: u64, data: &[u8], mem: &CoreVmmMemory) {
        if off >= 0x100 {
            self.backend.write_config(off - 0x100, data);
            return;
        }
        let mut b = [0u8; 4];
        let n = data.len().min(4);
        b[..n].copy_from_slice(&data[..n]);
        let val = u32::from_le_bytes(b);
        match off {
            0x014 => self.device_features_sel = val,
            0x020 => {
                if self.driver_features_sel == 0 {
                    self.driver_features =
                        (self.driver_features & 0xffff_ffff_0000_0000) | u64::from(val);
                } else if self.driver_features_sel == 1 {
                    self.driver_features =
                        (self.driver_features & 0x0000_0000_ffff_ffff) | (u64::from(val) << 32);
                }
            }
            0x024 => self.driver_features_sel = val,
            0x030 => self.queue_sel = val,
            0x038 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.size = val.min(QUEUE_MAX_SIZE);
                }
            }
            0x044 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.ready = val != 0;
                }
            }
            0x050 => {
                let qi = val as usize;
                if self.backend.handle_queue_notify(qi, &mut self.queues, mem) {
                    self.raise_irq();
                }
            }
            0x064 => {
                self.interrupt_status &= !val;
                self.spi.set_spi_level(
                    CORE_VMM_VIRTIO_SPI_BASE + self.slot_index,
                    self.interrupt_status != 0,
                );
            }
            0x070 => {
                if val == 0 {
                    self.backend.reset(mem);
                    self.status = 0;
                    self.interrupt_status = 0;
                    self.spi
                        .set_spi_level(CORE_VMM_VIRTIO_SPI_BASE + self.slot_index, false);
                    for q in &mut self.queues {
                        *q = VirtQueue::default();
                    }
                } else {
                    // VirtIO 1.2 section 3.1.1: a device that cannot work with the features that the driver accepted leaves `FEATURES_OK` clear, which the driver reads back.
                    let required = self.backend.required_driver_features();
                    self.status = if val & VIRTIO_STATUS_FEATURES_OK != 0
                        && self.driver_features & required != required
                    {
                        val & !VIRTIO_STATUS_FEATURES_OK
                    } else {
                        val
                    };
                }
            }
            0x080 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.desc_table = (q.desc_table & 0xffff_ffff_0000_0000) | u64::from(val);
                }
            }
            0x084 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.desc_table = (q.desc_table & 0x0000_0000_ffff_ffff) | (u64::from(val) << 32);
                }
            }
            0x090 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.avail_ring = (q.avail_ring & 0xffff_ffff_0000_0000) | u64::from(val);
                }
            }
            0x094 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.avail_ring = (q.avail_ring & 0x0000_0000_ffff_ffff) | (u64::from(val) << 32);
                }
            }
            0x0a0 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.used_ring = (q.used_ring & 0xffff_ffff_0000_0000) | u64::from(val);
                }
            }
            0x0a4 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.used_ring = (q.used_ring & 0x0000_0000_ffff_ffff) | (u64::from(val) << 32);
                }
            }
            _ => {}
        }
    }

    pub fn poll_async(&mut self, mem: &CoreVmmMemory) {
        if self.backend.poll_async(&mut self.queues, mem) {
            self.raise_irq();
        }
    }

    /// Leave each request of the guest either answered or in its queue, so that a snapshot loses none.
    pub fn drain(&mut self, mem: &CoreVmmMemory) {
        if self.backend.drain(&mut self.queues, mem) {
            self.raise_irq();
        }
    }

    /// # Errors
    ///
    /// If the guest has something open that a snapshot cannot carry.
    pub fn snapshot(&self) -> Result<VirtioMmioDeviceSnapshot, String> {
        Ok(VirtioMmioDeviceSnapshot {
            slot_index: self.slot_index,
            device_id: self.backend.device_id(),
            device_features_sel: self.device_features_sel,
            driver_features: self.driver_features,
            driver_features_sel: self.driver_features_sel,
            queue_sel: self.queue_sel,
            interrupt_status: self.interrupt_status,
            status: self.status,
            config_generation: self.config_generation,
            queues: self.queues.iter().map(VirtQueue::snapshot).collect(),
            files: self.backend.files()?,
        })
    }

    /// # Errors
    ///
    /// If what the snapshot has of open files cannot be of this device.
    pub fn restore(&mut self, s: &VirtioMmioDeviceSnapshot) -> Result<(), String> {
        if let Some(files) = &s.files {
            self.backend.restore_files(files)?;
        }
        self.device_features_sel = s.device_features_sel;
        self.driver_features = s.driver_features;
        self.driver_features_sel = s.driver_features_sel;
        self.queue_sel = s.queue_sel;
        self.interrupt_status = s.interrupt_status;
        self.status = s.status;
        self.config_generation = s.config_generation;
        for (i, qs) in s.queues.iter().enumerate() {
            if let Some(q) = self.queues.get_mut(i) {
                q.restore(qs);
            }
        }
        self.spi.set_spi_level(
            CORE_VMM_VIRTIO_SPI_BASE + self.slot_index,
            self.interrupt_status != 0,
        );
        Ok(())
    }
}

// ============================================================================
// virtio-blk (`device_id = 2`)
// ============================================================================

pub struct VirtioBlkDevice {
    file: File,
    capacity_sectors: u64,
    readonly: bool,
    dirty_1mb: Arc<Mutex<BTreeSet<u64>>>,
}

impl VirtioBlkDevice {
    /// The disk that is in `file`, which is open for writing too unless the disk is `readonly`.
    pub fn new(file: File, readonly: bool) -> Result<Self, String> {
        let len = file
            .metadata()
            .map_err(|e| format!("stat virtio-blk: {e}"))?
            .len();
        Ok(Self {
            file,
            capacity_sectors: len / 512,
            readonly,
            dirty_1mb: Arc::new(Mutex::new(BTreeSet::new())),
        })
    }

    pub fn take_dirty_1mb_blocks(&self) -> Vec<u64> {
        self.dirty_1mb
            .lock()
            .map(|mut s| std::mem::take(&mut *s).into_iter().collect())
            .unwrap_or_default()
    }
}

impl VirtioDeviceBackend for VirtioBlkDevice {
    fn device_id(&self) -> u32 {
        2
    }

    fn device_features(&self) -> u64 {
        let mut f = 1u64 << 9; // VIRTIO_BLK_F_FLUSH
        if self.readonly {
            f |= 1u64 << 5; // VIRTIO_BLK_F_RO
        }
        f
    }

    fn queue_count(&self) -> usize {
        1
    }

    fn read_config(&self, off: u64, out: &mut [u8]) {
        let cfg = self.capacity_sectors.to_le_bytes();
        for (i, b) in out.iter_mut().enumerate() {
            *b = cfg.get((off as usize).saturating_add(i)).copied().unwrap_or(0);
        }
    }

    fn handle_queue_notify(
        &mut self,
        queue_idx: usize,
        queues: &mut [VirtQueue],
        mem: &CoreVmmMemory,
    ) -> bool {
        if queue_idx != 0 {
            return false;
        }
        let q = &mut queues[0];
        let mut used_any = false;
        while let Some((head, chain)) = q.pop_chain(mem) {
            if chain.is_empty() {
                q.push_used(mem, head, 0);
                used_any = true;
                continue;
            }
            let status_desc = chain.last().cloned();
            let mut hdr = [0u8; 16];
            let mut status: u8 = 0; // VIRTIO_BLK_S_OK
            let mut total_written = 0u32;

            if chain[0].len >= 16 && mem.read_guest(chain[0].addr, &mut hdr).is_ok() {
                let req_type = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let sector = u64::from_le_bytes([
                    hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
                ]);
                let byte_off = sector.saturating_mul(512);
                let data_descs = &chain[1..chain.len().saturating_sub(1)];
                match req_type {
                    0 => {
                        // VIRTIO_BLK_T_IN
                        if self.file.seek(SeekFrom::Start(byte_off)).is_err() {
                            status = 1;
                        } else {
                            for d in data_descs {
                                let mut buf = vec![0u8; d.len as usize];
                                if self.file.read_exact(&mut buf).is_err()
                                    || mem.write_guest(d.addr, &buf).is_err()
                                {
                                    status = 1;
                                    break;
                                }
                                total_written = total_written.saturating_add(d.len);
                            }
                        }
                    }
                    1 => {
                        // VIRTIO_BLK_T_OUT
                        if self.readonly || self.file.seek(SeekFrom::Start(byte_off)).is_err() {
                            status = 1;
                        } else {
                            let mut cur = byte_off;
                            for d in data_descs {
                                let mut buf = vec![0u8; d.len as usize];
                                if mem.read_guest(d.addr, &mut buf).is_err()
                                    || self.file.write_all(&buf).is_err()
                                {
                                    status = 1;
                                    break;
                                }
                                if let Ok(mut ds) = self.dirty_1mb.lock() {
                                    let b0 = cur / (1024 * 1024);
                                    let b1 = (cur + u64::from(d.len).saturating_sub(1)) / (1024 * 1024);
                                    for b in b0..=b1 {
                                        ds.insert(b);
                                    }
                                }
                                cur = cur.saturating_add(u64::from(d.len));
                            }
                        }
                    }
                    4 => {
                        // VIRTIO_BLK_T_FLUSH
                        if self.file.sync_data().is_err() {
                            status = 1;
                        }
                    }
                    8 => {
                        // VIRTIO_BLK_T_GET_ID
                        let id = b"fabric-core-vmm-blk\0";
                        let _ = write_chain_writable(mem, data_descs, id);
                        total_written = total_written.saturating_add(id.len() as u32);
                    }
                    _ => status = 2, // UNSUPP
                }
            } else {
                status = 1;
            }
            if let Some(sd) = status_desc {
                let _ = mem.write_guest(sd.addr, &[status]);
                total_written = total_written.saturating_add(1);
            }
            q.push_used(mem, head, total_written);
            used_any = true;
        }
        used_any
    }
}

// ============================================================================
// virtio-rng (`device_id = 4`)
// ============================================================================

pub struct VirtioRngDevice {
    random: File,
}

impl VirtioRngDevice {
    /// A source of the random bytes that `random` has.
    pub fn new(random: File) -> Self {
        Self { random }
    }
}

impl VirtioDeviceBackend for VirtioRngDevice {
    fn device_id(&self) -> u32 {
        4
    }

    fn device_features(&self) -> u64 {
        0
    }

    fn queue_count(&self) -> usize {
        1
    }

    fn read_config(&self, _off: u64, out: &mut [u8]) {
        out.fill(0);
    }

    fn handle_queue_notify(
        &mut self,
        queue_idx: usize,
        queues: &mut [VirtQueue],
        mem: &CoreVmmMemory,
    ) -> bool {
        if queue_idx != 0 {
            return false;
        }
        let q = &mut queues[0];
        let mut used = false;
        while let Some((head, chain)) = q.pop_chain(mem) {
            let mut written = 0u32;
            for d in chain.iter().filter(|d| d.is_write) {
                let mut buf = vec![0u8; d.len as usize];
                // The guest is told how much it got.
                if self.random.read_exact(&mut buf).is_err() {
                    break;
                }
                if mem.write_guest(d.addr, &buf).is_ok() {
                    written = written.saturating_add(d.len);
                }
            }
            q.push_used(mem, head, written);
            used = true;
        }
        used
    }
}

// ============================================================================
// virtio-net (`device_id = 1`, bridged via optional Unix stream socket)
// ============================================================================

const NET_GW_MAC: [u8; 6] = [0x02, 0xfa, 0xb0, 0x00, 0x00, 0xfe];
const NET_GW_IP: [u8; 4] = [10, 200, 0, 1];

pub struct VirtioNetDevice {
    mac: [u8; 6],
    #[cfg(unix)]
    listener: Option<UnixListener>,
    #[cfg(unix)]
    sock: Option<UnixStream>,
    rx_queue: VecDeque<Vec<u8>>,
    #[cfg(unix)]
    rx_rem: Vec<u8>,
    nat: crate::core_vmm::net_nat::CoreVmmNatGateway,
    frames: FrameHold,
}

impl VirtioNetDevice {
    /// A network of the VM with the gateway alone, which gets what `frames` lets go of and passes questions for names to one of `nameservers`. `listener` takes connections that carry the frames of a further host, and does not block.
    pub fn new(
        mac: [u8; 6],
        frames: FrameHold,
        #[cfg(unix)] listener: Option<UnixListener>,
        nameservers: impl FnMut() -> Vec<SocketAddr> + Send + 'static,
    ) -> Self {
        Self {
            mac,
            #[cfg(unix)]
            listener,
            #[cfg(unix)]
            sock: None,
            rx_queue: VecDeque::new(),
            #[cfg(unix)]
            rx_rem: Vec::new(),
            nat: crate::core_vmm::net_nat::CoreVmmNatGateway::new(nameservers),
            frames,
        }
    }

    /// Send on the frames that may leave, to the gateway or else to the further host.
    fn send_due(&mut self) {
        for eth in self.frames.take_due() {
            if self.nat.handle_guest_tx(&eth, self.mac, &mut self.rx_queue) {
                continue;
            }
            #[cfg(unix)]
            {
                let mut drop_sock = false;
                if let Some(ref mut s) = self.sock {
                    let len_b = (eth.len() as u32).to_le_bytes();
                    let mut frame = Vec::with_capacity(4 + eth.len());
                    frame.extend_from_slice(&len_b);
                    frame.extend_from_slice(&eth);
                    if let Err(e) = s.write_all(&frame) {
                        if e.kind() != std::io::ErrorKind::WouldBlock {
                            drop_sock = true;
                        }
                    }
                }
                if drop_sock {
                    self.sock = None;
                    self.rx_rem.clear();
                }
            }
        }
    }

    pub fn maybe_build_arp_reply(eth: &[u8]) -> Option<Vec<u8>> {
        if eth.len() < 42 {
            return None;
        }
        if eth[12..14] != [0x08, 0x06] {
            return None;
        }
        if eth[14..20] != [0x00, 0x01, 0x08, 0x00, 0x06, 0x04] {
            return None;
        }
        if eth[20..22] != [0x00, 0x01] || eth[38..42] != NET_GW_IP {
            return None;
        }
        let sender_mac = &eth[22..28];
        let sender_ip = &eth[28..32];
        let mut reply = vec![0u8; 42];
        reply[0..6].copy_from_slice(sender_mac);
        reply[6..12].copy_from_slice(&NET_GW_MAC);
        reply[12..14].copy_from_slice(&[0x08, 0x06]);
        reply[14..20].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04]);
        reply[20..22].copy_from_slice(&[0x00, 0x02]); // ARP reply
        reply[22..28].copy_from_slice(&NET_GW_MAC);
        reply[28..32].copy_from_slice(&NET_GW_IP);
        reply[32..38].copy_from_slice(sender_mac);
        reply[38..42].copy_from_slice(sender_ip);
        Some(reply)
    }

    fn drain_host_rx(&mut self) {
        #[cfg(unix)]
        {
            if let Some(ref listener) = self.listener {
                while let Ok((s, _)) = listener.accept() {
                    let _ = s.set_nonblocking(true);
                    self.sock = Some(s);
                    self.rx_rem.clear();
                }
            }
            let mut drop_sock = false;
            if let Some(ref mut s) = self.sock {
                let mut tmp = [0u8; 4096];
                loop {
                    match s.read(&mut tmp) {
                        Ok(0) => {
                            drop_sock = true;
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            drop_sock = true;
                            break;
                        }
                        Ok(n) => self.rx_rem.extend_from_slice(&tmp[..n]),
                    }
                }
            }
            if drop_sock {
                self.sock = None;
                self.rx_rem.clear();
            }
            while self.rx_rem.len() >= 4 {
                let len = u32::from_le_bytes([
                    self.rx_rem[0],
                    self.rx_rem[1],
                    self.rx_rem[2],
                    self.rx_rem[3],
                ]) as usize;
                if len == 0 || len > 65536 {
                    self.rx_rem.clear();
                    break;
                }
                if self.rx_rem.len() < 4 + len {
                    break;
                }
                let frame: Vec<u8> = self.rx_rem.drain(..4 + len).skip(4).collect();
                self.rx_queue.push_back(frame);
            }
        }
    }
}

impl VirtioDeviceBackend for VirtioNetDevice {
    fn device_id(&self) -> u32 {
        1
    }

    fn device_features(&self) -> u64 {
        (1u64 << 5) | (1u64 << 16) // VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS
    }

    fn queue_count(&self) -> usize {
        2
    }

    fn read_config(&self, off: u64, out: &mut [u8]) {
        let mut cfg = [0u8; 8];
        cfg[..6].copy_from_slice(&self.mac);
        cfg[6] = 1; // VIRTIO_NET_S_LINK_UP
        cfg[7] = 0;
        for (i, b) in out.iter_mut().enumerate() {
            *b = cfg.get((off as usize).saturating_add(i)).copied().unwrap_or(0);
        }
    }

    fn handle_queue_notify(
        &mut self,
        queue_idx: usize,
        queues: &mut [VirtQueue],
        mem: &CoreVmmMemory,
    ) -> bool {
        if queue_idx == 1 {
            // TX
            let q = &mut queues[1];
            let mut used = false;
            while let Some((head, chain)) = q.pop_chain(mem) {
                if let Ok(raw) = read_chain_readable(mem, &chain) {
                    if raw.len() > 12 {
                        let eth = &raw[12..];
                        if let Some(arp_reply) = Self::maybe_build_arp_reply(eth) {
                            self.rx_queue.push_back(arp_reply);
                        }
                        self.frames.send(eth);
                    }
                }
                q.push_used(mem, head, 0);
                used = true;
            }
            let rx_irq = self.poll_async(queues, mem);
            return used || rx_irq;
        }
        self.poll_async(queues, mem)
    }

    fn poll_async(&mut self, queues: &mut [VirtQueue], mem: &CoreVmmMemory) -> bool {
        self.send_due();
        self.nat.poll_rx(self.mac, &mut self.rx_queue);
        self.drain_host_rx();
        if self.rx_queue.is_empty() || queues.is_empty() {
            return false;
        }
        let q = &mut queues[0];
        let mut used = false;
        while let Some(frame) = self.rx_queue.front() {
            let Some((head, chain)) = q.pop_chain(mem) else {
                break;
            };
            let mut pkt = vec![0u8; 12 + frame.len()];
            pkt[12..].copy_from_slice(frame);
            let _ = self.rx_queue.pop_front();
            let written = write_chain_writable(mem, &chain, &pkt).unwrap_or(0);
            q.push_used(mem, head, written);
            used = true;
        }
        used
    }
}

// ============================================================================
// virtio-vsock (`device_id = 19`, full host<->guest `vsock.sock` CONNECT bridge)
// ============================================================================

const VSOCK_TYPE_STREAM: u16 = 1;
#[cfg_attr(not(unix), allow(dead_code))]
const VSOCK_OP_REQUEST: u16 = 1;
#[cfg_attr(not(unix), allow(dead_code))]
const VSOCK_OP_RESPONSE: u16 = 2;
#[cfg_attr(not(unix), allow(dead_code))]
const VSOCK_OP_RST: u16 = 3;
#[cfg_attr(not(unix), allow(dead_code))]
const VSOCK_OP_SHUTDOWN: u16 = 4;
const VSOCK_OP_RW: u16 = 5;
#[cfg_attr(not(unix), allow(dead_code))]
const VSOCK_OP_CREDIT_UPDATE: u16 = 6;
#[cfg_attr(not(unix), allow(dead_code))]
const VSOCK_OP_CREDIT_REQUEST: u16 = 7;
#[cfg_attr(not(unix), allow(dead_code))]
const VSOCK_BUF_ALLOC: u32 = 256 * 1024;
#[cfg_attr(not(unix), allow(dead_code))]
const VSOCK_MAX_RX_PAYLOAD: usize = 3584; // 44B hdr + 3584B <= 4096B Linux RX buf

#[derive(Debug, Clone)]
struct VsockPacket {
    src_cid: u64,
    dst_cid: u64,
    src_port: u32,
    dst_port: u32,
    op: u16,
    flags: u32,
    buf_alloc: u32,
    fwd_cnt: u32,
    payload: Vec<u8>,
}

impl VsockPacket {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(44 + self.payload.len());
        out.extend_from_slice(&self.src_cid.to_le_bytes());
        out.extend_from_slice(&self.dst_cid.to_le_bytes());
        out.extend_from_slice(&self.src_port.to_le_bytes());
        out.extend_from_slice(&self.dst_port.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&VSOCK_TYPE_STREAM.to_le_bytes());
        out.extend_from_slice(&self.op.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.buf_alloc.to_le_bytes());
        out.extend_from_slice(&self.fwd_cnt.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 44 {
            return None;
        }
        let payload_len = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]) as usize;
        if raw.len() < 44 + payload_len {
            return None;
        }
        Some(Self {
            src_cid: u64::from_le_bytes(raw[0..8].try_into().ok()?),
            dst_cid: u64::from_le_bytes(raw[8..16].try_into().ok()?),
            src_port: u32::from_le_bytes(raw[16..20].try_into().ok()?),
            dst_port: u32::from_le_bytes(raw[20..24].try_into().ok()?),
            op: u16::from_le_bytes([raw[30], raw[31]]),
            flags: u32::from_le_bytes(raw[32..36].try_into().ok()?),
            buf_alloc: u32::from_le_bytes(raw[36..40].try_into().ok()?),
            fwd_cnt: u32::from_le_bytes(raw[40..44].try_into().ok()?),
            payload: raw[44..44 + payload_len].to_vec(),
        })
    }
}

#[cfg(unix)]
struct VsockConn {
    stream: UnixStream,
    guest_port: u32,
    host_port: u32,
    connected: bool,
    fwd_cnt: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    tx_cnt: u32,
    credit_req_sent: bool,
    handshake_buf: Vec<u8>,
    ready: bool,
}

pub struct VirtioVsockDevice {
    guest_cid: u64,
    #[cfg(unix)]
    listener: Option<UnixListener>,
    #[cfg(unix)]
    services: Option<VsockServices>,
    #[cfg(unix)]
    next_host_port: u32,
    #[cfg(unix)]
    conns: BTreeMap<(u32, u32), VsockConn>,
    rx_queue: VecDeque<VsockPacket>,
}

impl VirtioVsockDevice {
    /// `host` has where the host connects to the guest, which does not block, and what connects the guest to the services of the host.
    pub fn new(guest_cid: u64, #[cfg(unix)] host: Option<(UnixListener, VsockServices)>) -> Self {
        #[cfg(unix)]
        let (listener, services) = host.unzip();
        #[cfg(unix)]
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        Self {
            guest_cid,
            #[cfg(unix)]
            listener,
            #[cfg(unix)]
            services,
            #[cfg(unix)]
            next_host_port: 20_000 + (seed % 30_000),
            #[cfg(unix)]
            conns: BTreeMap::new(),
            rx_queue: VecDeque::new(),
        }
    }

    #[cfg(not(unix))]
    fn poll_host_sockets(&mut self) {}

    #[cfg(not(unix))]
    fn handle_tx_packet(&mut self, _pkt: VsockPacket) {}

    #[cfg(unix)]
    fn poll_host_sockets(&mut self) {
        self.take_connected_services();
        if let Some(ref listener) = self.listener {
            while let Ok((s, _)) = listener.accept() {
                let _ = s.set_nonblocking(true);
                let hp = self.next_host_port;
                self.next_host_port = if self.next_host_port >= 60_000 {
                    20_000
                } else {
                    self.next_host_port + 1
                };
                self.conns.insert(
                    (hp, 0),
                    VsockConn {
                        stream: s,
                        guest_port: 0,
                        host_port: hp,
                        connected: false,
                        fwd_cnt: 0,
                        peer_buf_alloc: 0,
                        peer_fwd_cnt: 0,
                        tx_cnt: 0,
                        credit_req_sent: false,
                        handshake_buf: Vec::new(),
                        ready: false,
                    },
                );
            }
        }

        let keys: Vec<(u32, u32)> = self.conns.keys().copied().collect();
        let mut to_remove = Vec::new();
        let mut to_rekey = Vec::new();
        let mut pending_rx = Vec::new();

        for key in keys {
            let Some(conn) = self.conns.get_mut(&key) else {
                continue;
            };
            if !conn.ready {
                let mut tmp = [0u8; 128];
                match conn.stream.read(&mut tmp) {
                    Ok(0) => {
                        to_remove.push(key);
                        continue;
                    }
                    Ok(n) => conn.handshake_buf.extend_from_slice(&tmp[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => {
                        to_remove.push(key);
                        continue;
                    }
                }
                if let Some(nl) = conn.handshake_buf.iter().position(|&b| b == b'\n') {
                    let line = String::from_utf8_lossy(&conn.handshake_buf[..nl]).trim().to_string();
                    let leftover: Vec<u8> = conn.handshake_buf.drain(..=nl).collect();
                    let _ = leftover;
                    if let Some(pstr) = line.strip_prefix("CONNECT ") {
                        if let Ok(gp) = pstr.trim().parse::<u32>() {
                            conn.guest_port = gp;
                            conn.ready = true;
                            to_rekey.push((key, (conn.host_port, gp)));
                            pending_rx.push(VsockPacket {
                                src_cid: 2,
                                dst_cid: self.guest_cid,
                                src_port: conn.host_port,
                                dst_port: gp,
                                op: VSOCK_OP_REQUEST,
                                flags: 0,
                                buf_alloc: VSOCK_BUF_ALLOC,
                                fwd_cnt: 0,
                                payload: Vec::new(),
                            });
                            continue;
                        }
                    }
                    to_remove.push(key);
                }
                continue;
            }
            if !conn.connected {
                continue;
            }
            if self.rx_queue.len() + pending_rx.len() >= 128 {
                continue;
            }
            let mut peer_credit = if conn.peer_buf_alloc == 0 {
                64 * 1024usize
            } else {
                conn.peer_buf_alloc as usize
            }
            .saturating_sub(conn.tx_cnt.wrapping_sub(conn.peer_fwd_cnt) as usize);
            if peer_credit == 0 {
                if !conn.credit_req_sent {
                    conn.credit_req_sent = true;
                    pending_rx.push(VsockPacket {
                        src_cid: 2,
                        dst_cid: self.guest_cid,
                        src_port: conn.host_port,
                        dst_port: conn.guest_port,
                        op: VSOCK_OP_CREDIT_REQUEST,
                        flags: 0,
                        buf_alloc: VSOCK_BUF_ALLOC,
                        fwd_cnt: conn.fwd_cnt,
                        payload: Vec::new(),
                    });
                }
                continue;
            }
            let mut buf = [0u8; VSOCK_MAX_RX_PAYLOAD];
            loop {
                let max_read = peer_credit.min(VSOCK_MAX_RX_PAYLOAD);
                match conn.stream.read(&mut buf[..max_read]) {
                    Ok(0) => {
                        pending_rx.push(VsockPacket {
                            src_cid: 2,
                            dst_cid: self.guest_cid,
                            src_port: conn.host_port,
                            dst_port: conn.guest_port,
                            op: VSOCK_OP_SHUTDOWN,
                            flags: 3,
                            buf_alloc: VSOCK_BUF_ALLOC,
                            fwd_cnt: conn.fwd_cnt,
                            payload: Vec::new(),
                        });
                        to_remove.push(key);
                        break;
                    }
                    Ok(n) => {
                        conn.tx_cnt = conn.tx_cnt.wrapping_add(n as u32);
                        peer_credit = peer_credit.saturating_sub(n);
                        pending_rx.push(VsockPacket {
                            src_cid: 2,
                            dst_cid: self.guest_cid,
                            src_port: conn.host_port,
                            dst_port: conn.guest_port,
                            op: VSOCK_OP_RW,
                            flags: 0,
                            buf_alloc: VSOCK_BUF_ALLOC,
                            fwd_cnt: conn.fwd_cnt,
                            payload: buf[..n].to_vec(),
                        });
                        if peer_credit == 0 || pending_rx.len() >= 64 {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        pending_rx.push(VsockPacket {
                            src_cid: 2,
                            dst_cid: self.guest_cid,
                            src_port: conn.host_port,
                            dst_port: conn.guest_port,
                            op: VSOCK_OP_RST,
                            flags: 0,
                            buf_alloc: VSOCK_BUF_ALLOC,
                            fwd_cnt: conn.fwd_cnt,
                            payload: Vec::new(),
                        });
                        to_remove.push(key);
                        break;
                    }
                }
            }
        }
        for (old_k, new_k) in to_rekey {
            if let Some(c) = self.conns.remove(&old_k) {
                self.conns.insert(new_k, c);
            }
        }
        for k in to_remove {
            self.conns.remove(&k);
        }
        self.rx_queue.extend(pending_rx);
    }

    /// Tell the guest that no service of the host is at `host_port`.
    #[cfg(unix)]
    fn refuse_connection(&mut self, host_port: u32, guest_port: u32) {
        self.rx_queue.push_back(VsockPacket {
            src_cid: 2,
            dst_cid: self.guest_cid,
            src_port: host_port,
            dst_port: guest_port,
            op: VSOCK_OP_RST,
            flags: 0,
            buf_alloc: 0,
            fwd_cnt: 0,
            payload: Vec::new(),
        });
    }

    /// Complete the connections to services of the host that were answered since the last time.
    #[cfg(unix)]
    fn take_connected_services(&mut self) {
        while let Some(answer) = self.services.as_mut().and_then(VsockServices::answered) {
            let VsockPorts { host, guest } = answer.ports;
            let Some(stream) = answer.stream.filter(|stream| stream.set_nonblocking(true).is_ok()) else {
                self.refuse_connection(host, guest);
                continue;
            };
            self.conns.insert(
                (host, guest),
                VsockConn {
                    stream,
                    guest_port: guest,
                    host_port: host,
                    connected: true,
                    fwd_cnt: 0,
                    peer_buf_alloc: answer.buf_alloc,
                    peer_fwd_cnt: answer.fwd_cnt,
                    tx_cnt: 0,
                    credit_req_sent: false,
                    handshake_buf: Vec::new(),
                    ready: true,
                },
            );
            self.rx_queue.push_back(VsockPacket {
                src_cid: 2,
                dst_cid: self.guest_cid,
                src_port: host,
                dst_port: guest,
                op: VSOCK_OP_RESPONSE,
                flags: 0,
                buf_alloc: VSOCK_BUF_ALLOC,
                fwd_cnt: 0,
                payload: Vec::new(),
            });
        }
    }

    #[cfg(unix)]
    fn handle_tx_packet(&mut self, pkt: VsockPacket) {
        let key = (pkt.dst_port, pkt.src_port);
        if let Some(conn) = self.conns.get_mut(&key) {
            if pkt.buf_alloc > 0 {
                conn.peer_buf_alloc = pkt.buf_alloc;
            }
            conn.peer_fwd_cnt = pkt.fwd_cnt;
            conn.credit_req_sent = false;
        }
        match pkt.op {
            VSOCK_OP_REQUEST => {
                let asked = self.services.as_mut().is_some_and(|services| {
                    services.ask(VsockPorts { host: pkt.dst_port, guest: pkt.src_port }, pkt.buf_alloc, pkt.fwd_cnt)
                });
                if !asked {
                    self.refuse_connection(pkt.dst_port, pkt.src_port);
                }
            }
            VSOCK_OP_RESPONSE => {
                if let Some(conn) = self.conns.get_mut(&key) {
                    conn.connected = true;
                    let ack = format!("OK {}\n", conn.host_port);
                    let _ = conn.stream.write_all(ack.as_bytes());
                }
            }
            VSOCK_OP_RW => {
                if let Some(conn) = self.conns.get_mut(&key) {
                    let _ = conn.stream.set_nonblocking(false);
                    let ok = conn.stream.write_all(&pkt.payload).is_ok();
                    let _ = conn.stream.set_nonblocking(true);
                    conn.fwd_cnt = conn.fwd_cnt.wrapping_add(pkt.payload.len() as u32);
                    if ok {
                        self.rx_queue.push_back(VsockPacket {
                            src_cid: 2,
                            dst_cid: self.guest_cid,
                            src_port: conn.host_port,
                            dst_port: conn.guest_port,
                            op: VSOCK_OP_CREDIT_UPDATE,
                            flags: 0,
                            buf_alloc: VSOCK_BUF_ALLOC,
                            fwd_cnt: conn.fwd_cnt,
                            payload: Vec::new(),
                        });
                    } else {
                        self.conns.remove(&key);
                    }
                } else {
                    self.rx_queue.push_back(VsockPacket {
                        src_cid: 2,
                        dst_cid: self.guest_cid,
                        src_port: pkt.dst_port,
                        dst_port: pkt.src_port,
                        op: VSOCK_OP_RST,
                        flags: 0,
                        buf_alloc: 0,
                        fwd_cnt: 0,
                        payload: Vec::new(),
                    });
                }
            }
            VSOCK_OP_CREDIT_REQUEST => {
                if let Some(conn) = self.conns.get(&key) {
                    self.rx_queue.push_back(VsockPacket {
                        src_cid: 2,
                        dst_cid: self.guest_cid,
                        src_port: conn.host_port,
                        dst_port: conn.guest_port,
                        op: VSOCK_OP_CREDIT_UPDATE,
                        flags: 0,
                        buf_alloc: VSOCK_BUF_ALLOC,
                        fwd_cnt: conn.fwd_cnt,
                        payload: Vec::new(),
                    });
                } else {
                    self.rx_queue.push_back(VsockPacket {
                        src_cid: 2,
                        dst_cid: self.guest_cid,
                        src_port: pkt.dst_port,
                        dst_port: pkt.src_port,
                        op: VSOCK_OP_RST,
                        flags: 0,
                        buf_alloc: 0,
                        fwd_cnt: 0,
                        payload: Vec::new(),
                    });
                }
            }
            VSOCK_OP_RST | VSOCK_OP_SHUTDOWN => {
                self.conns.remove(&key);
            }
            _ => {}
        }
    }
}

impl VirtioDeviceBackend for VirtioVsockDevice {
    fn device_id(&self) -> u32 {
        19
    }

    fn device_features(&self) -> u64 {
        0
    }

    fn queue_count(&self) -> usize {
        3
    }

    fn read_config(&self, off: u64, out: &mut [u8]) {
        let cfg = self.guest_cid.to_le_bytes();
        for (i, b) in out.iter_mut().enumerate() {
            *b = cfg.get((off as usize).saturating_add(i)).copied().unwrap_or(0);
        }
    }

    fn handle_queue_notify(
        &mut self,
        queue_idx: usize,
        queues: &mut [VirtQueue],
        mem: &CoreVmmMemory,
    ) -> bool {
        if queue_idx == 1 {
            let q = &mut queues[1];
            while let Some((head, chain)) = q.pop_chain(mem) {
                if let Ok(raw) = read_chain_readable(mem, &chain) {
                    if let Some(pkt) = VsockPacket::decode(&raw) {
                        self.handle_tx_packet(pkt);
                    }
                }
                q.push_used(mem, head, 0);
            }
        }
        self.poll_async(queues, mem)
    }

    fn poll_async(&mut self, queues: &mut [VirtQueue], mem: &CoreVmmMemory) -> bool {
        self.poll_host_sockets();
        if self.rx_queue.is_empty() || queues.is_empty() {
            return false;
        }
        let q = &mut queues[0];
        let mut used = false;
        while !self.rx_queue.is_empty() {
            let Some((head, chain)) = q.pop_chain(mem) else {
                break;
            };
            let max_payload = chain_writable_len(&chain).saturating_sub(44);
            let pkt = if max_payload > 0
                && self
                    .rx_queue
                    .front()
                    .is_some_and(|p| p.op == VSOCK_OP_RW && p.payload.len() > max_payload)
            {
                let front = self.rx_queue.front_mut().expect("non-empty rx_queue");
                let tail = front.payload.split_off(max_payload);
                let prefix = std::mem::replace(&mut front.payload, tail);
                VsockPacket {
                    src_cid: front.src_cid,
                    dst_cid: front.dst_cid,
                    src_port: front.src_port,
                    dst_port: front.dst_port,
                    op: front.op,
                    flags: front.flags,
                    buf_alloc: front.buf_alloc,
                    fwd_cnt: front.fwd_cnt,
                    payload: prefix,
                }
            } else {
                self.rx_queue.pop_front().expect("non-empty rx_queue")
            };
            let bytes = pkt.encode();
            let written = write_chain_writable(mem, &chain, &bytes).unwrap_or(0);
            q.push_used(mem, head, written);
            used = true;
        }
        used
    }
}

// ============================================================================
// virtio-fs (`device_id = 26`, minimal pure-Rust FUSE 7.31 server over MMIO)
// ============================================================================

pub(super) const FUSE_LOOKUP: u32 = 1;
pub(super) const FUSE_FORGET: u32 = 2;
pub(super) const FUSE_GETATTR: u32 = 3;
const FUSE_SETATTR: u32 = 4;
pub(super) const FUSE_READLINK: u32 = 5;
const FUSE_MKDIR: u32 = 9;
const FUSE_UNLINK: u32 = 10;
const FUSE_RMDIR: u32 = 11;
pub(super) const FUSE_RENAME: u32 = 12;
pub(super) const FUSE_OPEN: u32 = 14;
pub(super) const FUSE_READ: u32 = 15;
pub(super) const FUSE_WRITE: u32 = 16;
pub(super) const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_FSYNC: u32 = 20;
const FUSE_FLUSH: u32 = 25;
pub(super) const FUSE_INIT: u32 = 26;
pub(super) const FUSE_OPENDIR: u32 = 27;
pub(super) const FUSE_READDIR: u32 = 28;
pub(super) const FUSE_RELEASEDIR: u32 = 29;
pub(super) const FUSE_FSYNCDIR: u32 = 30;
pub(super) const FUSE_ACCESS: u32 = 34;
pub(super) const FUSE_CREATE: u32 = 35;

/// Error numbers of Linux, as a FUSE reply carries them.
pub(super) const ENOENT: i32 = -2;
pub(super) const EXDEV: i32 = -18;
pub(super) const EINVAL: i32 = -22;
pub(super) const EROFS: i32 = -30;
const ELOOP: i32 = -40;

/// Type of a directory entry in the reply to `FUSE_READDIR`.
pub(super) const DT_DIR: u32 = 4;
pub(super) const DT_REG: u32 = 8;
const DT_LNK: u32 = 10;

/// Bits of `fuse_setattr_in.valid`.
const FATTR_MODE: u32 = 1 << 0;
const FATTR_UID: u32 = 1 << 1;
const FATTR_GID: u32 = 1 << 2;
const FATTR_SIZE: u32 = 1 << 3;

/// The most that the open files without a name may have in them together for a snapshot to carry them. A shadow gets them with each epoch, in the one frame that has the state of the VM.
pub const NAMELESS_BYTES_MAX: usize = 2 * 1024 * 1024;

/// The most that the paths of a snapshot may take. Those of the open files have to fit, and the directories get what is left.
pub const SAVED_PATHS_BYTES_MAX: usize = 1024 * 1024;

/// More than what is encoded beside the path of an open file or of a node.
const BESIDE_SAVED_PATH: usize = 32;

/// The error number that a FUSE reply carries for `e`: negative, and `EIO` if the host gave none.
fn errno(e: &std::io::Error) -> i32 {
    #[cfg(unix)]
    if let Some(number) = e.raw_os_error().and_then(linux_errno) {
        return -number;
    }
    if e.kind() == std::io::ErrorKind::NotFound { -2 } else { -5 }
}

/// The number that Linux has for the error that this host calls `raw`, if a workspace can cause it.
#[cfg(unix)]
fn linux_errno(raw: i32) -> Option<i32> {
    use rustix::io::Errno;
    let error = Errno::from_raw_os_error(raw);
    Some(match error {
        Errno::PERM => 1,
        Errno::NOENT => 2,
        Errno::ACCESS => 13,
        Errno::NOSPC => 28,
        Errno::ROFS => 30,
        Errno::NOTSUP => 95,
        Errno::DQUOT => 122,
        _ => return None,
    })
}

pub struct VirtioFsDevice {
    tag: [u8; 36],
    tree: HostTree,
    next_fh: u64,
    ino_to_path: BTreeMap<u64, PathBuf>,
    path_to_ino: BTreeMap<PathBuf, u64>,
    /// The directories whose node ids do not follow from their paths. A process can be in one without a handle, and a guest looks up again whatever else it has not open.
    own_dirs: BTreeSet<u64>,
    handles: BTreeMap<u64, OpenFile>,
    /// Set if this serves one share of a device with several.
    share: Option<ShareOf>,
    /// Learns of every change that the guest makes.
    log: Option<Arc<WorkspaceLog>>,
}

/// A file that the guest has open.
struct OpenFile {
    file: File,
    node: u64,
    is_writable: bool,
    /// Where it is below the root. `None` once the guest has deleted it or put another file in its place.
    path: Option<PathBuf>,
}

/// What a node is.
enum NodeFile {
    /// What is at this path below the root.
    At(PathBuf),
    /// A file that is open and has no name.
    Nameless(File),
}

/// The name that `bytes` start with, up to a zero byte, and what comes after that.
fn fuse_name(bytes: &[u8]) -> (String, &[u8]) {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    (String::from_utf8_lossy(&bytes[..end]).into_owned(), bytes.get(end + 1..).unwrap_or_default())
}

/// Where `path` is once `from` is renamed to `to`. `None` if it is neither that nor below it.
fn moved_path(path: &Path, from: &Path, to: &Path) -> Option<PathBuf> {
    let rest = path.strip_prefix(from).ok()?;
    // Joining an empty path would add a slash.
    Some(if rest.as_os_str().is_empty() { to.to_owned() } else { to.join(rest) })
}

/// The number at `at` in the payload of a request. `None` if the request is too short for it.
fn fuse_u64(payload: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(payload.get(at..at + 8)?.try_into().ok()?))
}

/// Node ids of a share have its number in the bits from here on, so that they differ from those of the other shares of its device.
pub(super) const SHARE_SHIFT: u32 = 48;

struct ShareOf {
    number: u16,
    read_only: bool,
}

impl VirtioFsDevice {
    /// Serve the whole of `tree` as the device with the tag `tag_str`.
    pub fn new(tag_str: &str, tree: HostTree) -> Self {
        let mut tag = [0u8; 36];
        let b = tag_str.as_bytes();
        let n = b.len().min(36);
        tag[..n].copy_from_slice(&b[..n]);
        Self::serving(tag, tree, None)
    }

    /// Serve `tree` as the share `number` of a device with several.
    pub(super) fn share(number: u16, tree: HostTree, read_only: bool) -> Self {
        Self::serving([0; 36], tree, Some(ShareOf { number, read_only }))
    }

    fn serving(tag: [u8; 36], tree: HostTree, share: Option<ShareOf>) -> Self {
        let mut device = Self {
            tag,
            tree,
            next_fh: 1,
            ino_to_path: BTreeMap::new(),
            path_to_ino: BTreeMap::new(),
            own_dirs: BTreeSet::new(),
            handles: BTreeMap::new(),
            share,
            log: None,
        };
        device.register_path(PathBuf::new());
        device
    }

    /// Note in `log` what the guest changes, before it learns that the change is done.
    pub fn logging(self, log: Arc<WorkspaceLog>) -> Self {
        Self { log: Some(log), ..self }
    }

    /// The node id that `id` is as one of this file system.
    fn own_node(&self, id: u64) -> u64 {
        match &self.share {
            Some(share) => u64::from(share.number) << SHARE_SHIFT | id & ((1 << SHARE_SHIFT) - 1),
            None => id,
        }
    }

    /// The reply to a lookup of the root of this file system in the directory above it.
    pub(super) fn root_entry(&self) -> Result<Vec<u8>, i32> {
        Ok(Self::encode_entry(self.own_node(1), &self.stat(Path::new(""))?))
    }

    pub(super) fn serves_directory(&self) -> bool {
        self.tree.is_dir()
    }

    /// Whether the request changes the file system or opens a file for that.
    fn would_change(opcode: u32, payload: &[u8]) -> bool {
        const O_ACCMODE: u8 = 3;
        match opcode {
            FUSE_OPEN => payload.first().is_some_and(|flags| flags & O_ACCMODE != 0),
            _ => matches!(
                opcode,
                FUSE_SETATTR | FUSE_CREATE | FUSE_MKDIR | FUSE_UNLINK | FUSE_RMDIR | FUSE_RENAME | FUSE_WRITE
            ),
        }
    }

    /// What the request changes if it succeeds. Paths are those from before it.
    ///
    /// A file that is written again stays the same one and may have other names, so only its content counts as changed.
    fn changes_of(&mut self, opcode: u32, nodeid: u64, payload: &[u8]) -> Vec<(PathBuf, WorkspaceChange)> {
        let from = |offset| WorkspaceChange::Content { offset, length: u64::MAX };
        let named = |path: Option<PathBuf>| path.map(|path| (path, WorkspaceChange::Name));
        match opcode {
            FUSE_WRITE => {
                let numbers = (fuse_u64(payload, 0), fuse_u64(payload, 8), fuse_u64(payload, 16));
                let (Some(handle), Some(offset), Some(size)) = numbers else { return Vec::new() };
                // No copy of the workspace has a file without a name.
                let Some(path) = self.handles.get(&handle).and_then(|open| open.path.clone()) else { return Vec::new() };
                // The other half of the last number is flags.
                let length = size & u64::from(u32::MAX);
                vec![(path, WorkspaceChange::Content { offset, length })]
            }
            FUSE_SETATTR => {
                let Some(path) = self.resolve_inode(nodeid) else { return Vec::new() };
                let size = payload.first().filter(|&&valid| u32::from(valid) & FATTR_SIZE != 0).and_then(|_| fuse_u64(payload, 16));
                let cut = size.map(|size| (path.clone(), from(size)));
                cut.into_iter().chain([(path, WorkspaceChange::Attributes)]).collect()
            }
            FUSE_CREATE => {
                let (name, _) = fuse_name(payload.get(16..).unwrap_or_default());
                let Some(path) = self.safe_child(nodeid, &name) else { return Vec::new() };
                if self.tree.attributes(&path).is_ok() {
                    return vec![(path.clone(), from(0)), (path, WorkspaceChange::Attributes)];
                }
                vec![(path, WorkspaceChange::Name)]
            }
            FUSE_MKDIR => {
                let (name, _) = fuse_name(payload.get(8..).unwrap_or_default());
                named(self.safe_child(nodeid, &name)).into_iter().collect()
            }
            FUSE_UNLINK | FUSE_RMDIR => {
                let (name, _) = fuse_name(payload);
                named(self.safe_child(nodeid, &name)).into_iter().collect()
            }
            FUSE_RENAME => {
                let Some(new_dir) = fuse_u64(payload, 0) else { return Vec::new() };
                let (old_name, rest) = fuse_name(&payload[8..]);
                let (new_name, _) = fuse_name(rest);
                let old = named(self.safe_child(nodeid, &old_name));
                old.into_iter().chain(named(self.safe_child(new_dir, &new_name))).collect()
            }
            _ => Vec::new(),
        }
    }

    /// The node id of the file at `path` below the root. It follows from the path alone, so it is the same after a move to another host. A file that was renamed has the one of its first path instead.
    pub fn deterministic_inode_for(&self, path: &Path) -> u64 {
        if path.as_os_str().is_empty() {
            return self.own_node(1);
        }
        self.node_of_digest(blake3::hash(path.to_string_lossy().as_bytes()))
    }

    fn node_of_digest(&self, digest: blake3::Hash) -> u64 {
        let h = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap_or([2; 8]));
        self.own_node(h).max(self.own_node(2))
    }

    /// Nothing that was at `path` or below it is there any more. What is open of it stays so.
    fn forget_path(&mut self, path: &Path) {
        for open in self.handles.values_mut() {
            open.path.take_if(|named| named.starts_with(path));
        }
        for (_, gone) in self.path_to_ino.extract_if(.., |named, _| named.starts_with(path)) {
            self.ino_to_path.remove(&gone);
            self.own_dirs.remove(&gone);
        }
    }

    /// Have what was at `from` keep its handles and its node ids at `to`, and all below it. The guest goes on using them for what it has open, and for the directory that a process is in.
    fn move_path(&mut self, from: &Path, to: &Path) {
        if from == to {
            return;
        }
        self.forget_path(to);
        for path in self.handles.values_mut().filter_map(|open| open.path.as_mut()) {
            if let Some(moved) = moved_path(path, from, to) {
                *path = moved;
            }
        }
        let moved: Vec<_> = self.path_to_ino.extract_if(.., |path, _| path.starts_with(from)).collect();
        for (path, ino) in moved {
            let path = moved_path(&path, from, to).unwrap_or(path);
            self.note_own_dir(ino, &path);
            self.ino_to_path.insert(ino, path.clone());
            self.path_to_ino.insert(path, ino);
        }
    }

    /// The node id `ino` of what is at `path` does not follow from that.
    fn note_own_dir(&mut self, ino: u64, path: &Path) {
        if self.tree.attributes(path).is_ok_and(|found| found.kind == HostFileKind::Directory) {
            self.own_dirs.insert(ino);
        }
    }

    fn scan_and_register(&mut self, dir: &Path, depth: usize, visited: &mut usize) {
        if depth > 8 || *visited >= 4096 {
            return;
        }
        let Ok(found) = self.tree.list(dir) else { return };
        for (name, kind) in found {
            if *visited >= 4096 {
                return;
            }
            *visited += 1;
            let p = dir.join(name);
            self.register_path(p.clone());
            if kind == HostFileKind::Directory {
                self.scan_and_register(&p, depth + 1, visited);
            }
        }
    }

    /// The path below the root of the file that has the node id `nodeid`.
    pub fn resolve_inode(&mut self, nodeid: u64) -> Option<PathBuf> {
        if let Some(p) = self.ino_to_path.get(&nodeid) {
            return Some(p.clone());
        }
        let mut visited = 0usize;
        self.scan_and_register(Path::new(""), 0, &mut visited);
        self.ino_to_path.get(&nodeid).cloned()
    }

    fn safe_child(&mut self, parent_ino: u64, name: &str) -> Option<PathBuf> {
        if name.is_empty() || name.contains('/') || name == ".." || name == "." {
            return None;
        }
        let parent = self.resolve_inode(parent_ino)?;
        // The host would follow it, out of the root as well. A guest follows its links itself.
        if self.tree.is_symlink(&parent) {
            return None;
        }
        Some(parent.join(name))
    }

    fn register_path(&mut self, p: PathBuf) -> u64 {
        if let Some(&ino) = self.path_to_ino.get(&p) {
            return ino;
        }
        let derived = self.deterministic_inode_for(&p);
        let mut ino = derived;
        // A file that was at `p` and has another path now, or none and is open, keeps the id.
        while self.ino_to_path.contains_key(&ino) || self.handles.values().any(|open| open.node == ino) {
            ino = self.node_of_digest(blake3::hash(&ino.to_le_bytes()));
        }
        if ino != derived {
            self.note_own_dir(ino, &p);
        }
        self.ino_to_path.insert(ino, p.clone());
        self.path_to_ino.insert(p, ino);
        ino
    }

    /// What the node `nodeid` is, or the error number if it is nothing.
    fn file_of_node(&mut self, nodeid: u64) -> Result<NodeFile, i32> {
        if !self.ino_to_path.contains_key(&nodeid) {
            let nameless = self.handles.values().filter(|open| open.node == nodeid && open.path.is_none());
            if let Some(open) = nameless.max_by_key(|open| open.is_writable) {
                return open.file.try_clone().map(NodeFile::Nameless).map_err(|e| errno(&e));
            }
        }
        self.resolve_inode(nodeid).map(NodeFile::At).ok_or(ENOENT)
    }

    fn stat_node(&self, node: &NodeFile) -> Result<(HostAttributes, GuestOwner), i32> {
        let file = match node {
            NodeFile::At(path) => return self.stat(path),
            NodeFile::Nameless(file) => file,
        };
        let found = HostTree::attributes_of_open(file).map_err(|e| errno(&e))?;
        let owner = HostTree::owner_of_open(file).map_err(|e| errno(&e))?;
        Ok((found, owner.unwrap_or_else(|| self.unrecorded_owner(&found))))
    }

    /// Do what `payload`, a `fuse_setattr_in`, asks of `node`.
    fn set_attributes(&self, node: &NodeFile, payload: &[u8]) -> Result<(), i32> {
        let word = |at: usize| Some(u32::from_le_bytes(payload.get(at..at + 4)?.try_into().ok()?));
        let valid = word(0).unwrap_or(0);
        let asked = |bit: u32| valid & bit != 0;
        if let Some(size) = fuse_u64(payload, 16).filter(|_| asked(FATTR_SIZE)) {
            let _ = match node {
                NodeFile::At(path) => self.tree.open_file(path, true).and_then(|file| file.set_len(size)),
                NodeFile::Nameless(file) => file.set_len(size),
            };
        }
        if let (true, Some(uid), Some(gid)) = (asked(FATTR_UID | FATTR_GID), word(76), word(80)) {
            let (_, mut owner) = self.stat_node(node)?;
            if asked(FATTR_UID) {
                owner.uid = uid;
            }
            if asked(FATTR_GID) {
                owner.gid = gid;
            }
            let recorded = match node {
                NodeFile::At(path) => self.tree.set_owner(path, owner),
                NodeFile::Nameless(file) => HostTree::set_owner_of_open(file, owner),
            };
            recorded.map_err(|e| errno(&e))?;
        }
        if let Some(mode) = word(68).filter(|_| asked(FATTR_MODE)) {
            let _ = match node {
                NodeFile::At(path) => self.tree.set_mode(path, mode),
                NodeFile::Nameless(file) => HostTree::set_mode_of_open(file, mode),
            };
        }
        Ok(())
    }

    /// The file of `open` as a snapshot carries one without a name. Takes what it needs of the `left` bytes.
    fn save_nameless(open: &OpenFile, left: &mut usize) -> Result<VirtioFsNamelessFile, String> {
        let failed = |e: std::io::Error| format!("read a deleted file that the guest has open: {e}");
        let mut content = Vec::new();
        let mut file = &open.file;
        file.seek(SeekFrom::Start(0)).map_err(failed)?;
        file.take(*left as u64 + 1).read_to_end(&mut content).map_err(failed)?;
        *left = left.checked_sub(content.len()).ok_or_else(|| {
            format!("the guest has deleted files open in its workspace that have more than {NAMELESS_BYTES_MAX} bytes together, which a snapshot does not carry")
        })?;
        Ok(VirtioFsNamelessFile {
            content,
            mode: HostTree::attributes_of_open(file).map_err(failed)?.mode & 0o7777,
            owner: HostTree::owner_of_open(file).map_err(failed)?.map(|owner| (owner.uid, owner.gid)),
        })
    }

    /// The reverse of [`Self::save_nameless`].
    fn restore_nameless(&self, saved: &VirtioFsNamelessFile) -> std::io::Result<File> {
        let file = self.tree.create_nameless()?;
        (&file).write_all(&saved.content)?;
        if let Some((uid, gid)) = saved.owner {
            HostTree::set_owner_of_open(&file, GuestOwner { uid, gid })?;
        }
        HostTree::set_mode_of_open(&file, saved.mode)?;
        Ok(file)
    }

    /// A path from a snapshot, which must not lead out of the root.
    fn saved_path(bytes: &[u8]) -> Result<PathBuf, String> {
        let path = path_from_bytes(bytes).map_err(|e| format!("a path in the snapshot: {e}"))?;
        if path.components().all(|part| matches!(part, Component::Normal(_))) {
            Ok(path)
        } else {
            Err(format!("the snapshot has a file at {}, which is not below the root", path.display()))
        }
    }

    /// What the guest is told about the file at `path`, or the error number for it.
    fn stat(&self, path: &Path) -> Result<(HostAttributes, GuestOwner), i32> {
        let (found, owner) = self.tree.attributes_and_owner(path).map_err(|e| errno(&e))?;
        Ok((found, owner.unwrap_or_else(|| self.unrecorded_owner(&found))))
    }

    /// The owner of a file that no guest gave one. A workspace is made for the guest, whose root owns it. A share has files of the host, and which user may read them is for the host to say.
    fn unrecorded_owner(&self, found: &HostAttributes) -> GuestOwner {
        match self.share {
            Some(_) => GuestOwner { uid: found.uid, gid: found.gid },
            None => GuestOwner::ROOT,
        }
    }

    /// Give the new file or directory at `path` to the user of the request `req`, and to the group of that user or of the directory it is in.
    fn own_new(&self, req: &[u8], path: &Path) -> Result<(), i32> {
        let id = |at: usize| u32::from_le_bytes(req[at..at + 4].try_into().unwrap_or([0; 4]));
        let gid = self.group_of_parent(path)?.unwrap_or_else(|| id(28));
        self.tree.set_owner(path, GuestOwner { uid: id(24), gid }).map_err(|e| errno(&e))
    }

    /// The group that the new file or directory at `path` gets from the directory it is in, if that has the set-group-ID bit. Gives a directory the bit too.
    fn group_of_parent(&self, path: &Path) -> Result<Option<u32>, i32> {
        let Some(parent) = path.parent() else { return Ok(None) };
        let (found, of_parent) = self.stat(parent)?;
        if found.mode & 0o2000 == 0 {
            return Ok(None);
        }
        let new = self.tree.attributes(path).map_err(|e| errno(&e))?;
        if new.kind == HostFileKind::Directory {
            self.tree.set_mode(path, new.mode & 0o7777 | 0o2000).map_err(|e| errno(&e))?;
        }
        Ok(Some(of_parent.gid))
    }

    fn encode_attr(ino: u64, (found, owner): &(HostAttributes, GuestOwner)) -> [u8; 88] {
        let mut out = [0u8; 88];
        out[0..8].copy_from_slice(&ino.to_le_bytes());
        out[8..16].copy_from_slice(&found.size.to_le_bytes());
        out[16..24].copy_from_slice(&found.blocks.to_le_bytes());
        for (index, (seconds, nanoseconds)) in found.times.iter().enumerate() {
            out[24 + 8 * index..][..8].copy_from_slice(&seconds.to_le_bytes());
            out[48 + 4 * index..][..4].copy_from_slice(&nanoseconds.to_le_bytes());
        }
        out[60..64].copy_from_slice(&found.mode.to_le_bytes());
        out[64..68].copy_from_slice(&found.nlink.to_le_bytes());
        out[68..72].copy_from_slice(&owner.uid.to_le_bytes());
        out[72..76].copy_from_slice(&owner.gid.to_le_bytes());
        out[80..84].copy_from_slice(&4096u32.to_le_bytes()); // blksize
        out
    }

    fn encode_entry(ino: u64, stat: &(HostAttributes, GuestOwner)) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&ino.to_le_bytes()); // nodeid
        out.extend_from_slice(&1u64.to_le_bytes()); // generation
        out.extend_from_slice(&0u64.to_le_bytes()); // entry_valid = 0 (always revalidate post-migration)
        out.extend_from_slice(&0u64.to_le_bytes()); // attr_valid = 0
        out.extend_from_slice(&0u32.to_le_bytes()); // entry_valid_nsec
        out.extend_from_slice(&0u32.to_le_bytes()); // attr_valid_nsec
        out.extend_from_slice(&Self::encode_attr(ino, stat));
        out
    }

    pub(super) fn reply(unique: u64, err: i32, body: &[u8]) -> Vec<u8> {
        let total = (16 + body.len()) as u32;
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&err.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    /// Answer the FUSE request `req`, header included. `None` if it wants no answer. Leaves the check of the mode against the user to the kernel of the guest, which does it for every virtio-fs.
    pub fn handle_fuse(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 40 {
            return None;
        }
        let Some(log) = self.log.clone() else { return self.serve(req) };
        let opcode = u32::from_le_bytes(req[4..8].try_into().ok()?);
        let nodeid = u64::from_le_bytes(req[16..24].try_into().ok()?);
        let changes = self.changes_of(opcode, nodeid, &req[40..]);
        let answer = self.serve(req);
        // One that failed can have been done in part.
        for (path, change) in changes {
            log.note(&path, change);
        }
        answer
    }

    /// The same for a request that is at least as long as its header, without a word to the log.
    fn serve(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        let opcode = u32::from_le_bytes(req[4..8].try_into().ok()?);
        let unique = u64::from_le_bytes(req[8..16].try_into().ok()?);
        let nodeid = u64::from_le_bytes(req[16..24].try_into().ok()?);
        let payload = &req[40..];

        if self.share.as_ref().is_some_and(|share| share.read_only) && Self::would_change(opcode, payload) {
            return Some(Self::reply(unique, EROFS, &[]));
        }
        match opcode {
            FUSE_FORGET => None,
            FUSE_INIT => Some(Self::reply(unique, 0, &fuse_init())),
            FUSE_LOOKUP => {
                let end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
                let name = String::from_utf8_lossy(&payload[..end]).into_owned();
                let Some(path) = self.safe_child(nodeid, &name) else {
                    return Some(Self::reply(unique, -2, &[])); // ENOENT
                };
                match self.stat(&path) {
                    Ok(stat) => {
                        let ino = self.register_path(path);
                        Some(Self::reply(unique, 0, &Self::encode_entry(ino, &stat)))
                    }
                    Err(e) => Some(Self::reply(unique, e, &[])),
                }
            }
            FUSE_READLINK => {
                let target = self.resolve_inode(nodeid).ok_or(ENOENT);
                match target.and_then(|path| self.tree.read_link(&path).map_err(|e| errno(&e))) {
                    Ok(target) => Some(Self::reply(unique, 0, &target)),
                    Err(e) => Some(Self::reply(unique, e, &[])),
                }
            }
            FUSE_GETATTR => {
                match self.file_of_node(nodeid).and_then(|node| self.stat_node(&node)) {
                    Ok(stat) => {
                        let mut body = Vec::with_capacity(104);
                        body.extend_from_slice(&0u64.to_le_bytes()); // attr_valid = 0
                        body.extend_from_slice(&0u32.to_le_bytes());
                        body.extend_from_slice(&0u32.to_le_bytes());
                        body.extend_from_slice(&Self::encode_attr(nodeid, &stat));
                        Some(Self::reply(unique, 0, &body))
                    }
                    Err(e) => Some(Self::reply(unique, e, &[])),
                }
            }
            FUSE_SETATTR => {
                let changed = self.file_of_node(nodeid).and_then(|node| {
                    if matches!(&node, NodeFile::At(path) if self.tree.is_symlink(path)) {
                        return Err(ELOOP);
                    }
                    self.set_attributes(&node, payload)?;
                    self.stat_node(&node)
                });
                match changed {
                    Ok(stat) => {
                        let mut body = Vec::with_capacity(104);
                        body.extend_from_slice(&0u64.to_le_bytes()); // attr_valid = 0
                        body.extend_from_slice(&0u32.to_le_bytes());
                        body.extend_from_slice(&0u32.to_le_bytes());
                        body.extend_from_slice(&Self::encode_attr(nodeid, &stat));
                        Some(Self::reply(unique, 0, &body))
                    }
                    Err(e) => Some(Self::reply(unique, e, &[])),
                }
            }
            FUSE_OPEN | FUSE_OPENDIR => {
                let Some(path) = self.resolve_inode(nodeid) else {
                    return Some(Self::reply(unique, -2, &[]));
                };
                if self.tree.is_symlink(&path) {
                    return Some(Self::reply(unique, ELOOP, &[]));
                }
                let fh = self.next_fh;
                self.next_fh += 1;
                if opcode == FUSE_OPEN {
                    let flags = if payload.len() >= 4 {
                        u32::from_le_bytes(payload[0..4].try_into().unwrap_or([0; 4]))
                    } else {
                        0
                    };
                    let is_writable = flags & 3 != 0;
                    // The guest kernel has checked the mode against the user already.
                    let Ok(file) = self.tree.open_file(&path, is_writable) else {
                        return Some(Self::reply(unique, -13, &[]));
                    };
                    self.handles.insert(fh, OpenFile { file, node: nodeid, is_writable, path: Some(path) });
                }
                let mut body = [0u8; 16];
                body[0..8].copy_from_slice(&fh.to_le_bytes());
                Some(Self::reply(unique, 0, &body))
            }
            FUSE_CREATE => {
                if payload.len() < 16 {
                    return Some(Self::reply(unique, -22, &[]));
                }
                let mode = u32::from_le_bytes(payload[4..8].try_into().unwrap_or([0; 4]));
                let umask = u32::from_le_bytes(payload[8..12].try_into().unwrap_or([0; 4]));
                let name_bytes = &payload[16..];
                let end = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
                let name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
                let Some(path) = self.safe_child(nodeid, &name) else {
                    return Some(Self::reply(unique, -22, &[]));
                };
                if self.tree.is_symlink(&path) {
                    return Some(Self::reply(unique, ELOOP, &[]));
                }
                let is_new = self.tree.attributes(&path).is_err();
                let Ok(file) = self.tree.create_file(&path) else {
                    return Some(Self::reply(unique, -5, &[]));
                };
                if mode != 0 {
                    let _ = self.tree.set_mode(&path, mode & !umask);
                }
                let owned = if is_new { self.own_new(req, &path) } else { Ok(()) };
                let stat = match owned.and_then(|()| self.stat(&path)) {
                    Ok(stat) => stat,
                    Err(e) => {
                        if is_new {
                            let _ = self.tree.remove_file(&path);
                        }
                        return Some(Self::reply(unique, e, &[]));
                    }
                };
                let ino = self.register_path(path.clone());
                let fh = self.next_fh;
                self.next_fh += 1;
                self.handles.insert(fh, OpenFile { file, node: ino, is_writable: true, path: Some(path) });
                let mut body = Self::encode_entry(ino, &stat);
                body.extend_from_slice(&fh.to_le_bytes());
                body.extend_from_slice(&0u64.to_le_bytes());
                Some(Self::reply(unique, 0, &body))
            }
            FUSE_READ => {
                if payload.len() < 20 {
                    return Some(Self::reply(unique, -22, &[]));
                }
                let fh = u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0; 8]));
                let off = u64::from_le_bytes(payload[8..16].try_into().unwrap_or([0; 8]));
                let size = u32::from_le_bytes(payload[16..20].try_into().unwrap_or([0; 4])) as usize;
                let Some(OpenFile { file: f, .. }) = self.handles.get_mut(&fh) else {
                    return Some(Self::reply(unique, -9, &[]));
                };
                let _ = f.seek(SeekFrom::Start(off));
                let mut buf = vec![0u8; size.min(128 * 1024)];
                match f.read(&mut buf) {
                    Ok(n) => Some(Self::reply(unique, 0, &buf[..n])),
                    Err(_) => Some(Self::reply(unique, -5, &[])),
                }
            }
            FUSE_WRITE => {
                if payload.len() < 40 {
                    return Some(Self::reply(unique, -22, &[]));
                }
                let fh = u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0; 8]));
                let off = u64::from_le_bytes(payload[8..16].try_into().unwrap_or([0; 8]));
                let size = u32::from_le_bytes(payload[16..20].try_into().unwrap_or([0; 4])) as usize;
                let data = &payload[40..payload.len().min(40 + size)];
                let Some(OpenFile { file: f, .. }) = self.handles.get_mut(&fh) else {
                    return Some(Self::reply(unique, -9, &[]));
                };
                let _ = f.seek(SeekFrom::Start(off));
                if f.write_all(data).is_err() {
                    return Some(Self::reply(unique, -5, &[]));
                }
                let mut body = [0u8; 8];
                body[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
                Some(Self::reply(unique, 0, &body))
            }
            FUSE_READDIR => {
                if payload.len() < 20 {
                    return Some(Self::reply(unique, -22, &[]));
                }
                let off = u64::from_le_bytes(payload[8..16].try_into().unwrap_or([0; 8])) as usize;
                let size = u32::from_le_bytes(payload[16..20].try_into().unwrap_or([0; 4])) as usize;
                let Some(dir) = self.resolve_inode(nodeid) else {
                    return Some(Self::reply(unique, -2, &[]));
                };
                let mut items: Vec<(u64, u32, String)> = vec![(nodeid, DT_DIR, ".".into()), (1, DT_DIR, "..".into())];
                if let Ok(found) = self.tree.list(&dir) {
                    for (name, kind) in found {
                        let dtype = match kind {
                            HostFileKind::Directory => DT_DIR,
                            HostFileKind::Symlink => DT_LNK,
                            HostFileKind::Other => DT_REG,
                        };
                        let ino = self.register_path(dir.join(&name));
                        items.push((ino, dtype, name.to_string_lossy().into_owned()));
                    }
                }
                Some(Self::reply(unique, 0, &encode_dir(&items, off, size)))
            }
            FUSE_MKDIR => {
                if payload.len() < 8 {
                    return Some(Self::reply(unique, -22, &[]));
                }
                let mode = u32::from_le_bytes(payload[0..4].try_into().unwrap_or([0; 4]));
                let umask = u32::from_le_bytes(payload[4..8].try_into().unwrap_or([0; 4]));
                let nb = &payload[8..];
                let end = nb.iter().position(|&b| b == 0).unwrap_or(nb.len());
                let name = String::from_utf8_lossy(&nb[..end]).into_owned();
                let Some(path) = self.safe_child(nodeid, &name) else {
                    return Some(Self::reply(unique, -22, &[]));
                };
                if self.tree.create_dir(&path).is_err() {
                    return Some(Self::reply(unique, -17, &[]));
                }
                if mode != 0 {
                    let _ = self.tree.set_mode(&path, mode & !umask);
                }
                let stat = match self.own_new(req, &path).and_then(|()| self.stat(&path)) {
                    Ok(stat) => stat,
                    Err(e) => {
                        let _ = self.tree.remove_dir(&path);
                        return Some(Self::reply(unique, e, &[]));
                    }
                };
                let ino = self.register_path(path);
                Some(Self::reply(unique, 0, &Self::encode_entry(ino, &stat)))
            }
            FUSE_UNLINK | FUSE_RMDIR => {
                let end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
                let name = String::from_utf8_lossy(&payload[..end]).into_owned();
                let Some(path) = self.safe_child(nodeid, &name) else {
                    return Some(Self::reply(unique, -2, &[]));
                };
                let res = if opcode == FUSE_RMDIR {
                    self.tree.remove_dir(&path)
                } else {
                    self.tree.remove_file(&path)
                };
                match res {
                    Ok(()) => {
                        self.forget_path(&path);
                        Some(Self::reply(unique, 0, &[]))
                    }
                    Err(_) => Some(Self::reply(unique, -2, &[])),
                }
            }
            FUSE_RENAME => {
                if payload.len() < 8 {
                    return Some(Self::reply(unique, -22, &[]));
                }
                let newdir = u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0; 8]));
                let rest = &payload[8..];
                let Some(z1) = rest.iter().position(|&b| b == 0) else {
                    return Some(Self::reply(unique, -22, &[]));
                };
                let old_name = String::from_utf8_lossy(&rest[..z1]).into_owned();
                let rest2 = &rest[z1 + 1..];
                let z2 = rest2.iter().position(|&b| b == 0).unwrap_or(rest2.len());
                let new_name = String::from_utf8_lossy(&rest2[..z2]).into_owned();
                let (Some(src), Some(dst)) = (
                    self.safe_child(nodeid, &old_name),
                    self.safe_child(newdir, &new_name),
                ) else {
                    return Some(Self::reply(unique, -22, &[]));
                };
                match self.tree.rename(&src, &dst) {
                    Ok(()) => {
                        self.move_path(&src, &dst);
                        Some(Self::reply(unique, 0, &[]))
                    }
                    Err(_) => Some(Self::reply(unique, -5, &[])),
                }
            }
            FUSE_RELEASE | FUSE_RELEASEDIR => {
                if payload.len() >= 8 {
                    let fh = u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0; 8]));
                    self.handles.remove(&fh);
                }
                Some(Self::reply(unique, 0, &[]))
            }
            FUSE_FSYNC | FUSE_FSYNCDIR | FUSE_FLUSH | FUSE_ACCESS => {
                Some(Self::reply(unique, 0, &[]))
            }
            FUSE_STATFS => Some(Self::reply(unique, 0, &fuse_statfs())),
            _ => Some(Self::reply(unique, -38, &[])), // ENOSYS
        }
    }
}

impl VirtioDeviceBackend for VirtioFsDevice {
    fn device_id(&self) -> u32 {
        26
    }

    fn device_features(&self) -> u64 {
        0
    }

    fn queue_count(&self) -> usize {
        2
    }

    fn read_config(&self, off: u64, out: &mut [u8]) {
        read_fs_config(&self.tag, off, out);
    }

    fn handle_queue_notify(
        &mut self,
        queue_idx: usize,
        queues: &mut [VirtQueue],
        mem: &CoreVmmMemory,
    ) -> bool {
        serve_fuse_queue(queues.get_mut(queue_idx), mem, |raw| self.handle_fuse(raw))
    }

    fn files(&self) -> Result<Option<VirtioFsSnapshot>, String> {
        let failed = |e: std::io::Error| format!("find a file that the guest has open: {e}");
        let mut left_for_paths = SAVED_PATHS_BYTES_MAX;
        let mut save_path = |path: &Path| {
            let path = path.as_os_str().as_encoded_bytes().to_vec();
            left_for_paths = left_for_paths.checked_sub(path.len() + BESIDE_SAVED_PATH)?;
            Some(path)
        };
        let too_many = || format!("the guest has more files open in its workspace than the {SAVED_PATHS_BYTES_MAX} bytes for their paths in a snapshot hold");
        let mut saved = VirtioFsSnapshot { next_handle: self.next_fh, ..VirtioFsSnapshot::default() };
        let mut nameless: Vec<FileIdentity> = Vec::new();
        let mut left = NAMELESS_BYTES_MAX;
        for (&number, open) in &self.handles {
            let identity = HostTree::identity_of_open(&open.file).map_err(failed)?;
            // This host changes the workspace too, so what is at the path can be another file.
            let named = match &open.path {
                Some(path) if self.tree.identity(path).map_err(failed)? == Some(identity) => Some(path),
                _ => None,
            };
            let file = match named.filter(|path| !self.tree.is_behind_symlink(path)) {
                Some(path) => VirtioFsOpenedFile::Path(save_path(path).ok_or_else(too_many)?),
                None => {
                    let known = nameless.iter().position(|&other| other == identity);
                    let index = match known {
                        Some(index) => index,
                        None => {
                            saved.nameless.push(Self::save_nameless(open, &mut left)?);
                            nameless.push(identity);
                            nameless.len() - 1
                        }
                    };
                    VirtioFsOpenedFile::Nameless(u32::try_from(index).map_err(|e| e.to_string())?)
                }
            };
            saved.handles.push(VirtioFsHandle { number, node: open.node, is_writable: open.is_writable, file });
        }
        // Hardly any of them has a process in it, so they do not keep the guest here.
        for node in &self.own_dirs {
            match self.ino_to_path.get(node).map(|path| save_path(path)) {
                Some(Some(path)) => saved.nodes.push(VirtioFsNode { node: *node, path }),
                Some(None) => saved.nodes_left_out += 1,
                None => {}
            }
        }
        Ok(Some(saved))
    }

    fn restore_files(&mut self, saved: &VirtioFsSnapshot) -> Result<(), String> {
        for VirtioFsNode { node, path } in &saved.nodes {
            let path = Self::saved_path(path)?;
            // The host put the link there. A node behind it was gone for the guest as well.
            if !self.tree.is_behind_symlink(&path) {
                self.ino_to_path.insert(*node, path.clone());
                self.path_to_ino.insert(path, *node);
                self.own_dirs.insert(*node);
            }
        }
        if saved.nodes_left_out > 0 {
            eprintln!("fabric-vmm: the snapshot had no room for {} renamed directories, and a process that is in one of them has to change to it again", saved.nodes_left_out);
        }
        let nameless: Vec<_> = saved.nameless.iter().map(|file| self.restore_nameless(file)).collect();
        for handle in &saved.handles {
            let (opened, path) = match &handle.file {
                VirtioFsOpenedFile::Path(path) => {
                    let path = Self::saved_path(path)?;
                    // The host may have changed the workspace after the snapshot.
                    let opened = if self.tree.is_behind_symlink(&path) {
                        Err(std::io::Error::other("it is behind a link"))
                    } else {
                        self.tree.open_file(&path, handle.is_writable)
                    };
                    (opened, Some(path))
                }
                VirtioFsOpenedFile::Nameless(index) => {
                    let made = nameless.get(*index as usize).ok_or("the snapshot lacks a deleted file")?;
                    let opened = made.as_ref().map_err(|e| std::io::Error::new(e.kind(), e.to_string())).and_then(File::try_clone);
                    (opened, None)
                }
            };
            let file = match opened {
                Ok(file) => file,
                Err(e) => {
                    let name = path.map_or("a deleted file".to_owned(), |path| path.display().to_string());
                    eprintln!("fabric-vmm: the guest loses its descriptor of {name}, which cannot be opened again: {e}");
                    continue;
                }
            };
            if let Some(path) = &path {
                // Looking for a node does not go through all of a large workspace.
                self.ino_to_path.insert(handle.node, path.clone());
                self.path_to_ino.insert(path.clone(), handle.node);
            }
            self.handles.insert(handle.number, OpenFile { file, node: handle.node, is_writable: handle.is_writable, path });
        }
        self.next_fh = saved.next_handle;
        Ok(())
    }
}

/// `fuse_init_out`, what a server of these file systems can do.
pub(super) fn fuse_init() -> [u8; 64] {
    let mut body = [0; 64];
    body[0..4].copy_from_slice(&7u32.to_le_bytes()); // major
    body[4..8].copy_from_slice(&31u32.to_le_bytes()); // minor
    body[8..12].copy_from_slice(&(128u32 * 1024).to_le_bytes()); // max_readahead
    body[28..32].copy_from_slice(&(128u32 * 1024).to_le_bytes()); // max_write
    body
}

/// `fuse_statfs_out`. How much space the host has is not for the guest to know.
pub(super) fn fuse_statfs() -> [u8; 80] {
    let mut body = [0; 80];
    body[0..8].copy_from_slice(&1_000_000u64.to_le_bytes()); // blocks
    body[8..16].copy_from_slice(&500_000u64.to_le_bytes()); // bfree
    body[16..24].copy_from_slice(&500_000u64.to_le_bytes()); // bavail
    body[40..44].copy_from_slice(&4096u32.to_le_bytes()); // bsize
    body[44..48].copy_from_slice(&255u32.to_le_bytes()); // namelen
    body[48..52].copy_from_slice(&4096u32.to_le_bytes()); // frsize
    body
}

/// Read the configuration of a virtio-fs device that has the tag `tag` and one request queue.
pub(super) fn read_fs_config(tag: &[u8; 36], off: u64, out: &mut [u8]) {
    let mut cfg = [0u8; 40];
    cfg[..36].copy_from_slice(tag);
    cfg[36..40].copy_from_slice(&1u32.to_le_bytes());
    for (i, b) in out.iter_mut().enumerate() {
        *b = cfg.get((off as usize).saturating_add(i)).copied().unwrap_or(0);
    }
}

/// Answer every request in `queue` with what `answer` gives for it. Returns whether there was one.
pub(super) fn serve_fuse_queue(
    queue: Option<&mut VirtQueue>,
    mem: &CoreVmmMemory,
    mut answer: impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> bool {
    let Some(q) = queue else {
        return false;
    };
    let mut used = false;
    while let Some((head, chain)) = q.pop_chain(mem) {
        let written = if let Ok(raw) = read_chain_readable(mem, &chain) {
            answer(&raw)
                .and_then(|resp| write_chain_writable(mem, &chain, &resp).ok())
                .unwrap_or(0)
        } else {
            0
        };
        q.push_used(mem, head, written);
        used = true;
    }
    used
}

/// The entries of a directory, each a node id, a type and a name, from the one at `off` on and as many as fit in `size` bytes.
pub(super) fn encode_dir(items: &[(u64, u32, String)], off: usize, size: usize) -> Vec<u8> {
    let mut body = Vec::new();
    for (idx, (ino, dtype, name)) in items.iter().enumerate().skip(off) {
        let nb = name.as_bytes();
        let rec_len = (24 + nb.len() + 7) & !7;
        if body.len() + rec_len > size {
            break;
        }
        let start = body.len();
        body.extend_from_slice(&ino.to_le_bytes());
        body.extend_from_slice(&((idx + 1) as u64).to_le_bytes());
        body.extend_from_slice(&(nb.len() as u32).to_le_bytes());
        body.extend_from_slice(&dtype.to_le_bytes());
        body.extend_from_slice(nb);
        body.resize(start + rec_len, 0);
    }
    body
}

// ============================================================================
// virtio-mem (`device_id = 24`, VirtIO 1.2 §5.15)
// ============================================================================

const VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE: u64 = 1 << 1;
const VIRTIO_MEM_REQ_PLUG: u16 = 0;
const VIRTIO_MEM_REQ_UNPLUG: u16 = 1;
const VIRTIO_MEM_REQ_UNPLUG_ALL: u16 = 2;
const VIRTIO_MEM_REQ_STATE: u16 = 3;
const VIRTIO_MEM_RESP_ACK: u16 = 0;
const VIRTIO_MEM_RESP_NACK: u16 = 1;
const VIRTIO_MEM_RESP_ERROR: u16 = 3;
const VIRTIO_MEM_STATE_PLUGGED: u16 = 0;
const VIRTIO_MEM_STATE_UNPLUGGED: u16 = 1;
const VIRTIO_MEM_STATE_MIXED: u16 = 2;

/// Pure-Rust VirtIO 1.2 `virtio-mem` device supporting live `2 MiB`-block plug/unplug (`M22-3`).
pub struct VirtioMemDevice {
    block_size: u64,
    addr: u64,
    region_size: u64,
    usable_region_size: u64,
    plugged_size: u64,
    requested_size: u64,
    bitmap: Vec<bool>,
}

impl VirtioMemDevice {
    pub fn new(addr: u64, region_size: u64, block_size: u64) -> Self {
        let bs = block_size.max(2 * 1024 * 1024);
        let nblocks = (region_size / bs) as usize;
        Self {
            block_size: bs,
            addr,
            region_size,
            usable_region_size: region_size,
            plugged_size: 0,
            requested_size: 0,
            bitmap: vec![false; nblocks],
        }
    }

    pub fn block_bitmap_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.bitmap.len().div_ceil(8)];
        for (i, &set) in self.bitmap.iter().enumerate() {
            if set {
                out[i / 8] |= 1 << (i % 8);
            }
        }
        out
    }

    fn handle_req(&mut self, raw: &[u8], mem: &CoreVmmMemory) -> [u8; 16] {
        let mut resp = [0u8; 16];
        if raw.len() < 18 {
            resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
            return resp;
        }
        let rtype = u16::from_le_bytes([raw[0], raw[1]]);
        let addr = u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
        let nb_blocks = u16::from_le_bytes([raw[16], raw[17]]) as usize;
        match rtype {
            VIRTIO_MEM_REQ_PLUG => {
                if addr < self.addr || !(addr - self.addr).is_multiple_of(self.block_size) {
                    resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
                    return resp;
                }
                let start = ((addr - self.addr) / self.block_size) as usize;
                let end = start.saturating_add(nb_blocks);
                if nb_blocks == 0 || end > self.bitmap.len() {
                    resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
                    return resp;
                }
                if (start..end).any(|i| self.bitmap[i]) {
                    resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_NACK.to_le_bytes());
                    return resp;
                }
                let len = (nb_blocks as u64) * self.block_size;
                if mem.plug_hotplug_range(addr, len as usize).is_err() {
                    resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
                    return resp;
                }
                for i in start..end {
                    self.bitmap[i] = true;
                    self.plugged_size = self.plugged_size.saturating_add(self.block_size);
                }
                resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ACK.to_le_bytes());
            }
            VIRTIO_MEM_REQ_UNPLUG => {
                if addr < self.addr || !(addr - self.addr).is_multiple_of(self.block_size) {
                    resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
                    return resp;
                }
                let start = ((addr - self.addr) / self.block_size) as usize;
                let end = start.saturating_add(nb_blocks);
                if nb_blocks == 0 || end > self.bitmap.len() {
                    resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
                    return resp;
                }
                let len = (nb_blocks as u64) * self.block_size;
                if mem.unplug_hotplug_range(addr, len as usize).is_err() {
                    resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
                    return resp;
                }
                for i in start..end {
                    if self.bitmap[i] {
                        self.bitmap[i] = false;
                        self.plugged_size = self.plugged_size.saturating_sub(self.block_size);
                    }
                }
                resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ACK.to_le_bytes());
            }
            VIRTIO_MEM_REQ_UNPLUG_ALL => {
                if self.region_size > 0 {
                    let _ = mem.unplug_hotplug_range(self.addr, self.region_size as usize);
                }
                self.bitmap.fill(false);
                self.plugged_size = 0;
                resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ACK.to_le_bytes());
            }
            VIRTIO_MEM_REQ_STATE => {
                if addr < self.addr || !(addr - self.addr).is_multiple_of(self.block_size) {
                    resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
                    return resp;
                }
                let start = ((addr - self.addr) / self.block_size) as usize;
                let end = start.saturating_add(nb_blocks);
                if nb_blocks == 0 || end > self.bitmap.len() {
                    resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
                    return resp;
                }
                let plugged = self.bitmap[start..end].iter().filter(|&&b| b).count();
                let st = if plugged == 0 {
                    VIRTIO_MEM_STATE_UNPLUGGED
                } else if plugged == nb_blocks {
                    VIRTIO_MEM_STATE_PLUGGED
                } else {
                    VIRTIO_MEM_STATE_MIXED
                };
                resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ACK.to_le_bytes());
                resp[8..10].copy_from_slice(&st.to_le_bytes());
            }
            _ => {
                resp[0..2].copy_from_slice(&VIRTIO_MEM_RESP_ERROR.to_le_bytes());
            }
        }
        resp
    }
}

impl VirtioDeviceBackend for VirtioMemDevice {
    fn device_id(&self) -> u32 {
        24
    }

    fn device_features(&self) -> u64 {
        VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE
    }

    fn queue_count(&self) -> usize {
        1
    }

    fn read_config(&self, off: u64, out: &mut [u8]) {
        let mut cfg = [0u8; 56];
        cfg[0..8].copy_from_slice(&self.block_size.to_le_bytes());
        cfg[16..24].copy_from_slice(&self.addr.to_le_bytes());
        cfg[24..32].copy_from_slice(&self.region_size.to_le_bytes());
        cfg[32..40].copy_from_slice(&self.usable_region_size.to_le_bytes());
        cfg[40..48].copy_from_slice(&self.plugged_size.to_le_bytes());
        cfg[48..56].copy_from_slice(&self.requested_size.to_le_bytes());
        for (i, b) in out.iter_mut().enumerate() {
            *b = cfg.get((off as usize).saturating_add(i)).copied().unwrap_or(0);
        }
    }

    fn handle_queue_notify(
        &mut self,
        queue_idx: usize,
        queues: &mut [VirtQueue],
        mem: &CoreVmmMemory,
    ) -> bool {
        let Some(q) = queues.get_mut(queue_idx) else {
            return false;
        };
        let mut used = false;
        while let Some((head, chain)) = q.pop_chain(mem) {
            let written = if let Ok(raw) = read_chain_readable(mem, &chain) {
                let resp = self.handle_req(&raw, mem);
                write_chain_writable(mem, &chain, &resp).unwrap_or(0)
            } else {
                0
            };
            q.push_used(mem, head, written);
            used = true;
        }
        used
    }

    fn set_virtio_mem_requested(&mut self, bytes: u64) -> bool {
        let aligned = (bytes / self.block_size) * self.block_size;
        let clamped = aligned.min(self.usable_region_size);
        if clamped != self.requested_size {
            self.requested_size = clamped;
            true
        } else {
            false
        }
    }

    fn virtio_mem_state(&self) -> Option<(u64, u64, u64, Vec<u8>)> {
        Some((
            self.plugged_size,
            self.requested_size,
            self.region_size,
            self.block_bitmap_bytes(),
        ))
    }

    fn restore_virtio_mem(&mut self, requested: u64, bitmap: &[u8], mem: &CoreVmmMemory) {
        self.requested_size = requested.min(self.usable_region_size);
        self.plugged_size = 0;
        for i in 0..self.bitmap.len() {
            let set = bitmap
                .get(i / 8)
                .is_some_and(|&byte| (byte >> (i % 8)) & 1 != 0);
            self.bitmap[i] = set;
            if set {
                let gpa = self.addr + (i as u64) * self.block_size;
                let _ = mem.plug_hotplug_range(gpa, self.block_size as usize);
                self.plugged_size = self.plugged_size.saturating_add(self.block_size);
            }
        }
    }
}

// ============================================================================
// virtio-balloon (`device_id = 5`, VirtIO 1.2 §5.5)
// ============================================================================

/// The driver has to tell the host before it uses a page that it gave back (VirtIO 1.2 section 5.5.3), so that the host can restore a frame that it took away.
const VIRTIO_BALLOON_F_MUST_TELL_HOST: u64 = 1 << 0;
/// The statistics queue. It is offered only for the number of the queue behind it: a Linux driver on MMIO gives no number to a queue that it does not have, so without this one the free page queue would be queue 2 for that driver and queue 3 for one that follows VirtIO 1.2 section 5.5.2.
const VIRTIO_BALLOON_F_STATS_VQ: u64 = 1 << 1;
/// The driver names its free pages on request (VirtIO 1.2 section 5.5.6.6).
const VIRTIO_BALLOON_F_FREE_PAGE_HINT: u64 = 1 << 3;
const BALLOON_INFLATE_QUEUE: usize = 0;
const BALLOON_DEFLATE_QUEUE: usize = 1;
const BALLOON_FREE_PAGE_QUEUE: usize = 3;
/// `free_page_hint_cmd_id`: the driver stops naming pages, and keeps those that it named.
const FREE_PAGES_STOP: u32 = 0;
/// `free_page_hint_cmd_id`: the driver may use the pages that it named again.
const FREE_PAGES_DONE: u32 = 1;
/// A `virtio-balloon` PFN counts `4 KiB` pages whatever the page size of the guest (VirtIO 1.2 section 5.5.6).
const VIRTIO_BALLOON_PFN_SHIFT: u32 = 12;
const BALLOON_PAGE_BYTES: u64 = 1 << VIRTIO_BALLOON_PFN_SHIFT;

/// The `4 KiB` pages that the guest gave to `virtio-balloon`, by the host frame that holds them.
///
/// The host takes back memory in frames of its page size, which can hold several `4 KiB` pages (`16 KiB` on Apple Silicon and on some Arm Linux hosts), and a frame may be taken only when every page in it has been given, or the guest loses the contents of pages that it still uses.
#[derive(Default)]
struct InflatedPages {
    /// Start address of a host frame, to a bit for each `4 KiB` page in it that the guest has given.
    frames: BTreeMap<u64, u64>,
}

/// What the driver has said to one request for free pages.
struct FreePageRequest {
    pages: FreePages,
    /// Whether the buffers in the queue now answer this request, and not an earlier one.
    answering: bool,
    complete: bool,
}

impl InflatedPages {
    /// Record that the guest gave the page at `page_gpa`. Returns the start of its host frame when this made the frame complete.
    fn inflate(&mut self, page_gpa: u64, host_page_size: u64) -> Option<u64> {
        let (frame, bit, full) = Self::locate(page_gpa, host_page_size);
        let mask = self.frames.entry(frame).or_insert(0);
        let before = *mask;
        *mask |= bit;
        (before != *mask && *mask == full).then_some(frame)
    }

    /// Record that the guest takes the page at `page_gpa` back.
    fn deflate(&mut self, page_gpa: u64, host_page_size: u64) {
        let (frame, bit, _) = Self::locate(page_gpa, host_page_size);
        if let Some(mask) = self.frames.get_mut(&frame) {
            *mask &= !bit;
            if *mask == 0 {
                self.frames.remove(&frame);
            }
        }
    }

    fn locate(page_gpa: u64, host_page_size: u64) -> (u64, u64, u64) {
        let pages = host_page_size / BALLOON_PAGE_BYTES;
        assert!(pages <= 64, "host page of {host_page_size} bytes");
        let frame = page_gpa & !(host_page_size - 1);
        let index = (page_gpa - frame) / BALLOON_PAGE_BYTES;
        let full = if pages == 64 { u64::MAX } else { (1u64 << pages) - 1 };
        (frame, 1u64 << index, full)
    }

    fn clear(&mut self) {
        self.frames.clear();
    }
}

/// Pure-Rust VirtIO 1.2 `virtio-balloon` device that takes back the memory of the pages that the guest gives it (`M22-3`).
///
/// It also asks the guest which pages it does not use ([`VirtioMmioSlot::request_free_pages`]). The host takes nothing for that, and a driver may leave the feature out.
///
/// The guest names pages by PFN, which is the guest physical address shifted right by 12 and so already holds the base of guest RAM. The host takes memory back in frames of its own page size, only once the guest has given every `4 KiB` page of a frame. `VIRTIO_BALLOON_F_MUST_TELL_HOST` is required, which makes the driver announce a deflate before it uses the pages and so gives the host the chance to restore a frame first. The pages that the guest gave before a snapshot are not carried over: the frames that were complete are empty in the destination's copy of RAM, and the others only wait for the guest to give the rest.
#[derive(Default)]
pub struct VirtioBalloonDevice {
    num_pages: u32,
    actual: u32,
    inflated: InflatedPages,
    /// The number of the last request for free pages, or zero.
    free_page_request: u32,
    asked: Option<FreePageRequest>,
}

impl VirtioBalloonDevice {
    fn free_page_command(&self) -> u32 {
        match (self.free_page_request, &self.asked) {
            (0, _) => FREE_PAGES_STOP,
            (request, Some(_)) => request,
            (_, None) => FREE_PAGES_DONE,
        }
    }

    /// Take what the driver put in the free page queue: the number of a request, then a buffer for each run of free pages, then [`FREE_PAGES_STOP`].
    ///
    /// Every buffer goes back at once, those that come too late too, because the driver names no more pages than fit in the queue. The device writes to none of them.
    fn read_free_pages(&mut self, queue: &mut VirtQueue, mem: &CoreVmmMemory) -> bool {
        let mut used = false;
        while let Some((head, chain)) = queue.pop_chain(mem) {
            if let Some(asked) = &mut self.asked {
                if let Some(command) = read_chain_readable(mem, &chain).ok().and_then(|raw| raw.first_chunk().copied()) {
                    let command = u32::from_le_bytes(command);
                    asked.complete |= asked.answering && command == FREE_PAGES_STOP;
                    asked.answering = command == self.free_page_request;
                }
                if asked.answering {
                    for run in chain.iter().filter(|part| part.is_write) {
                        asked.pages.insert(run.addr, u64::from(run.len));
                    }
                }
            }
            queue.push_used(mem, head, 0);
            used = true;
        }
        used && queue.wants_interrupt(mem)
    }
}

impl VirtioDeviceBackend for VirtioBalloonDevice {
    fn device_id(&self) -> u32 {
        5
    }

    fn device_features(&self) -> u64 {
        VIRTIO_BALLOON_F_MUST_TELL_HOST | VIRTIO_BALLOON_F_STATS_VQ | VIRTIO_BALLOON_F_FREE_PAGE_HINT
    }

    fn required_driver_features(&self) -> u64 {
        VIRTIO_BALLOON_F_MUST_TELL_HOST
    }

    fn queue_count(&self) -> usize {
        BALLOON_FREE_PAGE_QUEUE + 1
    }

    fn read_config(&self, off: u64, out: &mut [u8]) {
        let mut cfg = [0u8; 12];
        cfg[0..4].copy_from_slice(&self.num_pages.to_le_bytes());
        cfg[4..8].copy_from_slice(&self.actual.to_le_bytes());
        cfg[8..12].copy_from_slice(&self.free_page_command().to_le_bytes());
        for (i, b) in out.iter_mut().enumerate() {
            *b = cfg.get((off as usize).saturating_add(i)).copied().unwrap_or(0);
        }
    }

    fn write_config(&mut self, off: u64, data: &[u8]) {
        if off == 4 && data.len() >= 4 {
            self.actual = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        }
    }

    fn handle_queue_notify(
        &mut self,
        queue_idx: usize,
        queues: &mut [VirtQueue],
        mem: &CoreVmmMemory,
    ) -> bool {
        let Some(q) = queues.get_mut(queue_idx) else {
            return false;
        };
        match queue_idx {
            BALLOON_INFLATE_QUEUE | BALLOON_DEFLATE_QUEUE => {}
            BALLOON_FREE_PAGE_QUEUE => return self.read_free_pages(q, mem),
            // The driver leaves one buffer in the statistics queue and refills it each time that the device gives it back, which is how a device asks for statistics.
            _ => return false,
        }
        let host_page_size = mem.host_page_size();
        let mut used = false;
        while let Some((head, chain)) = q.pop_chain(mem) {
            if let Ok(raw) = read_chain_readable(mem, &chain) {
                let pages = raw
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|&chunk| u64::from(u32::from_le_bytes(chunk)) << VIRTIO_BALLOON_PFN_SHIFT);
                if queue_idx == BALLOON_INFLATE_QUEUE {
                    for page_gpa in pages {
                        // A page outside the RAM that the host may reclaim is not tracked: a guest could otherwise grow the table without bound.
                        if mem.reclaimable_frame_containing(page_gpa).is_none() {
                            continue;
                        }
                        if let Some(frame) = self.inflated.inflate(page_gpa, host_page_size) {
                            if let Err(e) = mem.reclaim_host_frame(frame) {
                                eprintln!("core.vmm virtio-balloon reclaim of 0x{frame:x} failed: {e}");
                            }
                        }
                    }
                    self.actual = self.actual.saturating_add((raw.len() / 4) as u32);
                } else {
                    for page_gpa in pages {
                        self.inflated.deflate(page_gpa, host_page_size);
                        // The frame is restored before the buffer completes, so the driver reuses the page only after the host has given it back.
                        let frame = page_gpa & !(host_page_size - 1);
                        if let Err(e) = mem.restore_host_frame(frame) {
                            eprintln!("core.vmm virtio-balloon restore of 0x{frame:x} failed: {e}");
                        }
                    }
                    self.actual = self.actual.saturating_sub((raw.len() / 4) as u32);
                }
            }
            q.push_used(mem, head, 0);
            used = true;
        }
        used
    }

    fn reset(&mut self, mem: &CoreVmmMemory) {
        self.inflated.clear();
        self.actual = 0;
        // What the driver named stays free until something writes to it, and nothing more comes.
        if let Some(asked) = &mut self.asked {
            asked.answering = false;
            asked.complete = true;
        }
        if let Err(e) = mem.restore_all_reclaimed_frames() {
            eprintln!("core.vmm virtio-balloon restore after reset failed: {e}");
        }
    }

    fn set_balloon_pages(&mut self, num_pages: u32) -> bool {
        if num_pages != self.num_pages {
            self.num_pages = num_pages;
            true
        } else {
            false
        }
    }

    fn balloon_pages(&self) -> Option<u32> {
        Some(self.num_pages)
    }

    fn request_free_pages(&mut self, driver_features: u64, mem: &CoreVmmMemory) -> bool {
        // Without the statistics queue the driver may have put the free page queue where the device does not look.
        let needed = VIRTIO_BALLOON_F_STATS_VQ | VIRTIO_BALLOON_F_FREE_PAGE_HINT;
        if driver_features & needed != needed {
            return false;
        }
        // The driver does not answer the number that it answered last. The numbers up to `FREE_PAGES_DONE` are commands.
        self.free_page_request = self.free_page_request.checked_add(1).unwrap_or_default().max(FREE_PAGES_DONE + 1);
        self.asked = Some(FreePageRequest { pages: FreePages::none_of(mem), answering: false, complete: false });
        true
    }

    fn free_pages_complete(&self) -> bool {
        self.asked.as_ref().is_some_and(|asked| asked.complete)
    }

    fn take_free_pages(&mut self) -> Option<FreePages> {
        self.asked.take().map(|asked| asked.pages)
    }

    fn free_page_request(&self) -> Option<u32> {
        (self.free_page_request != 0).then_some(self.free_page_request)
    }

    fn restore_free_page_request(&mut self, request: u32) {
        self.free_page_request = request;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::Duration;

    #[cfg(unix)]
    use crate::guest_owner::OwnerStore;

    #[test]
    fn a_packet_reaches_a_socket_of_the_host_only_once_its_epoch_is_there() {
        use crate::core_vmm::frame_hold::FrameHoldChange;
        use crate::core_vmm::net_nat::{NET_GUEST_IP, tests::build_guest_udp};

        let outside = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // More than a packet between two sockets of one host ever takes.
        outside.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let other = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        other.connect(outside.local_addr().unwrap()).unwrap();
        let port = outside.local_addr().unwrap().port();
        let frames = FrameHold::default();
        let mut net = VirtioNetDevice::new(
            [2; 6],
            frames.clone(),
            #[cfg(unix)]
            None,
            Vec::new,
        );
        let mem = CoreVmmMemory::new_mock(256 * 1024);
        // The first queue is that of the guest to receive with, of which this uses nothing.
        let mut queues = [setup_rx_ring(&mem, 0, 0), setup_rx_ring(&mem, 4, 512)];
        let sending = queues[1].clone();
        let mut sent = 0;
        mem.write_u16(sending.avail_ring + 2, sent).unwrap();
        let mut send = |payload: Option<&[u8]>| {
            if let Some(payload) = payload {
                let mut packet = vec![0; 12];
                packet.extend(build_guest_udp(NET_GUEST_IP, 1000, [127, 0, 0, 1], port, payload));
                let descriptor = sending.desc_table + u64::from(sent) * 16;
                mem.write_guest(mem.read_u64(descriptor).unwrap(), &packet).unwrap();
                mem.write_u32(descriptor + 8, packet.len() as u32).unwrap();
                mem.write_u16(descriptor + 12, 0).unwrap();
                sent += 1;
                mem.write_u16(sending.avail_ring + 2, sent).unwrap();
                net.handle_queue_notify(1, &mut queues, &mem);
            } else {
                net.poll_async(&mut queues, &mem);
            }
            // Sent after all that the gateway has sent, so it arrives last.
            other.send(b"last").unwrap();
            let mut arrived = Vec::new();
            loop {
                let mut packet = [0; 16];
                let length = outside.recv(&mut packet).unwrap();
                if &packet[..length] == b"last" {
                    return arrived;
                }
                arrived.extend_from_slice(&packet[..length]);
            }
        };

        assert_eq!(send(Some(b"free")), b"free");
        frames.change(FrameHoldChange::Hold);
        assert_eq!(send(Some(b"held")), b"");
        frames.change(FrameHoldChange::Plug);
        assert_eq!(send(None), b"");
        frames.change(FrameHoldChange::Release);
        assert_eq!(send(None), b"held");
    }

    fn setup_rx_ring(mem: &CoreVmmMemory, slot_count: u16, buf_len: u32) -> VirtQueue {
        let base = mem.ram_base_gpa() + 0x1000;
        let desc_table = base;
        let avail_ring = base + 0x1000;
        let used_ring = base + 0x2000;
        let bufs_base = base + 0x4000;
        for i in 0..slot_count {
            let addr = bufs_base + u64::from(i) * u64::from(buf_len);
            let d = desc_table + u64::from(i) * 16;
            mem.write_u64(d, addr).unwrap();
            mem.write_u32(d + 8, buf_len).unwrap();
            mem.write_u16(d + 12, VIRTQ_DESC_F_WRITE).unwrap();
            mem.write_u16(d + 14, 0).unwrap();
            mem.write_u16(avail_ring + 4 + u64::from(i) * 2, i).unwrap();
        }
        mem.write_u16(avail_ring + 2, slot_count).unwrap();
        VirtQueue {
            size: u32::from(slot_count),
            ready: true,
            desc_table,
            avail_ring,
            used_ring,
            next_avail: 0,
            next_used: 0,
        }
    }

    #[test]
    fn vsock_poll_async_splits_oversized_rw_without_truncation() {
        let mem = CoreVmmMemory::new_mock(256 * 1024);
        let q = setup_rx_ring(&mem, 4, 4096);
        let mut queues = vec![q];
        let mut dev = VirtioVsockDevice::new(
            3,
            #[cfg(unix)]
            None,
        );
        let full_payload: Vec<u8> = (0..(10 * 1024)).map(|i| (i % 251) as u8).collect();
        dev.rx_queue.push_back(VsockPacket {
            src_cid: 2,
            dst_cid: 3,
            src_port: 5001,
            dst_port: 12345,
            op: VSOCK_OP_RW,
            flags: 0,
            buf_alloc: VSOCK_BUF_ALLOC,
            fwd_cnt: 0,
            payload: full_payload.clone(),
        });

        assert!(dev.poll_async(&mut queues, &mem));
        assert!(dev.rx_queue.is_empty());
        assert_eq!(queues[0].next_used, 3);

        let mut reassembled = Vec::new();
        for i in 0..3u16 {
            let elem = queues[0].used_ring + 4 + u64::from(i) * 8;
            let written = mem.read_u32(elem + 4).unwrap() as usize;
            assert!(written <= 4096);
            let mut raw = vec![0u8; written];
            let addr = mem.ram_base_gpa() + 0x5000 + u64::from(i) * 4096;
            mem.read_guest(addr, &mut raw).unwrap();
            let hdr_len = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]) as usize;
            assert_eq!(44 + hdr_len, written);
            let pkt = VsockPacket::decode(&raw).expect("valid non-truncated vsock packet");
            assert_eq!(pkt.op, VSOCK_OP_RW);
            reassembled.extend_from_slice(&pkt.payload);
        }
        assert_eq!(reassembled, full_payload);
    }

    #[cfg(unix)]
    #[test]
    fn vsock_peer_credit_exhaustion_emits_credit_request_and_update_resumes() {
        let (host_end, mut peer_end) = UnixStream::pair().unwrap();
        let _ = host_end.set_nonblocking(true);
        let mut dev = VirtioVsockDevice::new(3, None);
        dev.conns.insert(
            (5001, 42),
            VsockConn {
                stream: host_end,
                guest_port: 42,
                host_port: 5001,
                connected: true,
                fwd_cnt: 0,
                peer_buf_alloc: 4096,
                peer_fwd_cnt: 0,
                tx_cnt: 0,
                credit_req_sent: false,
                handshake_buf: Vec::new(),
                ready: true,
            },
        );
        let data: Vec<u8> = (0..8192).map(|i| (i % 199) as u8).collect();
        peer_end.write_all(&data).unwrap();

        dev.poll_host_sockets();
        let first_bytes: usize = dev
            .rx_queue
            .iter()
            .filter(|p| p.op == VSOCK_OP_RW)
            .map(|p| p.payload.len())
            .sum();
        assert_eq!(first_bytes, 4096);
        assert!(dev.rx_queue.iter().all(|p| 44 + p.payload.len() <= 4096));
        dev.rx_queue.clear();

        // Exhausted credit emits exactly one VSOCK_OP_CREDIT_REQUEST.
        dev.poll_host_sockets();
        assert_eq!(dev.rx_queue.len(), 1);
        assert_eq!(dev.rx_queue[0].op, VSOCK_OP_CREDIT_REQUEST);
        dev.rx_queue.clear();
        dev.poll_host_sockets();
        assert!(dev.rx_queue.is_empty());

        // Advancing peer_fwd_cnt resumes streaming the remaining 4096 bytes.
        dev.handle_tx_packet(VsockPacket {
            src_cid: 3,
            dst_cid: 2,
            src_port: 42,
            dst_port: 5001,
            op: VSOCK_OP_CREDIT_UPDATE,
            flags: 0,
            buf_alloc: 4096,
            fwd_cnt: 4096,
            payload: Vec::new(),
        });
        dev.poll_host_sockets();
        let second_bytes: usize = dev
            .rx_queue
            .iter()
            .filter(|p| p.op == VSOCK_OP_RW)
            .map(|p| p.payload.len())
            .sum();
        assert_eq!(second_bytes, 4096);
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_setattr_applies_fattr_mode() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bin");
        fs::write(&file, b"hi").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        let mut fs_dev = VirtioFsDevice::new("workspace", HostTree::open(dir.path(), false).unwrap());
        let ino = fs_dev.register_path("bin".into());
        let mut req = vec![0u8; 40 + 88];
        let req_len = req.len() as u32;
        req[0..4].copy_from_slice(&req_len.to_le_bytes());
        req[4..8].copy_from_slice(&FUSE_SETATTR.to_le_bytes());
        req[8..16].copy_from_slice(&1u64.to_le_bytes());
        req[16..24].copy_from_slice(&ino.to_le_bytes());
        req[40..44].copy_from_slice(&1u32.to_le_bytes()); // FATTR_MODE
        req[40 + 68..40 + 72].copy_from_slice(&0o755u32.to_le_bytes());

        let resp = fs_dev.handle_fuse(&req).expect("setattr reply");
        assert_eq!(i32::from_le_bytes(resp[4..8].try_into().unwrap()), 0);
        let actual = fs::symlink_metadata(&file).unwrap().mode() & 0o777;
        assert_eq!(actual, 0o755);
    }

    /// A FUSE request of the user 1000 and the group 1001 about the node `ino`.
    #[cfg(unix)]
    fn fuse_request(opcode: u32, ino: u64, payload: &[u8]) -> Vec<u8> {
        let mut req = Vec::new();
        req.extend_from_slice(&(40 + payload.len() as u32).to_le_bytes());
        req.extend_from_slice(&opcode.to_le_bytes());
        req.extend_from_slice(&1u64.to_le_bytes());
        req.extend_from_slice(&ino.to_le_bytes());
        req.extend_from_slice(&1000u32.to_le_bytes());
        req.extend_from_slice(&1001u32.to_le_bytes());
        req.extend_from_slice(&[0; 8]);
        req.extend_from_slice(payload);
        req
    }

    /// The mode, the user and the group in a reply whose attributes start at `attr`.
    #[cfg(unix)]
    fn mode_and_owner(reply: &[u8], attr: usize) -> (u32, u32, u32) {
        assert_eq!(reply[4..8], [0; 4], "the request failed");
        let at = |o: usize| u32::from_le_bytes(reply[16 + attr + o..][..4].try_into().unwrap());
        (at(60) & 0o7777, at(68), at(72))
    }

    /// Where the attributes start in the reply to a request for one file, and in the one to a request that names a file in a directory.
    #[cfg(unix)]
    const IN_ATTR: usize = 16;
    #[cfg(unix)]
    const IN_ENTRY: usize = 40;

    #[cfg(unix)]
    fn setattr(valid: u32, uid: u32, gid: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 88];
        for (at, value) in [(0, valid), (76, uid), (80, gid)] {
            payload[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        payload
    }

    #[cfg(unix)]
    fn create(name: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        for value in [0, 0o100640, 0, 0u32] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        payload
    }

    #[cfg(unix)]
    fn mkdir(name: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        for value in [0o750, 0u32] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        payload
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_new_files_belong_to_the_user_who_made_them_after_a_restart_too() {
        let dir = tempfile::tempdir().unwrap();
        let mut dev = VirtioFsDevice::new("workspace", HostTree::open(dir.path(), false).unwrap());
        let made = dev.handle_fuse(&fuse_request(FUSE_CREATE, 1, &create("file"))).unwrap();
        assert_eq!(mode_and_owner(&made, IN_ENTRY), (0o640, 1000, 1001));
        let made = dev.handle_fuse(&fuse_request(FUSE_MKDIR, 1, &mkdir("dir"))).unwrap();
        assert_eq!(mode_and_owner(&made, IN_ENTRY), (0o750, 1000, 1001));

        let mut dev = VirtioFsDevice::new("workspace", HostTree::open(dir.path(), false).unwrap());
        for name in ["file", "dir"] {
            let name = format!("{name}\0");
            let found = dev.handle_fuse(&fuse_request(FUSE_LOOKUP, 1, name.as_bytes())).unwrap();
            let (_, uid, gid) = mode_and_owner(&found, IN_ENTRY);
            assert_eq!((uid, gid), (1000, 1001), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_a_file_without_a_recorded_owner_is_of_root_and_stays_so_if_another_opens_it() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("file"), b"x").unwrap();
        fs::set_permissions(dir.path().join("file"), fs::Permissions::from_mode(0o640)).unwrap();
        let mut dev = VirtioFsDevice::new("workspace", HostTree::open(dir.path(), false).unwrap());
        let found = dev.handle_fuse(&fuse_request(FUSE_LOOKUP, 1, b"file\0")).unwrap();
        assert_eq!(mode_and_owner(&found, IN_ENTRY), (0o640, 0, 0));
        let opened = dev.handle_fuse(&fuse_request(FUSE_CREATE, 1, &create("file"))).unwrap();
        assert_eq!(mode_and_owner(&opened, IN_ENTRY), (0o640, 0, 0));
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_setattr_changes_the_user_and_the_group_each_on_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, b"x").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
        let mut dev = VirtioFsDevice::new("workspace", HostTree::open(dir.path(), false).unwrap());
        let ino = dev.register_path("file".into());
        // The ids that the request holds and does not mark as valid are 77.
        for (valid, uid, gid, owner) in [
            (FATTR_UID, 5, 77, (0o444, 5, 0)),
            (FATTR_GID, 77, 8, (0o444, 5, 8)),
            (FATTR_UID | FATTR_GID, 9, 10, (0o444, 9, 10)),
        ] {
            let payload = setattr(valid, uid, gid);
            let changed = dev.handle_fuse(&fuse_request(FUSE_SETATTR, ino, &payload)).unwrap();
            assert_eq!(mode_and_owner(&changed, IN_ATTR), owner);
            let read = dev.handle_fuse(&fuse_request(FUSE_GETATTR, ino, &[0; 16])).unwrap();
            assert_eq!(mode_and_owner(&read, IN_ATTR), owner);
        }
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_a_directory_with_the_set_group_id_bit_hands_on_its_group() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o2775)).unwrap();
        OwnerStore::Recorded.set(&shared, GuestOwner { uid: 5, gid: 50 }).unwrap();
        let mut dev = VirtioFsDevice::new("workspace", HostTree::open(dir.path(), false).unwrap());
        let ino = dev.register_path("shared".into());
        let made = dev.handle_fuse(&fuse_request(FUSE_CREATE, ino, &create("file"))).unwrap();
        assert_eq!(mode_and_owner(&made, IN_ENTRY), (0o640, 1000, 50));
        let made = dev.handle_fuse(&fuse_request(FUSE_MKDIR, ino, &mkdir("dir"))).unwrap();
        assert_eq!(mode_and_owner(&made, IN_ENTRY), (0o2750, 1000, 50));
    }

    /// The payload of a request to rename `from` in the directory of the request to `to` in the directory `dir`.
    #[cfg(unix)]
    fn rename(from: &str, dir: u64, to: &str) -> Vec<u8> {
        [&dir.to_le_bytes()[..], from.as_bytes(), &[0], to.as_bytes(), &[0]].concat()
    }

    #[cfg(unix)]
    fn write(handle: u64, offset: u64, data: &[u8]) -> Vec<u8> {
        [&handle.to_le_bytes()[..], &offset.to_le_bytes(), &(data.len() as u64).to_le_bytes(), &[0; 16], data].concat()
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_a_renamed_file_keeps_its_node_and_a_new_one_at_its_old_path_gets_another() {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["logs", "logs/of-today"] {
            fs::create_dir(dir.path().join(sub)).unwrap();
        }
        fs::write(dir.path().join("logs/of-today/log"), "old log").unwrap();
        fs::write(dir.path().join("target"), "replaced").unwrap();
        let mut dev = VirtioFsDevice::new("workspace", HostTree::open(dir.path(), false).unwrap());
        let ask = |dev: &mut VirtioFsDevice, opcode, ino, payload: &[u8]| {
            let answer = dev.handle_fuse(&fuse_request(opcode, ino, payload)).unwrap();
            let error = i32::from_le_bytes(answer[4..8].try_into().unwrap());
            if error == 0 { Ok(answer[16..].to_vec()) } else { Err(error) }
        };
        let number = |answer: &[u8], at: usize| u64::from_le_bytes(answer[at..at + 8].try_into().unwrap());
        // The size of a file is behind the times that its attributes are valid for and its number.
        let size = |dev: &mut VirtioFsDevice, ino| ask(dev, FUSE_GETATTR, ino, &[0; 16]).map(|answer| number(&answer, 24));
        let mut cut = setattr(1 << 3, 0, 0);
        cut[16..24].copy_from_slice(&3u64.to_le_bytes());

        let logs = number(&ask(&mut dev, FUSE_LOOKUP, 1, b"logs\0").unwrap(), 0);
        let today = number(&ask(&mut dev, FUSE_LOOKUP, logs, b"of-today\0").unwrap(), 0);
        let log = number(&ask(&mut dev, FUSE_LOOKUP, today, b"log\0").unwrap(), 0);
        let target = number(&ask(&mut dev, FUSE_LOOKUP, 1, b"target\0").unwrap(), 0);

        // As one rotates a log: the file goes to another name, and a new one takes its place.
        ask(&mut dev, FUSE_RENAME, today, &rename("log", today, "log.1")).unwrap();
        assert_eq!(size(&mut dev, log), Ok(7));
        let new = number(&ask(&mut dev, FUSE_CREATE, today, &create("log")).unwrap(), 0);
        assert_ne!(new, log);
        assert_eq!((size(&mut dev, log), size(&mut dev, new)), (Ok(7), Ok(0)));
        ask(&mut dev, FUSE_SETATTR, log, &cut).unwrap();
        assert_eq!(fs::read(dir.path().join("logs/of-today/log.1")).unwrap(), b"old");
        assert_eq!(fs::read(dir.path().join("logs/of-today/log")).unwrap(), b"");
        let found = ask(&mut dev, FUSE_LOOKUP, today, b"log.1\0").unwrap();
        assert_eq!(number(&found, 0), log, "the guest sees one file under one number");

        // With the directory above it, too. What the guest has open there goes along.
        ask(&mut dev, FUSE_RENAME, 1, &rename("logs", 1, "archive")).unwrap();
        fs::create_dir(dir.path().join("logs")).unwrap();
        assert_ne!(number(&ask(&mut dev, FUSE_LOOKUP, 1, b"logs\0").unwrap(), 0), logs);
        assert_eq!((size(&mut dev, log), size(&mut dev, new)), (Ok(3), Ok(0)));
        ask(&mut dev, FUSE_MKDIR, today, &mkdir("made")).unwrap();
        assert!(dir.path().join("archive/of-today/made").is_dir());

        // A file that another one replaced has no path, and is not the one that has its name now.
        ask(&mut dev, FUSE_RENAME, today, &rename("log.1", 1, "target")).unwrap();
        assert_eq!((size(&mut dev, log), size(&mut dev, target)), (Ok(3), Err(ENOENT)));
        assert_eq!(fs::read(dir.path().join("target")).unwrap(), b"old");
    }

    /// The answer to a request, without its header, or the error number.
    #[cfg(unix)]
    fn ask(dev: &mut VirtioFsDevice, opcode: u32, ino: u64, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let answer = dev.handle_fuse(&fuse_request(opcode, ino, payload)).unwrap();
        let error = i32::from_le_bytes(answer[4..8].try_into().unwrap());
        if error == 0 { Ok(answer[16..].to_vec()) } else { Err(error) }
    }

    #[cfg(unix)]
    fn number(answer: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(answer[at..at + 8].try_into().unwrap())
    }

    /// Open the node `ino` with the `flags` of open(2), and return the handle.
    #[cfg(unix)]
    fn open(dev: &mut VirtioFsDevice, ino: u64, flags: u64) -> u64 {
        number(&ask(dev, FUSE_OPEN, ino, &flags.to_le_bytes()).unwrap(), 0)
    }

    #[cfg(unix)]
    const O_WRONLY: u64 = 1;
    #[cfg(unix)]
    const O_RDWR: u64 = 2;

    /// The number of the node `name` in the root.
    #[cfg(unix)]
    fn look_up(dev: &mut VirtioFsDevice, name: &str) -> Result<u64, i32> {
        ask(dev, FUSE_LOOKUP, 1, format!("{name}\0").as_bytes()).map(|entry| number(&entry, 0))
    }

    /// All that a program reads through `handle`.
    #[cfg(unix)]
    fn read_through(dev: &mut VirtioFsDevice, handle: u64) -> Result<String, i32> {
        let payload = [&handle.to_le_bytes()[..], &0u64.to_le_bytes(), &4096u64.to_le_bytes()].concat();
        ask(dev, FUSE_READ, 1, &payload).map(|content| String::from_utf8(content).unwrap())
    }

    /// The size, which is behind the times that attributes are valid for and the number of the node.
    #[cfg(unix)]
    fn size(dev: &mut VirtioFsDevice, ino: u64) -> Result<u64, i32> {
        ask(dev, FUSE_GETATTR, ino, &[0; 16]).map(|answer| number(&answer, 24))
    }

    #[cfg(unix)]
    fn device(dir: &Path) -> VirtioFsDevice {
        VirtioFsDevice::new("workspace", HostTree::open(dir, false).unwrap())
    }

    /// The device that another host makes from a snapshot of `dev`, with a copy of the workspace `from` in `to`.
    #[cfg(unix)]
    fn moved(dev: &VirtioFsDevice, from: &Path, to: &Path) -> VirtioFsDevice {
        use crate::workspace_changes::WorkspaceMarks;
        use crate::workspace_steps::{WorkspaceReader, WorkspaceWriter};
        let saved = minicbor::to_vec(VirtioMmioDeviceSnapshot { files: dev.files().unwrap(), ..Default::default() }).unwrap();
        let writer = WorkspaceWriter::open(to, OwnerStore::Recorded).unwrap();
        for step in WorkspaceReader::open(from, OwnerStore::Recorded).unwrap().read(WorkspaceMarks::everything()).unwrap() {
            writer.apply(&step).unwrap();
        }
        let mut restored = device(to);
        let saved: VirtioMmioDeviceSnapshot = minicbor::decode(&saved).unwrap();
        if let Some(files) = &saved.files {
            restored.restore_files(files).unwrap();
        }
        restored
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_a_restored_guest_reads_and_writes_through_the_descriptors_that_it_had() {
        let (dir, copy) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::create_dir(dir.path().join("logs")).unwrap();
        fs::write(dir.path().join("logs/log"), "before").unwrap();
        let mut dev = device(dir.path());
        let logs = look_up(&mut dev, "logs").unwrap();
        let log = number(&ask(&mut dev, FUSE_LOOKUP, logs, b"log\0").unwrap(), 0);
        let (reader, writer) = (open(&mut dev, log, 0), open(&mut dev, log, O_WRONLY));
        let listing = number(&ask(&mut dev, FUSE_OPENDIR, logs, &[0; 8]).unwrap(), 0);
        ask(&mut dev, FUSE_RENAME, 1, &rename("logs", 1, "archive")).unwrap();
        ask(&mut dev, FUSE_RENAME, logs, &rename("log", logs, "log.1")).unwrap();
        let new = number(&ask(&mut dev, FUSE_CREATE, logs, &create("log")).unwrap(), 0);

        let mut dev = moved(&dev, dir.path(), copy.path());
        assert_eq!(read_through(&mut dev, reader).as_deref(), Ok("before"));
        ask(&mut dev, FUSE_WRITE, log, &write(writer, 6, b" and after")).unwrap();
        assert_eq!(read_through(&mut dev, reader).as_deref(), Ok("before and after"));
        assert_eq!(fs::read(copy.path().join("archive/log.1")).unwrap(), b"before and after");
        assert_eq!(fs::read(dir.path().join("archive/log.1")).unwrap(), b"before");
        assert!(ask(&mut dev, FUSE_WRITE, log, &write(reader, 0, b"x")).is_err(), "it was open to read");

        // The guest knows them by their numbers.
        assert_eq!((size(&mut dev, log), size(&mut dev, new)), (Ok(16), Ok(0)));
        assert_eq!(look_up(&mut dev, "archive"), Ok(logs));
        assert_ne!(open(&mut dev, log, 0), listing, "the guest has not released that one yet");
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_a_deleted_file_goes_along_while_it_is_open() {
        let (dir, copy) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        for name in ["deleted", "replaced", "of-host"] {
            fs::write(dir.path().join(name), name).unwrap();
        }
        fs::set_permissions(dir.path().join("deleted"), fs::Permissions::from_mode(0o400)).unwrap();
        OwnerStore::Recorded.set(&dir.path().join("deleted"), GuestOwner { uid: 5, gid: 6 }).unwrap();
        let mut dev = device(dir.path());
        let [deleted, replaced, of_host] = ["deleted", "replaced", "of-host"].map(|name| look_up(&mut dev, name).unwrap());
        // One descriptor that cannot read, and one that cannot write.
        let (writer, reader) = (open(&mut dev, deleted, O_WRONLY), open(&mut dev, deleted, 0));
        let (replaced_handle, host_handle) = (open(&mut dev, replaced, O_RDWR), open(&mut dev, of_host, O_RDWR));
        ask(&mut dev, FUSE_UNLINK, 1, b"deleted\0").unwrap();
        ask(&mut dev, FUSE_CREATE, 1, &create("new")).unwrap();
        ask(&mut dev, FUSE_RENAME, 1, &rename("new", 1, "replaced")).unwrap();
        // As an editor saves a file.
        fs::write(dir.path().join("saved"), "edited").unwrap();
        fs::rename(dir.path().join("saved"), dir.path().join("of-host")).unwrap();
        let again = number(&ask(&mut dev, FUSE_CREATE, 1, &create("deleted")).unwrap(), 0);
        assert_ne!(again, deleted, "the guest has two files");
        assert_eq!((size(&mut dev, deleted), size(&mut dev, again)), (Ok(7), Ok(0)));

        let mut dev = moved(&dev, dir.path(), copy.path());
        let found = ask(&mut dev, FUSE_GETATTR, deleted, &[0; 16]).unwrap();
        let word = |at: usize| u32::from_le_bytes(found[16 + at..][..4].try_into().unwrap());
        assert_eq!((word(60) & 0o7777, word(64), word(68), word(72)), (0o400, 0, 5, 6), "mode, names and owner");
        ask(&mut dev, FUSE_WRITE, deleted, &write(writer, 7, b" file")).unwrap();
        assert_eq!(read_through(&mut dev, reader).as_deref(), Ok("deleted file"), "both descriptors have one file");
        let mut cut = setattr(1 << 3 | FATTR_UID, 9, 0);
        cut[16..24].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(number(&ask(&mut dev, FUSE_SETATTR, deleted, &cut).unwrap(), 24), 3);
        assert_eq!(read_through(&mut dev, reader).as_deref(), Ok("del"));
        assert_eq!(read_through(&mut dev, replaced_handle).as_deref(), Ok("replaced"));
        assert_eq!(read_through(&mut dev, host_handle).as_deref(), Ok("of-host"));
        ask(&mut dev, FUSE_WRITE, of_host, &write(host_handle, 0, b"x")).unwrap();

        // Nothing of that is in the files that have the names now, and nothing is left beside them.
        assert_eq!(size(&mut dev, again), Ok(0));
        let files = fs::read_dir(copy.path()).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let files: BTreeMap<_, _> = files.map(|name| (name.clone(), fs::read_to_string(copy.path().join(name)).unwrap())).collect();
        let expected = [("deleted", ""), ("of-host", "edited"), ("replaced", "")];
        assert_eq!(files, expected.map(|(name, content)| (name.to_owned(), content.to_owned())).into());

        // It is gone with its last descriptor, and a second move takes along what the first one did.
        let mut dev = moved(&dev, copy.path(), dir.path());
        assert_eq!(read_through(&mut dev, reader).as_deref(), Ok("del"));
        for handle in [writer, reader] {
            ask(&mut dev, FUSE_RELEASE, deleted, &handle.to_le_bytes()).unwrap();
        }
        assert_eq!(size(&mut dev, deleted), Err(ENOENT));
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_a_snapshot_is_refused_with_more_deleted_content_than_it_carries() {
        let dir = tempfile::tempdir().unwrap();
        let mut dev = device(dir.path());
        for name in ["one", "two"] {
            let made = ask(&mut dev, FUSE_CREATE, 1, &create(name)).unwrap();
            let last = NAMELESS_BYTES_MAX as u64 / 2 - 1;
            ask(&mut dev, FUSE_WRITE, 1, &write(number(&made, 128), last, &[1])).unwrap();
        }
        ask(&mut dev, FUSE_UNLINK, 1, b"one\0").unwrap();
        ask(&mut dev, FUSE_UNLINK, 1, b"two\0").unwrap();
        let handles: Vec<u64> = dev.handles.keys().copied().collect();
        let saved = dev.files().unwrap().unwrap();
        assert_eq!(saved.nameless.iter().map(|file| file.content.len()).sum::<usize>(), NAMELESS_BYTES_MAX);

        ask(&mut dev, FUSE_WRITE, 1, &write(handles[0], NAMELESS_BYTES_MAX as u64 / 2, &[1])).unwrap();
        let refused = dev.files().unwrap_err();
        assert!(refused.contains("deleted files open"), "{refused}");
        ask(&mut dev, FUSE_RELEASE, 1, &handles[0].to_le_bytes()).unwrap();
        dev.files().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_a_snapshot_has_the_nodes_of_renamed_directories_and_not_those_of_closed_files() {
        let (dir, copy) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut dev = device(dir.path());
        // As programs do that write a file under another name first.
        for number in 0..100 {
            let made = ask(&mut dev, FUSE_CREATE, 1, &create("draft")).unwrap();
            ask(&mut dev, FUSE_RELEASE, 1, &made[128..136]).unwrap();
            ask(&mut dev, FUSE_RENAME, 1, &rename("draft", 1, &format!("file-{number}"))).unwrap();
        }
        let first = number(&ask(&mut dev, FUSE_MKDIR, 1, &mkdir("dir")).unwrap(), 0);
        ask(&mut dev, FUSE_RENAME, 1, &rename("dir", 1, "renamed")).unwrap();
        // It gets no number that follows from its path either, because the first one has that.
        let second = number(&ask(&mut dev, FUSE_MKDIR, 1, &mkdir("dir")).unwrap(), 0);
        let nodes = |dev: &VirtioFsDevice| -> BTreeMap<u64, Vec<u8>> {
            dev.files().unwrap().unwrap().nodes.into_iter().map(|saved| (saved.node, saved.path)).collect()
        };
        let expected = BTreeMap::from([(first, b"renamed".to_vec()), (second, b"dir".to_vec())]);
        assert_eq!(nodes(&dev), expected);
        let mut dev = moved(&dev, dir.path(), copy.path());
        assert_eq!(nodes(&dev), expected, "the next move has them too");
        let made = ask(&mut dev, FUSE_CREATE, first, &create("made")).unwrap();
        assert!(copy.path().join("renamed/made").exists());
        // Its path would take some of the room below.
        ask(&mut dev, FUSE_RELEASE, first, &made[128..136]).unwrap();
        ask(&mut dev, FUSE_RMDIR, 1, b"dir\0").unwrap();
        assert_eq!(nodes(&dev), BTreeMap::from([(first, b"renamed".to_vec())]));

        for node in 0..(SAVED_PATHS_BYTES_MAX / BESIDE_SAVED_PATH) as u64 {
            dev.own_dirs.insert(node);
            dev.ino_to_path.insert(node, "dir".into());
        }
        let saved = dev.files().unwrap().unwrap();
        let room = SAVED_PATHS_BYTES_MAX / (BESIDE_SAVED_PATH + "dir".len());
        assert_eq!(saved.nodes.len(), room);
        assert_eq!(saved.nodes_left_out, (dev.own_dirs.len() - room) as u64);
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_a_file_that_is_gone_at_the_restore_costs_only_its_own_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let mut dev = device(dir.path());
        let [gone, kept] = ["gone", "kept"].map(|name| {
            let made = ask(&mut dev, FUSE_CREATE, 1, &create(name)).unwrap();
            number(&made, 128)
        });
        let saved = dev.files().unwrap().unwrap();
        fs::remove_file(dir.path().join("gone")).unwrap();
        let mut dev = device(dir.path());
        dev.restore_files(&saved).unwrap();
        ask(&mut dev, FUSE_WRITE, 1, &write(kept, 0, b"text")).unwrap();
        assert_eq!(read_through(&mut dev, kept).as_deref(), Ok("text"));
        assert_eq!(read_through(&mut dev, gone), Err(-9));
        assert!(!dir.path().join("gone").exists());
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_a_snapshot_opens_nothing_outside_the_root() {
        let (dir, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::write(outside.path().join("private"), "no").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let absolute = outside.path().join("private").display().to_string();
        let up = format!("../{}/private", outside.path().file_name().unwrap().to_str().unwrap());
        for (path, is_valid) in [(absolute.as_str(), false), (&up, false), ("link/private", true)] {
            let file = VirtioFsOpenedFile::Path(path.into());
            let handle = VirtioFsHandle { number: 1, node: 7, is_writable: false, file };
            let saved = VirtioFsSnapshot { handles: vec![handle], ..Default::default() };
            let mut dev = device(dir.path());
            assert_eq!(dev.restore_files(&saved).is_ok(), is_valid, "{path}");
            assert_eq!(read_through(&mut dev, 1), Err(-9), "{path}");
        }
        let saved = VirtioFsSnapshot { nodes: vec![VirtioFsNode { node: 7, path: b"link/private".to_vec() }], ..Default::default() };
        let mut dev = device(dir.path());
        dev.restore_files(&saved).unwrap();
        assert_eq!(size(&mut dev, 7), Err(ENOENT));
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_the_log_has_every_change_of_the_guest_and_the_copy_that_follows_it_has_too() {
        use crate::workspace_steps::{WorkspaceReader, WorkspaceWriter};
        let (dir, copy) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::create_dir(dir.path().join("dir")).unwrap();
        fs::write(dir.path().join("dir/old"), vec![1; 3 * 4096]).unwrap();
        let log = Arc::new(WorkspaceLog::default());
        log.start();
        let mut reader = WorkspaceReader::open(dir.path(), OwnerStore::Recorded).unwrap();
        let writer = WorkspaceWriter::open(copy.path(), OwnerStore::Recorded).unwrap();
        let mut dev = VirtioFsDevice::new("workspace", HostTree::open(dir.path(), false).unwrap()).logging(Arc::clone(&log));
        // What changed, as the marks have it, once the copy has it.
        let mut changed = || {
            let marks = log.take();
            for step in reader.read(marks.clone()).unwrap() {
                writer.apply(&step).unwrap();
            }
            let short = |marked: crate::workspace_changes::MarkedPath| {
                let ranges = marked.ranges.map(|ranges| ranges.iter().map(|range| (range.start, range.end)).collect::<Vec<_>>());
                (String::from_utf8(marked.path).unwrap(), ranges)
            };
            marks.into_paths().into_iter().map(short).collect::<Vec<_>>()
        };
        let read = |name: &str| fs::read(copy.path().join(name)).unwrap();
        let ask = |dev: &mut VirtioFsDevice, opcode, ino, payload: &[u8]| {
            let answer = dev.handle_fuse(&fuse_request(opcode, ino, payload)).unwrap();
            assert_eq!(answer[4..8], [0; 4], "request {opcode} failed");
            answer[16..].to_vec()
        };
        let number = |answer: &[u8], at: usize| u64::from_le_bytes(answer[at..at + 8].try_into().unwrap());
        assert_eq!(changed(), [(String::new(), None)]);
        assert_eq!(read("dir/old"), [1; 3 * 4096]);

        let sub = number(&ask(&mut dev, FUSE_LOOKUP, 1, b"dir\0"), 0);
        let old = number(&ask(&mut dev, FUSE_LOOKUP, sub, b"old\0"), 0);
        let handle = number(&ask(&mut dev, FUSE_OPEN, old, &2u64.to_le_bytes()), 0);
        assert!(changed().is_empty(), "to look at something changes nothing");
        ask(&mut dev, FUSE_WRITE, old, &write(handle, 5000, &[2; 100]));
        assert_eq!(changed(), [("dir/old".into(), Some(vec![(4096, 8192)]))]);
        assert_eq!(read("dir/old")[4999..5101], [&[1][..], &[2; 100], &[1]].concat());

        // The handle is of the file and not of its path.
        ask(&mut dev, FUSE_RENAME, 1, &rename("dir", 1, "moved"));
        assert_eq!(changed(), [("dir".into(), None), ("moved".into(), None)]);
        assert!(!copy.path().join("dir").exists());
        ask(&mut dev, FUSE_WRITE, old, &write(handle, 0, &[3]));
        assert_eq!(changed(), [("moved/old".into(), Some(vec![(0, 4096)]))]);
        assert_eq!(read("moved/old")[..2], [3, 1]);

        let made = ask(&mut dev, FUSE_CREATE, 1, &create("new"));
        ask(&mut dev, FUSE_WRITE, 1, &write(number(&made, 128), 0, b"text"));
        ask(&mut dev, FUSE_MKDIR, 1, &mkdir("empty"));
        assert_eq!(changed(), [("empty".into(), None), ("new".into(), None)]);
        assert_eq!(read("new"), b"text");
        // Another name of the file sees that it is written again.
        fs::hard_link(dir.path().join("new"), dir.path().join("name")).unwrap();
        log.note(Path::new("name"), WorkspaceChange::Name);
        ask(&mut dev, FUSE_CREATE, 1, &create("new"));
        assert_eq!(changed(), [("name".into(), None), ("new".into(), Some(vec![(0, u64::MAX)]))]);
        assert_eq!((read("new"), read("name")), (Vec::new(), Vec::new()));

        let new = number(&made, 0);
        let mut size = setattr(1 << 3, 0, 0);
        size[16..24].copy_from_slice(&5000u64.to_le_bytes());
        ask(&mut dev, FUSE_SETATTR, new, &size);
        assert_eq!(changed(), [("new".into(), Some(vec![(4096, u64::MAX)]))]);
        assert_eq!(read("name"), [0; 5000]);
        ask(&mut dev, FUSE_SETATTR, new, &setattr(FATTR_UID, 5, 0));
        assert_eq!(changed(), [("new".into(), Some(vec![]))]);
        assert_eq!(OwnerStore::Recorded.get(&copy.path().join("new")).unwrap(), Some(GuestOwner { uid: 5, gid: 1001 }));
        ask(&mut dev, FUSE_UNLINK, 1, b"new\0");
        ask(&mut dev, FUSE_RMDIR, 1, b"empty\0");
        assert_eq!(changed(), [("empty".into(), None), ("new".into(), None)]);
        let left: BTreeSet<_> = fs::read_dir(copy.path()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(left, BTreeSet::from(["moved".into(), "name".into()]));
    }

    #[test]
    fn virtio_mem_plug_unplug_state_and_restore_roundtrip() {
        let base_len = 256 * 1024;
        let hp_len = 8 * 1024 * 1024;
        let mem = CoreVmmMemory::new_mock_with_hotplug(base_len, hp_len);
        let mut dev = VirtioMemDevice::new(mem.hotplug_base_gpa(), hp_len as u64, 2 * 1024 * 1024);
        assert!(dev.set_virtio_mem_requested(4 * 1024 * 1024));
        assert!(!dev.set_virtio_mem_requested(4 * 1024 * 1024));

        // PLUG 2 blocks (4 MiB)
        let mut req = [0u8; 24];
        req[0..2].copy_from_slice(&VIRTIO_MEM_REQ_PLUG.to_le_bytes());
        req[8..16].copy_from_slice(&mem.hotplug_base_gpa().to_le_bytes());
        req[16..18].copy_from_slice(&2u16.to_le_bytes());
        let resp = dev.handle_req(&req, &mem);
        assert_eq!(u16::from_le_bytes([resp[0], resp[1]]), VIRTIO_MEM_RESP_ACK);
        assert_eq!(dev.plugged_size, 4 * 1024 * 1024);

        // STATE across 4 blocks -> MIXED
        req[0..2].copy_from_slice(&VIRTIO_MEM_REQ_STATE.to_le_bytes());
        req[16..18].copy_from_slice(&4u16.to_le_bytes());
        let st_resp = dev.handle_req(&req, &mem);
        assert_eq!(u16::from_le_bytes([st_resp[8], st_resp[9]]), VIRTIO_MEM_STATE_MIXED);

        let (plugged, requested, _region, bitmap) = dev.virtio_mem_state().unwrap();
        let mut restored = VirtioMemDevice::new(mem.hotplug_base_gpa(), hp_len as u64, 2 * 1024 * 1024);
        restored.restore_virtio_mem(requested, &bitmap, &mem);
        assert_eq!(restored.plugged_size, plugged);
        assert_eq!(restored.requested_size, requested);

        // UNPLUG 2 blocks
        req[0..2].copy_from_slice(&VIRTIO_MEM_REQ_UNPLUG.to_le_bytes());
        req[16..18].copy_from_slice(&2u16.to_le_bytes());
        let up_resp = restored.handle_req(&req, &mem);
        assert_eq!(u16::from_le_bytes([up_resp[0], up_resp[1]]), VIRTIO_MEM_RESP_ACK);
        assert_eq!(restored.plugged_size, 0);
    }

    /// Two queues of a `virtio-balloon` device (0 = inflate, 1 = deflate) with their rings in guest RAM.
    fn balloon_queues(mem: &CoreVmmMemory) -> Vec<VirtQueue> {
        [0x1000u64, 0x10000]
            .into_iter()
            .map(|offset| {
                let base = mem.ram_base_gpa() + offset;
                VirtQueue {
                    size: 16,
                    ready: true,
                    desc_table: base,
                    avail_ring: base + 0x1000,
                    used_ring: base + 0x2000,
                    next_avail: 0,
                    next_used: 0,
                }
            })
            .collect()
    }

    /// The guest offers the PFNs of `pages` (guest physical addresses) in one buffer of `queue`.
    fn offer_pfns(mem: &CoreVmmMemory, queue: &VirtQueue, slot: u16, pages: &[u64]) {
        let buf = queue.desc_table + 0x800 + u64::from(slot) * 0x100;
        let mut raw = Vec::new();
        for &page in pages {
            raw.extend_from_slice(&u32::try_from(page >> 12).unwrap().to_le_bytes());
        }
        mem.write_guest(buf, &raw).unwrap();
        let desc = queue.desc_table + u64::from(slot) * 16;
        mem.write_u64(desc, buf).unwrap();
        mem.write_u32(desc + 8, raw.len() as u32).unwrap();
        mem.write_u16(desc + 12, 0).unwrap();
        mem.write_u16(desc + 14, 0).unwrap();
        let idx = mem.read_u16(queue.avail_ring + 2).unwrap();
        mem.write_u16(queue.avail_ring + 4 + u64::from(idx % 16) * 2, slot).unwrap();
        mem.write_u16(queue.avail_ring + 2, idx.wrapping_add(1)).unwrap();
    }

    fn inflate(dev: &mut VirtioBalloonDevice, queues: &mut [VirtQueue], mem: &CoreVmmMemory, pages: &[u64]) {
        let slot = queues[0].next_avail;
        offer_pfns(mem, &queues[0], slot, pages);
        assert!(dev.handle_queue_notify(0, queues, mem));
    }

    fn deflate(dev: &mut VirtioBalloonDevice, queues: &mut [VirtQueue], mem: &CoreVmmMemory, pages: &[u64]) {
        let slot = queues[1].next_avail;
        offer_pfns(mem, &queues[1], slot, pages);
        assert!(dev.handle_queue_notify(1, queues, mem));
    }

    fn fill(mem: &CoreVmmMemory, gpa: u64, len: usize, byte: u8) {
        mem.write_guest(gpa, &vec![byte; len]).unwrap();
    }

    fn read(mem: &CoreVmmMemory, gpa: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        mem.read_guest(gpa, &mut out).unwrap();
        out
    }

    #[test]
    fn balloon_inflate_takes_the_page_that_the_pfn_names_without_adding_the_ram_base() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let mut queues = balloon_queues(&mem);
        let mut dev = VirtioBalloonDevice::default();
        let region = mem.ram_base_gpa() + 0x80000;
        fill(&mem, region, 0x4000, 0xaa);
        // The guest names the page by its physical address >> 12, so the PFN already holds the RAM base.
        inflate(&mut dev, &mut queues, &mem, &[region + 0x2000]);
        assert_eq!(read(&mem, region + 0x2000, 4096), vec![0u8; 4096]);
        assert_eq!(read(&mem, region, 0x2000), vec![0xaa; 0x2000]);
        assert_eq!(read(&mem, region + 0x3000, 0x1000), vec![0xaa; 0x1000]);
    }

    #[test]
    fn balloon_keeps_a_host_frame_until_every_page_in_it_is_inflated() {
        let mem = CoreVmmMemory::new_mock_with_host_page_size(1 << 20, 0, 16_384);
        let mut queues = balloon_queues(&mem);
        let mut dev = VirtioBalloonDevice::default();
        let frame = mem.ram_base_gpa() + 0x80000;
        fill(&mem, frame, 0x4000, 0xaa);
        inflate(&mut dev, &mut queues, &mem, &[frame, frame + 0x1000]);
        inflate(&mut dev, &mut queues, &mem, &[frame + 0x2000]);
        // Three of four pages given: the page that the guest still uses keeps its contents, and so do the others.
        assert_eq!(read(&mem, frame, 0x4000), vec![0xaa; 0x4000]);
        assert!(!mem.is_frame_reclaimed(frame));
        inflate(&mut dev, &mut queues, &mem, &[frame + 0x3000]);
        assert_eq!(read(&mem, frame, 0x4000), vec![0u8; 0x4000]);
        assert!(mem.is_frame_reclaimed(frame));
    }

    #[test]
    fn balloon_counts_a_page_given_twice_once() {
        let mem = CoreVmmMemory::new_mock_with_host_page_size(1 << 20, 0, 16_384);
        let mut queues = balloon_queues(&mem);
        let mut dev = VirtioBalloonDevice::default();
        let frame = mem.ram_base_gpa() + 0x80000;
        fill(&mem, frame, 0x4000, 0xaa);
        inflate(&mut dev, &mut queues, &mem, &[frame, frame, frame + 0x1000, frame + 0x1000]);
        assert_eq!(read(&mem, frame, 0x4000), vec![0xaa; 0x4000]);
        assert!(!mem.is_frame_reclaimed(frame));
    }

    #[test]
    fn balloon_deflate_gives_the_frame_back_before_the_buffer_completes() {
        let mem = CoreVmmMemory::new_mock_with_host_page_size(1 << 20, 0, 16_384);
        let mut queues = balloon_queues(&mem);
        let mut dev = VirtioBalloonDevice::default();
        let frame = mem.ram_base_gpa() + 0x80000;
        let all = [frame, frame + 0x1000, frame + 0x2000, frame + 0x3000];
        inflate(&mut dev, &mut queues, &mem, &all);
        assert!(mem.is_frame_reclaimed(frame));
        deflate(&mut dev, &mut queues, &mem, &[frame + 0x1000]);
        assert!(!mem.is_frame_reclaimed(frame));
        assert_eq!(queues[1].next_used, 1);
        // Giving the page again completes the frame again, because the others are still given.
        inflate(&mut dev, &mut queues, &mem, &[frame + 0x1000]);
        assert!(mem.is_frame_reclaimed(frame));
    }

    #[test]
    fn balloon_takes_pages_of_a_plugged_virtio_mem_block_and_leaves_an_unplugged_one() {
        let mem = CoreVmmMemory::new_mock_with_host_page_size(1 << 20, 4 << 20, 4096);
        let mut queues = balloon_queues(&mem);
        let mut dev = VirtioBalloonDevice::default();
        let block = u64::from(2u32 << 20);
        let plugged = mem.hotplug_base_gpa() + 0x1000;
        let unplugged = mem.hotplug_base_gpa() + block + 0x1000;
        mem.plug_hotplug_range(mem.hotplug_base_gpa(), block as usize).unwrap();
        fill(&mem, plugged, 4096, 0xcc);
        fill(&mem, unplugged, 4096, 0xdd);
        inflate(&mut dev, &mut queues, &mem, &[plugged, unplugged]);
        assert_eq!(read(&mem, plugged, 4096), vec![0u8; 4096]);
        assert_eq!(read(&mem, unplugged, 4096), vec![0xdd; 4096]);
        // Unplugging the block takes its frames away with it, so none stays recorded as reclaimed.
        mem.unplug_hotplug_range(mem.hotplug_base_gpa(), block as usize).unwrap();
        assert!(!mem.is_frame_reclaimed(plugged));
    }

    #[test]
    fn balloon_ignores_a_pfn_outside_the_ram_that_the_host_may_reclaim() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let mut queues = balloon_queues(&mem);
        let mut dev = VirtioBalloonDevice::default();
        let below = 0x1000;
        let above = mem.ram_base_gpa() + (1 << 20);
        inflate(&mut dev, &mut queues, &mem, &[below, above, u64::from(u32::MAX) << 12]);
        assert!(dev.inflated.frames.is_empty());
    }

    #[test]
    fn balloon_reset_gives_back_the_frames_and_forgets_the_pages() {
        let mem = CoreVmmMemory::new_mock_with_host_page_size(1 << 20, 0, 16_384);
        let mut queues = balloon_queues(&mem);
        let mut dev = VirtioBalloonDevice::default();
        let frame = mem.ram_base_gpa() + 0x80000;
        inflate(&mut dev, &mut queues, &mem, &[frame, frame + 0x1000, frame + 0x2000, frame + 0x3000]);
        assert!(mem.is_frame_reclaimed(frame));
        dev.reset(&mem);
        assert!(!mem.is_frame_reclaimed(frame));
        assert!(dev.inflated.frames.is_empty());
        let mut cfg = [0u8; 4];
        dev.read_config(4, &mut cfg);
        assert_eq!(u32::from_le_bytes(cfg), 0);
        // A page given after the reset starts a new count: one page does not complete the frame.
        fill(&mem, frame, 0x4000, 0xaa);
        inflate(&mut dev, &mut queues, &mem, &[frame]);
        assert_eq!(read(&mem, frame, 0x4000), vec![0xaa; 0x4000]);
    }

    fn slot_with(backend: Box<dyn VirtioDeviceBackend>) -> VirtioMmioSlot {
        VirtioMmioSlot::new(0, backend, GicSpiShadow::new(Arc::new(|_, _| Ok(()))))
    }

    fn status_after_features_ok(slot: &mut VirtioMmioSlot, mem: &CoreVmmMemory, driver_features: u32) -> u32 {
        slot.write(0x024, &0u32.to_le_bytes(), mem);
        slot.write(0x020, &driver_features.to_le_bytes(), mem);
        slot.write(0x024, &1u32.to_le_bytes(), mem);
        slot.write(0x020, &1u32.to_le_bytes(), mem); // VIRTIO_F_VERSION_1
        slot.write(0x070, &0xbu32.to_le_bytes(), mem); // ACKNOWLEDGE | DRIVER | FEATURES_OK
        let mut out = [0u8; 4];
        slot.read(0x070, &mut out);
        u32::from_le_bytes(out)
    }

    #[test]
    fn balloon_features_ok_is_refused_unless_the_driver_accepts_must_tell_host() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let mut declined = slot_with(Box::new(VirtioBalloonDevice::default()));
        assert_eq!(status_after_features_ok(&mut declined, &mem, 0) & 8, 0);
        let mut accepted = slot_with(Box::new(VirtioBalloonDevice::default()));
        assert_eq!(status_after_features_ok(&mut accepted, &mem, 1) & 8, 8);
        // A device that requires nothing keeps `FEATURES_OK` whatever the driver accepted.
        let mut memory_device = slot_with(Box::new(VirtioMemDevice::new(mem.hotplug_base_gpa(), 0, 2 << 20)));
        assert_eq!(status_after_features_ok(&mut memory_device, &mem, 0) & 8, 8);
    }

    #[test]
    fn balloon_offers_must_tell_host() {
        let mut slot = slot_with(Box::new(VirtioBalloonDevice::default()));
        let mem = CoreVmmMemory::new_mock(1 << 20);
        slot.write(0x014, &0u32.to_le_bytes(), &mem);
        let mut out = [0u8; 4];
        slot.read(0x010, &mut out);
        assert_eq!(u32::from_le_bytes(out) & 1, 1);
    }

    /// The four queues of a balloon whose driver accepted free page hints, and the device.
    fn asked_balloon(mem: &CoreVmmMemory) -> (VirtioBalloonDevice, Vec<VirtQueue>) {
        let queues = [0x1000u64, 0x10000, 0x20000, 0x30000].map(|offset| {
            let base = mem.ram_base_gpa() + offset;
            VirtQueue { size: 16, ready: true, desc_table: base, avail_ring: base + 0x1000, used_ring: base + 0x2000, ..VirtQueue::default() }
        });
        let mut dev = VirtioBalloonDevice::default();
        assert!(dev.request_free_pages(!0, mem));
        (dev, queues.to_vec())
    }

    fn free_page_command(dev: &VirtioBalloonDevice) -> u32 {
        let mut command = [0; 4];
        dev.read_config(8, &mut command);
        u32::from_le_bytes(command)
    }

    /// Put a command, or a run of free pages, in the free page queue. Returns whether the device interrupts for it.
    fn say(dev: &mut VirtioBalloonDevice, queues: &mut [VirtQueue], mem: &CoreVmmMemory, part: Result<u32, (u64, u32)>) -> bool {
        let slot = queues[3].next_avail;
        offer_pfns(mem, &queues[3], slot, &[]);
        let desc = queues[3].desc_table + u64::from(slot) * 16;
        let (gpa, len, flags) = match part {
            Ok(command) => {
                let gpa = queues[3].desc_table + 0x800;
                mem.write_u32(gpa, command).unwrap();
                (gpa, 4, 0)
            }
            Err((gpa, len)) => (gpa, len, VIRTQ_DESC_F_WRITE),
        };
        mem.write_u64(desc, gpa).unwrap();
        mem.write_u32(desc + 8, len).unwrap();
        mem.write_u16(desc + 12, flags).unwrap();
        let interrupts = dev.handle_queue_notify(3, queues, mem);
        assert_eq!(queues[3].next_used, slot + 1, "the buffer goes back");
        interrupts
    }

    #[test]
    fn free_pages_count_only_between_the_number_of_the_request_and_the_stop() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let (mut dev, mut queues) = asked_balloon(&mem);
        let request = free_page_command(&dev);
        assert!(request > FREE_PAGES_DONE);
        let run = |page: u64| Err((mem.ram_base_gpa() + 0x80000 + page * 4096, 4096));
        for part in [run(0), Ok(request + 1), run(1), Ok(FREE_PAGES_STOP)] {
            say(&mut dev, &mut queues, &mem, part);
            assert!(!dev.free_pages_complete());
        }
        for part in [Ok(request), run(2), run(3), Ok(FREE_PAGES_STOP), run(4)] {
            say(&mut dev, &mut queues, &mem, part);
        }
        assert!(dev.free_pages_complete());
        let pages = dev.take_free_pages().unwrap();
        assert_eq!(pages.bytes(), 2 * 4096);
        assert!(pages.covers(mem.ram_base_gpa() + 0x82000, 2 * 4096));
        assert_eq!(free_page_command(&dev), FREE_PAGES_DONE);

        // What comes after the end is of no request, not of the next one either.
        say(&mut dev, &mut queues, &mem, run(5));
        assert!(dev.request_free_pages(!0, &mem));
        assert_ne!(free_page_command(&dev), request);
        say(&mut dev, &mut queues, &mem, run(6));
        assert_eq!(dev.take_free_pages().unwrap().bytes(), 0);
    }

    #[test]
    fn the_numbers_of_free_page_requests_are_never_commands() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let mut dev = VirtioBalloonDevice::default();
        dev.restore_free_page_request(u32::MAX);
        for _ in 0..2 {
            assert!(dev.request_free_pages(!0, &mem));
            assert!(free_page_command(&dev) > FREE_PAGES_DONE);
        }
    }

    #[test]
    fn a_reset_ends_the_request_for_free_pages() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let (mut dev, mut queues) = asked_balloon(&mem);
        let request = free_page_command(&dev);
        say(&mut dev, &mut queues, &mem, Ok(request));
        say(&mut dev, &mut queues, &mem, Err((mem.ram_base_gpa() + 0x80000, 4096)));
        dev.reset(&mem);
        assert!(dev.free_pages_complete());
        say(&mut dev, &mut queues, &mem, Err((mem.ram_base_gpa() + 0x90000, 4096)));
        assert_eq!(dev.take_free_pages().unwrap().bytes(), 4096);
    }

    /// Linux has no handler for this queue and says so. It fills it once for each run of pages.
    #[test]
    fn the_free_page_queue_interrupts_only_a_driver_that_wants_it() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let (mut dev, mut queues) = asked_balloon(&mem);
        assert!(say(&mut dev, &mut queues, &mem, Ok(FREE_PAGES_STOP)));
        mem.write_u16(queues[3].avail_ring, VIRTQ_AVAIL_F_NO_INTERRUPT).unwrap();
        assert!(!say(&mut dev, &mut queues, &mem, Ok(FREE_PAGES_STOP)));
    }

    /// A driver refills the statistics queue whenever it gets its buffer back, without end.
    #[test]
    fn the_balloon_keeps_the_buffer_of_the_statistics_queue() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let (mut dev, mut queues) = asked_balloon(&mem);
        let page = mem.ram_base_gpa() + 0x80000;
        fill(&mem, page, 4096, 0xaa);
        inflate(&mut dev, &mut queues, &mem, &[page]);
        offer_pfns(&mem, &queues[2], 0, &[page]);
        assert!(!dev.handle_queue_notify(2, &mut queues, &mem));
        assert_eq!((queues[2].next_avail, queues[2].next_used), (0, 0));
        assert!(mem.is_frame_reclaimed(page), "statistics are no deflate");
    }

    /// A snapshot of a balloon that had two queues and asked for no free pages is restored as one that a driver without the feature uses.
    #[test]
    fn a_balloon_of_two_queues_is_restored_and_not_asked() {
        let mem = CoreVmmMemory::new_mock(1 << 20);
        let mut bound = slot_with(Box::new(VirtioBalloonDevice::default()));
        status_after_features_ok(&mut bound, &mem, 1);
        bound.write(0x070, &0xfu32.to_le_bytes(), &mem);
        bound.queues = balloon_queues(&mem);
        let mut restored = slot_with(Box::new(VirtioBalloonDevice::default()));
        restored.restore(&bound.snapshot().unwrap()).unwrap();
        assert!(restored.queues[1].ready && !restored.queues[3].ready);
        assert!(!restored.request_free_pages(&mem));
        assert_eq!(restored.interrupt_status, 0);
    }

    #[test]
    fn virtio_balloon_config_and_target_update() {
        let mut b = VirtioBalloonDevice::default();
        assert!(b.set_balloon_pages(512));
        assert_eq!(b.balloon_pages(), Some(512));
        let mut cfg = [0u8; 8];
        b.read_config(0, &mut cfg);
        assert_eq!(u32::from_le_bytes([cfg[0], cfg[1], cfg[2], cfg[3]]), 512);
    }
}
