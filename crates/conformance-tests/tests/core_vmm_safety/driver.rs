//! The side of a virtio device that is in the kernel of a guest.

use std::sync::Arc;

use fabric_schema::arm64_state::CORE_VMM_RAM_BASE_GPA;
use fabric_vmm::core_vmm::CoreVmmMemory;
use fabric_vmm::core_vmm::devices::GicSpiShadow;
use fabric_vmm::core_vmm::virtio::{VirtioDeviceBackend, VirtioMmioSlot};

/// Guest memory that the driver of the slot `n` uses, from `n * DRIVER_BYTES` on.
pub const DRIVER_BYTES: u64 = QUEUES * QUEUE_BYTES;

const QUEUES: u64 = 4;
const QUEUE_BYTES: u64 = 0x1_0000;
const QUEUE_SIZE: u16 = 8;
const AVAILABLE: u64 = 0x1000;
const USED: u64 = 0x2000;
const BUFFERS: u64 = 0x3000;

const DEVICE_FEATURES: u64 = 0x010;
const DEVICE_FEATURES_SEL: u64 = 0x014;
const DRIVER_FEATURES: u64 = 0x020;
const DRIVER_FEATURES_SEL: u64 = 0x024;
const QUEUE_SEL: u64 = 0x030;
const QUEUE_NUM: u64 = 0x038;
const QUEUE_READY: u64 = 0x044;
const QUEUE_NOTIFY: u64 = 0x050;
const INTERRUPT_STATUS: u64 = 0x060;
const INTERRUPT_ACK: u64 = 0x064;
const STATUS: u64 = 0x070;
const QUEUE_DESCRIPTORS: u64 = 0x080;
const QUEUE_AVAILABLE: u64 = 0x090;
const QUEUE_USED: u64 = 0x0a0;
const CONFIG: u64 = 0x100;

const ACKNOWLEDGE_AND_DRIVER: u32 = 1 | 2;
const DRIVER_OK: u32 = 4;
const FEATURES_OK: u32 = 8;
const VERSION_1: u64 = 1 << 32;

const NEXT: u16 = 1;
const WRITE: u16 = 2;

/// One buffer of a request.
pub enum Part<'a> {
    /// The device reads these bytes.
    Give(&'a [u8]),
    /// The device writes this many bytes, which the request returns.
    Take(usize),
    /// The device reads guest memory from here on.
    GiveAt(u64, usize),
    /// The device writes guest memory from here on.
    TakeAt(u64, usize),
}

/// The driver of one device.
pub struct Driver {
    slot: VirtioMmioSlot,
    mem: Arc<CoreVmmMemory>,
    rings: u64,
    /// Requests made in each queue.
    made: Vec<u16>,
}

impl Driver {
    /// Bind to `device` in the slot `slot`, and accept those of its features that `accepts` has. `None` if the device does not work with these.
    pub fn bind(mem: &Arc<CoreVmmMemory>, slot: u32, device: Box<dyn VirtioDeviceBackend>, accepts: u64) -> Option<Self> {
        let slot = VirtioMmioSlot::new(slot, device, GicSpiShadow::new(Arc::new(|_, _| Ok(()))));
        let rings = CORE_VMM_RAM_BASE_GPA + u64::from(slot.slot_index) * DRIVER_BYTES;
        let made = vec![0; slot.queues.len()];
        assert!(made.len() as u64 <= QUEUES);
        let mut driver = Self { slot, mem: Arc::clone(mem), rings, made };

        driver.set(STATUS, ACKNOWLEDGE_AND_DRIVER);
        let mut offered = 0;
        for half in 0..2 {
            driver.set(DEVICE_FEATURES_SEL, half);
            offered |= u64::from(driver.get(DEVICE_FEATURES)) << (32 * half);
        }
        let accepted = offered & (accepts | VERSION_1);
        for half in 0..2 {
            driver.set(DRIVER_FEATURES_SEL, half);
            driver.set(DRIVER_FEATURES, (accepted >> (32 * half)) as u32);
        }
        driver.set(STATUS, ACKNOWLEDGE_AND_DRIVER | FEATURES_OK);
        if driver.get(STATUS) & FEATURES_OK == 0 {
            return None;
        }

        for queue in 0..driver.made.len() as u32 {
            let rings = driver.rings_of(queue);
            driver.set(QUEUE_SEL, queue);
            driver.set(QUEUE_NUM, u32::from(QUEUE_SIZE));
            for (register, gpa) in [
                (QUEUE_DESCRIPTORS, rings),
                (QUEUE_AVAILABLE, rings + AVAILABLE),
                (QUEUE_USED, rings + USED),
            ] {
                driver.set(register, gpa as u32);
                driver.set(register + 4, (gpa >> 32) as u32);
            }
            driver.set(QUEUE_READY, 1);
        }
        driver.set(STATUS, ACKNOWLEDGE_AND_DRIVER | FEATURES_OK | DRIVER_OK);
        Some(driver)
    }

    /// Have the device carry out a request, and return what it wrote in each [`Part::Take`], one after the other.
    pub fn request(&mut self, queue: u32, parts: &[Part<'_>]) -> Vec<u8> {
        assert!(parts.len() <= usize::from(QUEUE_SIZE));
        let rings = self.rings_of(queue);
        let mut buffer = rings + BUFFERS;
        let mut taken = Vec::new();
        for (index, part) in (0u16..).zip(parts) {
            let (gpa, len, writes) = match *part {
                Part::Give(bytes) => {
                    self.mem.write_guest(buffer, bytes).unwrap();
                    (buffer, bytes.len(), false)
                }
                Part::Take(len) => {
                    taken.push((buffer, len));
                    (buffer, len, true)
                }
                Part::GiveAt(gpa, len) => (gpa, len, false),
                Part::TakeAt(gpa, len) => (gpa, len, true),
            };
            if gpa == buffer {
                buffer += (len as u64).next_multiple_of(16);
                assert!(buffer <= rings + QUEUE_BYTES);
            }
            let last = usize::from(index) + 1 == parts.len();
            let next = if last { 0 } else { NEXT };
            let write = if writes { WRITE } else { 0 };
            let descriptor = rings + 16 * u64::from(index);
            self.mem.write_u64(descriptor, gpa).unwrap();
            self.mem.write_u32(descriptor + 8, len as u32).unwrap();
            self.mem.write_u16(descriptor + 12, next | write).unwrap();
            self.mem.write_u16(descriptor + 14, if last { 0 } else { index + 1 }).unwrap();
        }

        let before = self.made[queue as usize];
        let after = before.wrapping_add(1);
        self.made[queue as usize] = after;
        self.mem.write_u16(rings + AVAILABLE + 4 + 2 * u64::from(before % QUEUE_SIZE), 0).unwrap();
        self.mem.write_u16(rings + AVAILABLE + 2, after).unwrap();
        self.set(QUEUE_NOTIFY, queue);
        // A device with a thread of its own answers here.
        self.slot.drain(&self.mem);
        assert_eq!(self.mem.read_u16(rings + USED + 2), Ok(after), "the device has answered");
        assert_eq!(self.get(INTERRUPT_STATUS), 1);
        self.set(INTERRUPT_ACK, 1);

        let mut out = Vec::new();
        for (gpa, len) in taken {
            let mut bytes = vec![0; len];
            self.mem.read_guest(gpa, &mut bytes).unwrap();
            out.extend(bytes);
        }
        out
    }

    /// The eight bytes at `offset` of what the device says about itself.
    pub fn config_u64(&self, offset: u64) -> u64 {
        let mut bytes = [0; 8];
        self.slot.read(CONFIG + offset, &mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn rings_of(&self, queue: u32) -> u64 {
        self.rings + u64::from(queue) * QUEUE_BYTES
    }

    fn get(&self, register: u64) -> u32 {
        let mut bytes = [0; 4];
        self.slot.read(register, &mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn set(&mut self, register: u64, value: u32) {
        self.slot.write(register, &value.to_le_bytes(), &self.mem);
    }
}

/// A read of a disk.
pub const DISK_READ: u32 = 0;
/// A write to a disk.
pub const DISK_WRITE: u32 = 1;
/// The status of a request to a disk that was carried out.
pub const DISK_OK: u8 = 0;
/// The status of a request to a disk that failed.
pub const DISK_ERROR: u8 = 1;

/// The header of a request to a disk.
pub fn disk_header(kind: u32, sector: u64) -> [u8; 16] {
    let mut header = [0; 16];
    header[..4].copy_from_slice(&kind.to_le_bytes());
    header[8..].copy_from_slice(&sector.to_le_bytes());
    header
}
