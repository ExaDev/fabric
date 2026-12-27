//! Shared pure-Rust ARM64 motherboard devices (`GicSpiShadow`, PL011, PL031, `vmgenid`,
//! canonical `24 MHz` `arm,armv7-timer-mem`, PSCI 1.1, and emulated SMCCC `PTP_KVM`).

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fabric_schema::arm64_state::{
    CORE_VMM_CANONICAL_TIMER_HZ, CORE_VMM_PL011_SPI, CORE_VMM_PL031_SPI, CORE_VMM_TIMER_MAX_FRAMES,
    CORE_VMM_TIMER_SPI_BASE, CORE_VMM_VMGENID_SPI, Pl011Snapshot, Pl031Snapshot,
    TimerMemFrameSnapshot, TimerMemSnapshot,
};

/// Callback type routing SPI level changes (`spi_num` 0..127 -> INTID 32..159) to KVM/HVF.
pub type SpiSink = Arc<dyn Fn(u32, bool) -> Result<(), String> + Send + Sync>;

/// VMM-side SPI line-level shadow bitmap compensating for HVF lacking an SPI getter.
pub struct GicSpiShadow {
    levels: Mutex<[u32; 4]>,
    sink: SpiSink,
}

impl GicSpiShadow {
    pub fn new(sink: SpiSink) -> Arc<Self> {
        Arc::new(Self {
            levels: Mutex::new([0u32; 4]),
            sink,
        })
    }

    pub fn set_spi_level(&self, spi_num: u32, high: bool) {
        if spi_num >= 128 {
            return;
        }
        let wi = (spi_num / 32) as usize;
        let bit = 1u32 << (spi_num % 32);
        if let Ok(mut lv) = self.levels.lock() {
            let was = (lv[wi] & bit) != 0;
            if high {
                lv[wi] |= bit;
            } else {
                lv[wi] &= !bit;
            }
            if was != high {
                let _ = (self.sink)(32 + spi_num, high);
            }
        }
    }

    pub fn pulse_spi(&self, spi_num: u32) {
        let _ = (self.sink)(32 + spi_num, true);
        let _ = (self.sink)(32 + spi_num, false);
    }

    pub fn snapshot(&self) -> Vec<u32> {
        self.levels
            .lock()
            .map(|lv| lv.to_vec())
            .unwrap_or_else(|_| vec![0; 4])
    }

    pub fn restore(&self, words: &[u32]) {
        if let Ok(mut lv) = self.levels.lock() {
            *lv = [0; 4];
            for (i, &w) in words.iter().take(4).enumerate() {
                lv[i] = w;
            }
        }
    }
}

/// ARM PrimeCell PL011 UART writing console output directly to `serial.log`.
pub struct Pl011Uart {
    cr: u32,
    imsc: u32,
    ris: u32,
    lcr_h: u32,
    ibrd: u32,
    fbrd: u32,
    ifls: u32,
    rx_fifo: VecDeque<u8>,
    log_file: Option<File>,
    spi: Arc<GicSpiShadow>,
}

const PL011_ID: [u8; 8] = [0x11, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1];

impl Pl011Uart {
    /// A UART whose output is written to `log_file`, if there is one.
    pub fn new(log_file: Option<File>, spi: Arc<GicSpiShadow>) -> Self {
        Self {
            cr: 0x0300,
            imsc: 0,
            ris: 0,
            lcr_h: 0,
            ibrd: 0,
            fbrd: 0,
            ifls: 0x12,
            rx_fifo: VecDeque::new(),
            log_file,
            spi,
        }
    }

    fn update_irq(&self) {
        self.spi
            .set_spi_level(CORE_VMM_PL011_SPI, (self.ris & self.imsc) != 0);
    }

    pub fn read(&mut self, off: u64) -> u32 {
        match off {
            0x000 => {
                let b = self.rx_fifo.pop_front().unwrap_or(0);
                if self.rx_fifo.is_empty() {
                    self.ris &= !(1 << 4);
                    self.update_irq();
                }
                u32::from(b)
            }
            0x004 => 0, // RSR
            0x018 => {
                // FR: TXFE (bit 7) always set, RXFE (bit 4) when rx empty.
                let mut fr = 1 << 7;
                if self.rx_fifo.is_empty() {
                    fr |= 1 << 4;
                }
                fr
            }
            0x024 => self.ibrd,
            0x028 => self.fbrd,
            0x02c => self.lcr_h,
            0x030 => self.cr,
            0x034 => self.ifls,
            0x038 => self.imsc,
            0x03c => self.ris,
            0x040 => self.ris & self.imsc,
            0xfe0..=0xffc => {
                let idx = ((off - 0xfe0) / 4) as usize;
                u32::from(PL011_ID.get(idx).copied().unwrap_or(0))
            }
            _ => 0,
        }
    }

    pub fn write(&mut self, off: u64, val: u32) {
        match off {
            0x000 => {
                let b = (val & 0xff) as u8;
                if let Some(ref mut f) = self.log_file {
                    let _ = f.write_all(&[b]);
                    if b == b'\n' {
                        let _ = f.flush();
                    }
                }
                self.ris |= 1 << 5; // TXRIS
                self.update_irq();
            }
            0x024 => self.ibrd = val,
            0x028 => self.fbrd = val,
            0x02c => self.lcr_h = val,
            0x030 => self.cr = val,
            0x034 => self.ifls = val,
            0x038 => {
                self.imsc = val;
                self.update_irq();
            }
            0x044 => {
                self.ris &= !val;
                self.update_irq();
            }
            _ => {}
        }
    }

    pub fn snapshot(&self) -> Pl011Snapshot {
        Pl011Snapshot {
            cr: self.cr,
            imsc: self.imsc,
            ris: self.ris,
            lcr_h: self.lcr_h,
            ibrd: self.ibrd,
            fbrd: self.fbrd,
            ifls: self.ifls,
            rx_fifo: self.rx_fifo.iter().copied().collect(),
        }
    }

    pub fn restore(&mut self, s: &Pl011Snapshot) {
        self.cr = s.cr;
        self.imsc = s.imsc;
        self.ris = s.ris;
        self.lcr_h = s.lcr_h;
        self.ibrd = s.ibrd;
        self.fbrd = s.fbrd;
        self.ifls = s.ifls;
        self.rx_fifo = s.rx_fifo.iter().copied().collect();
        self.update_irq();
    }
}

/// ARM PrimeCell PL031 Real-Time Clock (`0x0901_0000`, SPI 2).
pub struct Pl031Rtc {
    mr: u32,
    lr_offset_secs: i64,
    imsc: u32,
    ris: u32,
    spi: Arc<GicSpiShadow>,
}

const PL031_ID: [u8; 8] = [0x31, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1];

impl Pl031Rtc {
    pub fn new(spi: Arc<GicSpiShadow>) -> Self {
        Self {
            mr: 0,
            lr_offset_secs: 0,
            imsc: 0,
            ris: 0,
            spi,
        }
    }

    fn now_secs(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    pub fn read(&self, off: u64) -> u32 {
        match off {
            0x000 => (self.now_secs().saturating_add(self.lr_offset_secs)) as u32,
            0x004 => self.mr,
            0x008 => (self.now_secs().saturating_add(self.lr_offset_secs)) as u32,
            0x00c => 1,
            0x010 => self.imsc,
            0x014 => self.ris,
            0x018 => self.ris & self.imsc,
            0xfe0..=0xffc => {
                let idx = ((off - 0xfe0) / 4) as usize;
                u32::from(PL031_ID.get(idx).copied().unwrap_or(0))
            }
            _ => 0,
        }
    }

    pub fn write(&mut self, off: u64, val: u32) {
        match off {
            0x004 => self.mr = val,
            0x008 => {
                self.lr_offset_secs = i64::from(val) - self.now_secs();
            }
            0x010 => {
                self.imsc = val & 1;
                self.spi
                    .set_spi_level(CORE_VMM_PL031_SPI, (self.ris & self.imsc) != 0);
            }
            0x01c => {
                self.ris &= !(val & 1);
                self.spi
                    .set_spi_level(CORE_VMM_PL031_SPI, (self.ris & self.imsc) != 0);
            }
            _ => {}
        }
    }

    pub fn snapshot(&self) -> Pl031Snapshot {
        Pl031Snapshot {
            mr: self.mr,
            lr_offset_secs: self.lr_offset_secs,
            imsc: self.imsc,
            ris: self.ris,
        }
    }

    pub fn restore(&mut self, s: &Pl031Snapshot) {
        self.mr = s.mr;
        self.lr_offset_secs = s.lr_offset_secs;
        self.imsc = s.imsc;
        self.ris = s.ris;
        self.spi
            .set_spi_level(CORE_VMM_PL031_SPI, (self.ris & self.imsc) != 0);
    }
}

/// `microsoft,vmgenid` 128-bit generation UUID device (`0x0902_0000`, SPI 3, Linux >= 6.10).
pub struct VmGenIdDevice {
    uuid: [u8; 16],
    spi: Arc<GicSpiShadow>,
}

impl VmGenIdDevice {
    pub fn new(uuid: [u8; 16], spi: Arc<GicSpiShadow>) -> Self {
        Self { uuid, spi }
    }

    pub fn read(&self, off: u64, out: &mut [u8]) {
        for (i, b) in out.iter_mut().enumerate() {
            let idx = (off as usize).saturating_add(i);
            *b = self.uuid.get(idx).copied().unwrap_or(0);
        }
    }

    pub fn rotate_and_notify(&mut self, new_uuid: [u8; 16]) {
        self.uuid = new_uuid;
        self.spi.pulse_spi(CORE_VMM_VMGENID_SPI);
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.uuid.to_vec()
    }

    pub fn restore(&mut self, bytes: &[u8]) {
        if bytes.len() == 16 {
            self.uuid.copy_from_slice(bytes);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct TimerFrame {
    cntp_cval: u64,
    cntp_ctl: u32,
}

/// Canonical `24 MHz` `arm,armv7-timer-mem` MMIO timer bank (`<= 8` frames).
pub struct ArmV7TimerMem {
    freq_hz: u64,
    base_instant: Instant,
    base_ticks: u64,
    frames: Vec<TimerFrame>,
    spi: Arc<GicSpiShadow>,
}

impl ArmV7TimerMem {
    pub fn new(frame_count: usize, spi: Arc<GicSpiShadow>) -> Self {
        let n = frame_count.clamp(1, CORE_VMM_TIMER_MAX_FRAMES);
        Self {
            freq_hz: CORE_VMM_CANONICAL_TIMER_HZ,
            base_instant: Instant::now(),
            base_ticks: 0,
            frames: vec![TimerFrame::default(); n],
            spi,
        }
    }

    pub fn counter_value(&self) -> u64 {
        let ns = self.base_instant.elapsed().as_nanos();
        let delta = (ns.saturating_mul(u128::from(self.freq_hz))) / 1_000_000_000u128;
        self.base_ticks.saturating_add(delta as u64)
    }

    pub fn read_ctl(&self, off: u64) -> u32 {
        match off {
            0x000 => self.freq_hz as u32, // CNTFRQ copy
            0x004 => (1u32 << self.frames.len()) - 1, // CNTNSAR
            0x008 => {
                // CNTTIDR: 4 bits per frame (bit 0 = frame implemented & accessible).
                let mut v = 0u32;
                for i in 0..self.frames.len() {
                    v |= 0x1u32 << (i * 4);
                }
                v
            }
            0x040..=0x05c => 0x3f, // CNTACR0..7: allow full R/W access to physical timer & counter.
            _ => 0,
        }
    }

    pub fn write_ctl(&mut self, _off: u64, _val: u32) {}

    pub fn read_frame(&self, frame_idx: usize, off: u64) -> u32 {
        let Some(f) = self.frames.get(frame_idx) else {
            return 0;
        };
        let pct = self.counter_value();
        match off {
            0x000 => pct as u32,
            0x004 => (pct >> 32) as u32,
            0x010 => self.freq_hz as u32,
            0x020 => f.cntp_cval as u32,
            0x024 => (f.cntp_cval >> 32) as u32,
            0x028 => f.cntp_cval.wrapping_sub(pct) as i32 as u32,
            0x02c => {
                let mut ctl = f.cntp_ctl & 0x3;
                if (ctl & 1) != 0 && pct >= f.cntp_cval {
                    ctl |= 1 << 2; // ISTATUS
                }
                ctl
            }
            _ => 0,
        }
    }

    pub fn read_frame_u64(&self, frame_idx: usize, off: u64) -> u64 {
        let Some(f) = self.frames.get(frame_idx) else {
            return 0;
        };
        match off {
            0x000 => self.counter_value(),
            0x020 => f.cntp_cval,
            _ => u64::from(self.read_frame(frame_idx, off)),
        }
    }

    pub fn write_frame(&mut self, frame_idx: usize, off: u64, val: u64, len: usize) {
        let pct = self.counter_value();
        let Some(f) = self.frames.get_mut(frame_idx) else {
            return;
        };
        match (off, len) {
            (0x020, 8) => f.cntp_cval = val,
            (0x020, _) => f.cntp_cval = (f.cntp_cval & 0xffff_ffff_0000_0000) | (val & 0xffff_ffff),
            (0x024, _) => f.cntp_cval = (f.cntp_cval & 0x0000_0000_ffff_ffff) | ((val & 0xffff_ffff) << 32),
            (0x028, _) => {
                let tval = val as i32 as i64;
                f.cntp_cval = pct.wrapping_add_signed(tval);
            }
            (0x02c, _) => f.cntp_ctl = (val as u32) & 0x3,
            _ => {}
        }
        self.tick();
    }

    /// Evaluate timer frame deadlines and update SPI levels (`36+i`).
    pub fn tick(&self) {
        let pct = self.counter_value();
        for (i, f) in self.frames.iter().enumerate() {
            let enabled = (f.cntp_ctl & 1) != 0;
            let masked = (f.cntp_ctl & 2) != 0;
            let fired = enabled && !masked && pct >= f.cntp_cval;
            self.spi.set_spi_level(CORE_VMM_TIMER_SPI_BASE + i as u32, fired);
        }
    }

    pub fn snapshot(&self) -> TimerMemSnapshot {
        TimerMemSnapshot {
            freq_hz: self.freq_hz,
            counter_value: self.counter_value(),
            frames: self
                .frames
                .iter()
                .map(|f| TimerMemFrameSnapshot {
                    cntp_cval: f.cntp_cval,
                    cntp_ctl: f.cntp_ctl,
                })
                .collect(),
        }
    }

    pub fn restore(&mut self, s: &TimerMemSnapshot) {
        self.freq_hz = if s.freq_hz == 0 {
            CORE_VMM_CANONICAL_TIMER_HZ
        } else {
            s.freq_hz
        };
        self.base_ticks = s.counter_value;
        self.base_instant = Instant::now();
        for (i, fs) in s.frames.iter().enumerate() {
            if let Some(f) = self.frames.get_mut(i) {
                f.cntp_cval = fs.cntp_cval;
                f.cntp_ctl = fs.cntp_ctl;
            }
        }
        self.tick();
    }
}

/// The four registers in which a hypervisor of KVM's kind says who it is (`ARM_SMCCC_VENDOR_HYP_UID_KVM_REG_*` of Linux).
const KVM_UID: [u32; 4] = [0xb66f_b428, 0xe911_c52e, 0x564b_caa9, 0x743a_004d];

/// `ARM_SMCCC_KVM_FUNC_FEATURES` and `ARM_SMCCC_KVM_FUNC_PTP` of Linux, as a bitmap.
const KVM_SERVICES: u32 = 1 << 0 | 1 << 1;

const KVM_PTP_VIRT_COUNTER: u64 = 0;

const NOT_SUPPORTED: PsciOutcome = PsciOutcome::Return(u64::MAX);

/// Outcome of an emulated PSCI 1.1 / SMCCC / `PTP_KVM` `HVC` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsciOutcome {
    /// `x0`. The guest keeps the other registers.
    Return(u64),
    /// `w0` to `w3`.
    Return4([u32; 4]),
    CpuOn {
        target_mpidr: u64,
        entry_gpa: u64,
        context_id: u64,
    },
    CpuOff,
    SystemOff,
    SystemReset,
}

/// The counter of a guest and the wall clock of its host at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSample {
    /// `CNTVCT_EL0` as the guest reads it.
    pub counter: u64,
    /// Since the Unix epoch.
    pub wall_ns: u64,
}

/// Emulate PSCI 1.1, SMCCC 1.1 and the services of KVM by which Linux sets its clock (`PTP_KVM`). `clock` reads the counter of the calling guest and the wall clock at one moment.
pub fn handle_psci_or_smccc(
    fid: u32,
    x1: u64,
    x2: u64,
    x3: u64,
    clock: impl FnOnce() -> Result<ClockSample, String>,
) -> PsciOutcome {
    match fid {
        // SMCCC_VERSION (1.1)
        0x8000_0000 => PsciOutcome::Return(0x0001_0001),
        // SMCCC_ARCH_FEATURES
        0x8000_0001 => match x1 as u32 {
            0x8000_0000 | 0x8000_0001 => PsciOutcome::Return(0),
            _ => NOT_SUPPORTED,
        },
        // PSCI_VERSION (1.1)
        0x8400_0000 => PsciOutcome::Return(0x0001_0001),
        // PSCI_CPU_SUSPEND (32/64)
        0x8400_0001 | 0xc400_0001 => PsciOutcome::Return(0),
        // PSCI_CPU_OFF
        0x8400_0002 => PsciOutcome::CpuOff,
        // PSCI_CPU_ON (32/64)
        0x8400_0003 | 0xc400_0003 => PsciOutcome::CpuOn {
            target_mpidr: x1,
            entry_gpa: x2,
            context_id: x3,
        },
        // PSCI_AFFINITY_INFO
        0x8400_0004 | 0xc400_0004 => PsciOutcome::Return(0), // ON
        // PSCI_MIGRATE_INFO_TYPE (2 = MP / not required)
        0x8400_0006 => PsciOutcome::Return(2),
        // PSCI_SYSTEM_OFF
        0x8400_0008 => PsciOutcome::SystemOff,
        // PSCI_SYSTEM_RESET
        0x8400_0009 => PsciOutcome::SystemReset,
        // PSCI_FEATURES. Linux looks for SMCCC 1.1, and with it for every service below, only if this names SMCCC_VERSION.
        0x8400_000a => match x1 as u32 {
            0x8000_0000 | 0x8400_0000 | 0x8400_0001 | 0xc400_0001 | 0x8400_0002 | 0x8400_0003 | 0xc400_0003
            | 0x8400_0004 | 0xc400_0004 | 0x8400_0006 | 0x8400_0008 | 0x8400_0009 | 0x8400_000a => {
                PsciOutcome::Return(0)
            }
            _ => NOT_SUPPORTED,
        },
        // VENDOR_HYP_CALL_UID
        0x8600_ff01 => PsciOutcome::Return4(KVM_UID),
        // VENDOR_HYP_KVM_FEATURES
        0x8600_0000 => PsciOutcome::Return4([KVM_SERVICES, 0, 0, 0]),
        // VENDOR_HYP_KVM_PTP. A guest at EL1 has its timers on the virtual counter and never asks for the physical one.
        0x8600_0001 if x1 == KVM_PTP_VIRT_COUNTER => match clock() {
            Ok(ClockSample { counter, wall_ns }) => PsciOutcome::Return4([
                (wall_ns >> 32) as u32,
                wall_ns as u32,
                (counter >> 32) as u32,
                counter as u32,
            ]),
            Err(_) => NOT_SUPPORTED,
        },
        _ => NOT_SUPPORTED,
    }
}

#[cfg(test)]
mod smccc_tests {
    use super::*;

    fn call(fid: u32, x1: u64) -> PsciOutcome {
        let clock = || Ok(ClockSample { counter: 0x0123_4567_89ab_cdef, wall_ns: 0x18a5_0000_dead_beef });
        handle_psci_or_smccc(fid, x1, 0, 0, clock)
    }

    /// The calls that Linux makes from `psci_init_smccc` to `kvm_arch_ptp_get_crosststamp`, in their order.
    #[test]
    fn linux_finds_the_clock_of_the_host() {
        const PSCI_FEATURES: u32 = 0x8400_000a;
        const SMCCC_VERSION: u32 = 0x8000_0000;
        assert_eq!(call(PSCI_FEATURES, u64::from(SMCCC_VERSION)), PsciOutcome::Return(0));
        assert_eq!(call(SMCCC_VERSION, 0), PsciOutcome::Return(0x1_0001));
        let uid = PsciOutcome::Return4([0xb66f_b428, 0xe911_c52e, 0x564b_caa9, 0x743a_004d]);
        assert_eq!(call(0x8600_ff01, 0), uid);
        let PsciOutcome::Return4([services, 0, 0, 0]) = call(0x8600_0000, 0) else {
            panic!("the services take four registers");
        };
        assert_eq!(services & (1 << 1), 1 << 1, "the clock is one of the services");
        assert_eq!(call(0x8600_0001, 0), PsciOutcome::Return4([0x18a5_0000, 0xdead_beef, 0x0123_4567, 0x89ab_cdef]));
    }

    #[test]
    fn a_call_that_is_not_answered_fails_in_its_first_register() {
        for (fid, x1) in [(0x8600_0001, 1), (0x8600_0002, 0), (0x8000_0001, 0x8000_8000), (0x8400_000a, 0x8400_0099)] {
            assert_eq!(call(fid, x1), PsciOutcome::Return(u64::MAX), "{fid:#x}");
        }
        let unread = handle_psci_or_smccc(0x8600_0001, 0, 0, 0, || Err("no clock".into()));
        assert_eq!(unread, PsciOutcome::Return(u64::MAX));
    }
}
