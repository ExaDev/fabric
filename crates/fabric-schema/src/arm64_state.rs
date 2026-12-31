//! Portable Tier A ARM64 virtual motherboard state, CPU feature baseline masking,
//! cache-geometry validation, and cross-OS snapshot wire types (`core.vmm`).

use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use crate::cpu_abi::{Arm64GuestCpu, Arm64HostCpu, validate_cpu_abi};

/// Canonical guest RAM physical base address shared across `kvm` and `hvf` backends.
pub const CORE_VMM_RAM_BASE_GPA: u64 = 0x4000_0000;

/// Canonical GICv3 Distributor physical base address (`64 KiB` frame).
pub const CORE_VMM_GICD_BASE: u64 = 0x0800_0000;

/// Canonical GICv3 Redistributor base address (`128 KiB` per vCPU).
pub const CORE_VMM_GICR_BASE: u64 = 0x080A_0000;

/// Size of the frames of one Redistributor.
pub const CORE_VMM_GICR_STRIDE: u64 = 0x2_0000;

/// The most vCPUs whose Redistributors fit before the PL011 UART.
pub const CORE_VMM_MAX_VCPUS: u32 = ((CORE_VMM_PL011_BASE - CORE_VMM_GICR_BASE) / CORE_VMM_GICR_STRIDE) as u32;

/// Canonical PL011 UART MMIO base (SPI 1 -> INTID 33).
pub const CORE_VMM_PL011_BASE: u64 = 0x0900_0000;
pub const CORE_VMM_PL011_SPI: u32 = 1;

/// Canonical PL031 RTC MMIO base (SPI 2 -> INTID 34).
pub const CORE_VMM_PL031_BASE: u64 = 0x0901_0000;
pub const CORE_VMM_PL031_SPI: u32 = 2;

/// The distance between two devices. It is a multiple of the page of each host, so what is not a device but memory may have this length.
pub const CORE_VMM_DEVICE_STRIDE: usize = 0x0001_0000;

/// Where the guest reads its `microsoft,vmgenid`, in memory (SPI 3 -> INTID 35, Linux >= 6.10).
pub const CORE_VMM_VMGENID_BASE: u64 = 0x0902_0000;
pub const CORE_VMM_VMGENID_SPI: u32 = 3;

/// Canonical `arm,armv7-timer-mem` `CNTCTLBase` and per-frame bases (24 MHz).
pub const CORE_VMM_TIMER_CTL_BASE: u64 = 0x0903_0000;
pub const CORE_VMM_TIMER_FRAME_BASE: u64 = 0x0904_0000;
pub const CORE_VMM_TIMER_FRAME_STRIDE: u64 = 0x0001_0000;
pub const CORE_VMM_TIMER_MAX_FRAMES: usize = 8;
pub const CORE_VMM_TIMER_SPI_BASE: u32 = 4;
pub const CORE_VMM_CANONICAL_TIMER_HZ: u64 = 24_000_000;

/// Canonical VirtIO MMIO v2 slot window (slots of `4 KiB`, whose SPIs follow `CORE_VMM_VIRTIO_SPI_BASE`).
pub const CORE_VMM_VIRTIO_MMIO_BASE: u64 = 0x0A00_0000;
pub const CORE_VMM_VIRTIO_MMIO_SIZE: u64 = 0x1000;
pub const CORE_VMM_VIRTIO_MMIO_SLOTS: usize = 10;
pub const CORE_VMM_VIRTIO_SPI_BASE: u32 = 16;

/// Canonical sparse `virtio-mem` secondary hotplug RAM window (`16 GiB`, `128 MiB`-aligned).
pub const CORE_VMM_VIRTIO_MEM_BASE_GPA: u64 = 0x4_0000_0000;
/// `virtio-mem` logical block size (`2 MiB`).
pub const CORE_VMM_VIRTIO_MEM_BLOCK_BYTES: u64 = 2 * 1024 * 1024;
/// Linux ARM64 memory hotplug section alignment (`128 MiB`).
pub const CORE_VMM_VIRTIO_MEM_SECTION_BYTES: u64 = 128 * 1024 * 1024;
/// High bit marking a dirty-RAM / pre-copy `page_index` as belonging to the sparse `virtio-mem`
/// hotplug region (`CORE_VMM_VIRTIO_MEM_BASE_GPA + (idx & !bit) * 4096`).
pub const CORE_VMM_HOTPLUG_PAGE_BIT: u64 = 1u64 << 63;

/// Canonical snapshot magic & version for `core.vmm` cross-OS wire format.
pub const CORE_VMM_SNAPSHOT_MAGIC: [u8; 8] = *b"FBRCVMM1";

/// Encode a linear ARM64 vCPU index into canonical KVM `reset_mpidr` affinity bits (`Aff2:Aff1:Aff0`, 16 vCPUs per `Aff0` cluster).
pub const fn arm64_vcpu_mpidr_aff(vcpu_index: u32) -> u64 {
    (((vcpu_index >> 12) & 0xff) as u64) << 16
        | (((vcpu_index >> 4) & 0xff) as u64) << 8
        | ((vcpu_index & 0xf) as u64)
}

/// Decode canonical KVM `reset_mpidr` affinity bits (`Aff2:Aff1:Aff0`) back to a linear ARM64 vCPU index.
pub const fn arm64_mpidr_to_vcpu_index(mpidr: u64) -> usize {
    ((((mpidr >> 16) & 0xff) << 12) | (((mpidr >> 8) & 0xff) << 4) | (mpidr & 0xf)) as usize
}

/// Read-only ARM64 cache geometry decoded from `CTR_EL0` and `DCZID_EL0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct Arm64CacheGeometry {
    #[n(0)]
    pub icache_line_bytes: u32,
    #[n(1)]
    pub dcache_line_bytes: u32,
    #[n(2)]
    pub dczva_block_bytes: u32,
    #[n(3)]
    pub dczva_prohibited: bool,
}

impl Arm64CacheGeometry {
    /// Decode cache line sizes and `DC ZVA` block geometry from `CTR_EL0` and `DCZID_EL0`.
    pub const fn from_ctr_and_dczid(ctr_el0: u64, dczid_el0: u64) -> Self {
        let imin = (ctr_el0 & 0xf) as u32;
        let dmin = ((ctr_el0 >> 16) & 0xf) as u32;
        let bs = (dczid_el0 & 0xf) as u32;
        let dzp = ((dczid_el0 >> 4) & 1) != 0;
        Self {
            icache_line_bytes: 4u32 << imin,
            dcache_line_bytes: 4u32 << dmin,
            dczva_block_bytes: 4u32 << bs,
            dczva_prohibited: dzp,
        }
    }
}

/// Host capability profile used to gate cross-OS `core.vmm` ARM64 migration pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CoreVmmHostProfile {
    #[n(0)]
    pub os: String,
    #[n(1)]
    pub arch: String,
    #[n(2)]
    pub host_page_size: u64,
    #[n(3)]
    pub ipa_granule_bytes: u64,
    #[n(4)]
    pub cntfrq_hz: u64,
    #[n(5)]
    pub cache_geometry: Arm64CacheGeometry,
    #[n(6)]
    pub host_dax_enabled: bool,
    #[n(7)]
    pub supported: bool,
    #[n(8)]
    pub id_aa64: Arm64FeatureBaseline,
    /// Absent from a host that does not tell it, which takes no guest from elsewhere.
    #[n(9)]
    pub host_cpu: Option<Arm64HostCpu>,
    /// What the running guest that this profile belongs to was given at its boot, on this host or on another before it. Absent from the profile of a host alone.
    #[n(10)]
    pub guest_cpu: Option<Arm64GuestCpu>,
}

/// Which clock a guest reads for the time, which decides whether the counter frequency of the host matters to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuestTimerSource {
    /// The guest reads `CNTVCT_EL0` and `CNTFRQ_EL0`: every guest whose kernel has not negotiated otherwise, and every non-Linux Level 0 guest.
    ArchitecturalCounter,
    /// The guest kernel has moved its clockevent, `clocksource`, `sched_clock` and delay loop off `CNTVCT_EL0` onto the MMIO or paravirtual timer, disabled the arch-timer `vDSO` and cleared `CNTKCTL_EL1.EL0VCTEN` so that EL0 reads of the counter trap and are scaled. The guest no longer sees the counter frequency of the host.
    ParavirtualTimer,
}

impl CoreVmmHostProfile {
    /// Whether the guest of `source` runs correctly on the processors of this host. What either side does not tell counts against it.
    pub fn admits_guest_of(&self, source: &Self) -> Result<(), String> {
        let guest = source.guest_cpu.as_ref().ok_or("the source does not tell what the guest was given of a processor")?;
        let host = self.host_cpu.as_ref().ok_or("the destination does not tell what its processors have")?;
        validate_cpu_abi(guest, host)
    }
}

/// Validate whether the guest of `src` moves soundly to `dst` under `core.vmm`, live or as a snapshot. `src` is the profile of the running guest and `dst` that of the destination.
///
/// The pair is refused unless both hosts support `core.vmm` on `aarch64`, have the same cache geometry and a host page of at most `16 KiB`, and
/// - two Linux hosts have the same host page size,
/// - a `macOS` host (`16 KiB` pages, Hypervisor.framework) is paired only with a Linux host of `4 KiB` pages, never with a `16 KiB` or `64 KiB` one,
/// - hosts of different page sizes have DAX off,
/// - the counter frequency (`CNTFRQ_EL0`) is the same, unless `timer` says the guest does not read it, and
/// - the processors of `dst` stand for what the guest was given at its boot ([`CoreVmmHostProfile::admits_guest_of`]).
pub fn validate_core_vmm_migration_pair(
    src: &CoreVmmHostProfile,
    dst: &CoreVmmHostProfile,
    timer: GuestTimerSource,
) -> Result<(), String> {
    if !src.supported || !dst.supported {
        return Err(format!(
            "core.vmm unsupported on pair (src={}, dst={})",
            src.supported, dst.supported
        ));
    }
    if src.arch != "aarch64" || dst.arch != "aarch64" {
        return Err(format!(
            "core.vmm requires aarch64 on both hosts (got src={}, dst={})",
            src.arch, dst.arch
        ));
    }
    for host in [src, dst] {
        if host.os != "linux" && host.os != "macos" {
            return Err(format!("core.vmm has no backend for host os '{}'", host.os));
        }
    }
    if src.host_page_size > 16_384 || dst.host_page_size > 16_384 {
        return Err(format!(
            "core.vmm requires host_page_size <= 16 KiB (got src={}, dst={})",
            src.host_page_size, dst.host_page_size
        ));
    }
    match (src.os.as_str(), dst.os.as_str()) {
        ("linux", "linux") if src.host_page_size != dst.host_page_size => {
            return Err(format!(
                "Linux-to-Linux core.vmm migration requires equal host_page_size (got src={}, dst={})",
                src.host_page_size, dst.host_page_size
            ));
        }
        ("macos", "linux" | "macos") | ("linux", "macos") => {
            for linux in [src, dst].into_iter().filter(|h| h.os == "linux") {
                if linux.host_page_size != 4096 {
                    return Err(format!(
                        "core.vmm excludes a Linux KVM host with {} KiB pages from a pair with macOS HVF",
                        linux.host_page_size / 1024
                    ));
                }
            }
        }
        _ => {}
    }
    if src.host_page_size != dst.host_page_size && (src.host_dax_enabled || dst.host_dax_enabled) {
        return Err(
            "cross-page-size core.vmm migration requires host DAX off on both hosts".to_string(),
        );
    }
    if src.cache_geometry != dst.cache_geometry {
        return Err(format!(
            "ARM64 cache geometry mismatch: src={:?} dst={:?}",
            src.cache_geometry, dst.cache_geometry
        ));
    }
    if timer == GuestTimerSource::ArchitecturalCounter && src.cntfrq_hz != dst.cntfrq_hz {
        return Err(format!(
            "a guest that reads CNTFRQ_EL0 requires matching counter frequencies (src={} Hz, dst={} Hz)",
            src.cntfrq_hz, dst.cntfrq_hz
        ));
    }
    dst.admits_guest_of(src)
}

/// Common ARMv8.2-A safe feature register baseline masked identically on KVM and HVF.
///
/// Clears optional extensions that diverge across Apple Silicon and server ARM64 cores
/// (SVE, SME, BTI, MTE, SSBS, PAC) using nibble-wise minimum semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct Arm64FeatureBaseline {
    #[n(0)]
    pub id_aa64pfr0_el1: u64,
    #[n(1)]
    pub id_aa64pfr1_el1: u64,
    #[n(2)]
    pub id_aa64isar0_el1: u64,
    #[n(3)]
    pub id_aa64isar1_el1: u64,
    #[n(4)]
    pub id_aa64mmfr0_el1: u64,
    #[n(5)]
    pub id_aa64mmfr1_el1: u64,
    #[n(6)]
    pub id_aa64mmfr2_el1: u64,
    #[n(7)]
    pub id_aa64dfr0_el1: u64,
}

impl Arm64FeatureBaseline {
    /// Mask a raw host register set into a safe portable ARMv8.2-A subset.
    pub fn sanitize_host(raw: Self) -> Self {
        // Clear SVE [35:32]; ensure GIC [27:24] >= 1 because macOS HVF reports 0 in hardware
        // ID_AA64PFR0_EL1 even though `hv_gic_create` provides GICv3 system registers.
        let mut pfr0 = raw.id_aa64pfr0_el1 & !(0xfu64 << 32);
        if ((pfr0 >> 24) & 0xf) == 0 {
            pfr0 |= 1u64 << 24;
        }
        Self {
            id_aa64pfr0_el1: pfr0,
            // Clear BTI [3:0], SSBS [7:4], MTE [11:8], SME [27:24], and all higher v8.5+ PFR1 fields.
            id_aa64pfr1_el1: 0,
            // Clear TS [55:52], FHM [51:48], RNDR [63:60]; keep AES/SHA1/SHA2/CRC32/Atomic/RDM/SHA3/SM3/SM4/DP.
            id_aa64isar0_el1: raw.id_aa64isar0_el1
                & !((0xfu64 << 60) | (0xfu64 << 52) | (0xfu64 << 48)),
            // Clear APA [7:4], API [11:8], GPA [27:24], GPI [31:28], APA3 [15:12] (PAC differences across silicon).
            id_aa64isar1_el1: raw.id_aa64isar1_el1
                & !((0xffu64 << 4) | (0xfu64 << 12) | (0xffu64 << 24)),
            // Keep host PA range & granule flags conservative; mask diverging ARMv8.5+/v9 optional
            // nibbles (`TWED`, `HCX`, `AFP`, `ECBHB` in MMFR1; `EVT`, `E0PD` in MMFR2) so VMs
            // migrating between ARMv9 Linux and Apple Silicon keep identical CPU hotplug caps.
            id_aa64mmfr0_el1: raw.id_aa64mmfr0_el1,
            id_aa64mmfr1_el1: raw.id_aa64mmfr1_el1
                & !((0xfu64 << 36) | (0xfu64 << 40) | (0xfu64 << 44) | (0xfu64 << 60)),
            id_aa64mmfr2_el1: raw.id_aa64mmfr2_el1 & !((0xfu64 << 48) | (0xfu64 << 60)),
            // Clear PMUVer [11:8] (avoids host PMU trap mismatches) and TraceVer [7:4].
            id_aa64dfr0_el1: raw.id_aa64dfr0_el1 & !((0xfu64 << 4) | (0xfu64 << 8)),
        }
    }

    /// Compute nibble-wise minimum across two sanitized baselines (for cross-OS pools).
    pub fn intersect(a: Self, b: Self) -> Self {
        let mut pfr0 = nibble_min_with_unimp_f(
            a.id_aa64pfr0_el1,
            b.id_aa64pfr0_el1,
            (1 << 4) | (1 << 5), // FP [19:16], AdvSIMD [23:20]: 0xf means unimplemented.
        );
        if (((a.id_aa64pfr0_el1 >> 24) & 0xf) >= 1 || ((b.id_aa64pfr0_el1 >> 24) & 0xf) >= 1)
            && ((pfr0 >> 24) & 0xf) == 0
        {
            pfr0 |= 1u64 << 24;
        }
        Self {
            id_aa64pfr0_el1: pfr0,
            id_aa64pfr1_el1: nibble_min(a.id_aa64pfr1_el1, b.id_aa64pfr1_el1),
            id_aa64isar0_el1: nibble_min(a.id_aa64isar0_el1, b.id_aa64isar0_el1),
            id_aa64isar1_el1: nibble_min(a.id_aa64isar1_el1, b.id_aa64isar1_el1),
            id_aa64mmfr0_el1: nibble_min_with_unimp_f(
                a.id_aa64mmfr0_el1,
                b.id_aa64mmfr0_el1,
                (1 << 6) | (1 << 7), // TGran64 [27:24], TGran4 [31:28]: 0xf means unsupported.
            ),
            id_aa64mmfr1_el1: nibble_min(a.id_aa64mmfr1_el1, b.id_aa64mmfr1_el1),
            id_aa64mmfr2_el1: nibble_min(a.id_aa64mmfr2_el1, b.id_aa64mmfr2_el1),
            id_aa64dfr0_el1: nibble_min(a.id_aa64dfr0_el1, b.id_aa64dfr0_el1),
        }
    }
}

const fn nibble_min(a: u64, b: u64) -> u64 {
    nibble_min_with_unimp_f(a, b, 0)
}

const fn nibble_min_with_unimp_f(a: u64, b: u64, f_means_unimp_mask: u16) -> u64 {
    let mut out = 0u64;
    let mut i = 0u32;
    while i < 16 {
        let shift = i * 4;
        let na = (a >> shift) & 0xf;
        let nb = (b >> shift) & 0xf;
        let m = if ((f_means_unimp_mask >> i) & 1) != 0 && (na == 0xf || nb == 0xf) {
            0xf
        } else if na < nb {
            na
        } else {
            nb
        };
        out |= m << shift;
        i += 1;
    }
    out
}

/// Complete portable ARM64 vCPU architectural state transferred across KVM and HVF.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct Arm64VcpuState {
    #[n(0)]
    pub vcpu_index: u32,
    #[n(1)]
    pub powered_on: bool,
    #[n(2)]
    pub x: Vec<u64>,
    #[n(3)]
    pub sp_el0: u64,
    #[n(4)]
    pub sp_el1: u64,
    #[n(5)]
    pub pc: u64,
    #[n(6)]
    pub pstate: u64,
    #[n(7)]
    pub elr_el1: u64,
    #[n(8)]
    pub spsr_el1: u64,
    /// 32 NEON/FP 128-bit registers flattened as 512 little-endian bytes.
    #[cbor(n(9), with = "minicbor::bytes")]
    pub v_regs: Vec<u8>,
    #[n(10)]
    pub fpcr: u64,
    #[n(11)]
    pub fpsr: u64,
    #[n(12)]
    pub sctlr_el1: u64,
    #[n(13)]
    pub actlr_el1: u64,
    #[n(14)]
    pub cpacr_el1: u64,
    #[n(15)]
    pub ttbr0_el1: u64,
    #[n(16)]
    pub ttbr1_el1: u64,
    #[n(17)]
    pub tcr_el1: u64,
    #[n(18)]
    pub esr_el1: u64,
    #[n(19)]
    pub far_el1: u64,
    #[n(20)]
    pub par_el1: u64,
    #[n(21)]
    pub mair_el1: u64,
    #[n(22)]
    pub amair_el1: u64,
    #[n(23)]
    pub vbar_el1: u64,
    #[n(24)]
    pub contextidr_el1: u64,
    #[n(25)]
    pub tpidr_el0: u64,
    #[n(26)]
    pub tpidrro_el0: u64,
    #[n(27)]
    pub tpidr_el1: u64,
    #[n(28)]
    pub cntkctl_el1: u64,
    #[n(29)]
    pub csselr_el1: u64,
    #[n(30)]
    pub mdscr_el1: u64,
    #[n(31)]
    pub afsr0_el1: u64,
    #[n(32)]
    pub afsr1_el1: u64,
    #[n(33)]
    pub mpidr_el1: u64,
    #[n(34)]
    pub midr_el1: u64,
    #[n(35)]
    pub cntv_ctl_el0: u64,
    #[n(36)]
    pub cntv_cval_el0: u64,
    /// The counter that `cntv_cval_el0` is compared with, read when the vCPU was saved. A VM is not restored without it.
    #[n(37)]
    pub cntvct_el0: Option<u64>,
}

/// Per-vCPU GICv3 Redistributor register snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GicV3RedistSnapshot {
    #[n(0)]
    pub vcpu_index: u32,
    #[n(1)]
    pub ctlr: u64,
    #[n(2)]
    pub waker: u64,
    #[n(3)]
    pub igroupr0: u32,
    #[n(4)]
    pub isenabler0: u32,
    #[n(5)]
    pub ispendr0: u32,
    #[n(6)]
    pub isactiver0: u32,
    #[n(7)]
    pub ipriorityr: Vec<u32>,
    #[n(8)]
    pub icfgr0: u32,
    #[n(9)]
    pub icfgr1: u32,
}

/// Per-vCPU GICv3 ICC system register snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GicV3IccSnapshot {
    #[n(0)]
    pub vcpu_index: u32,
    #[n(1)]
    pub pmr_el1: u64,
    #[n(2)]
    pub bpr0_el1: u64,
    #[n(3)]
    pub bpr1_el1: u64,
    #[n(4)]
    pub ap0r0_el1: u64,
    #[n(5)]
    pub ap1r0_el1: u64,
    #[n(6)]
    pub ctlr_el1: u64,
    #[n(7)]
    pub sre_el1: u64,
    #[n(8)]
    pub igrpen0_el1: u64,
    #[n(9)]
    pub igrpen1_el1: u64,
}

/// Portable GICv3 state including VMM-side SPI line-level shadow bitmap (SPIs 32..159).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GicV3Snapshot {
    #[n(0)]
    pub gicd_ctlr: u32,
    #[n(1)]
    pub gicd_igroupr: Vec<u32>,
    #[n(2)]
    pub gicd_isenabler: Vec<u32>,
    #[n(3)]
    pub gicd_ispendr: Vec<u32>,
    #[n(4)]
    pub gicd_isactiver: Vec<u32>,
    #[n(5)]
    pub gicd_ipriorityr: Vec<u32>,
    #[n(6)]
    pub gicd_icfgr: Vec<u32>,
    #[n(7)]
    pub gicd_irouter: Vec<u64>,
    /// VMM-side shadow of asserted SPI line levels (`hv_gic` exposes only `hv_gic_set_spi`).
    #[n(8)]
    pub spi_line_levels: Vec<u32>,
    #[n(9)]
    pub redistributors: Vec<GicV3RedistSnapshot>,
    #[n(10)]
    pub icc: Vec<GicV3IccSnapshot>,
}

/// VirtIO MMIO v2 split-virtqueue state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct VirtioQueueSnapshot {
    #[n(0)]
    pub size: u32,
    #[n(1)]
    pub ready: bool,
    #[n(2)]
    pub desc_table: u64,
    #[n(3)]
    pub avail_ring: u64,
    #[n(4)]
    pub used_ring: u64,
    #[n(5)]
    pub next_avail: u16,
    #[n(6)]
    pub next_used: u16,
}

/// VirtIO MMIO v2 device transport + queue state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct VirtioMmioDeviceSnapshot {
    #[n(0)]
    pub slot_index: u32,
    #[n(1)]
    pub device_id: u32,
    #[n(2)]
    pub device_features_sel: u32,
    #[n(3)]
    pub driver_features: u64,
    #[n(4)]
    pub driver_features_sel: u32,
    #[n(5)]
    pub queue_sel: u32,
    #[n(6)]
    pub interrupt_status: u32,
    #[n(7)]
    pub status: u32,
    #[n(8)]
    pub config_generation: u32,
    #[n(9)]
    pub queues: Vec<VirtioQueueSnapshot>,
    /// What the guest has open, if this is a `virtio-fs`. A snapshot of an earlier version has none.
    #[n(10)]
    pub files: Option<VirtioFsSnapshot>,
}

/// What a guest goes on using of a `virtio-fs` after a restore. The files themselves come with the workspace, except those that have no name there any more.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct VirtioFsSnapshot {
    /// The number of the next handle. The guest may still release one that is not in `handles`, such as that of a directory.
    #[n(0)]
    pub next_handle: u64,
    #[n(1)]
    pub handles: Vec<VirtioFsHandle>,
    /// The directories whose numbers do not follow from their paths, because they were renamed or something else had the number.
    #[n(2)]
    pub nodes: Vec<VirtioFsNode>,
    /// The open files that were deleted or replaced.
    #[n(3)]
    pub nameless: Vec<VirtioFsNamelessFile>,
    /// How many more there are of `nodes`, for which there was no room.
    #[n(4)]
    pub nodes_left_out: u64,
}

/// A file that a guest has open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct VirtioFsHandle {
    #[n(0)]
    pub number: u64,
    #[n(1)]
    pub node: u64,
    #[n(2)]
    pub is_writable: bool,
    #[n(3)]
    pub file: VirtioFsOpenedFile,
}

/// Where the file of a handle is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum VirtioFsOpenedFile {
    /// At this path below the root.
    #[n(0)]
    Path(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    /// At this index of [`VirtioFsSnapshot::nameless`]. Handles of the same file have the same one.
    #[n(1)]
    Nameless(#[n(0)] u32),
}

/// The number by which a guest knows the directory at a path below the root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct VirtioFsNode {
    #[n(0)]
    pub node: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub path: Vec<u8>,
}

/// A file that is open and has no name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct VirtioFsNamelessFile {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub content: Vec<u8>,
    /// The permission bits.
    #[n(1)]
    pub mode: u32,
    /// The user and the group in the guest, if they were recorded.
    #[n(2)]
    pub owner: Option<(u32, u32)>,
}

/// PL011 UART device state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct Pl011Snapshot {
    #[n(0)]
    pub cr: u32,
    #[n(1)]
    pub imsc: u32,
    #[n(2)]
    pub ris: u32,
    #[n(3)]
    pub lcr_h: u32,
    #[n(4)]
    pub ibrd: u32,
    #[n(5)]
    pub fbrd: u32,
    #[n(6)]
    pub ifls: u32,
    #[cbor(n(7), with = "minicbor::bytes")]
    pub rx_fifo: Vec<u8>,
}

/// PL031 RTC device state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct Pl031Snapshot {
    #[n(0)]
    pub mr: u32,
    #[n(1)]
    pub lr_offset_secs: i64,
    #[n(2)]
    pub imsc: u32,
    #[n(3)]
    pub ris: u32,
}

/// Single `arm,armv7-timer-mem` MMIO timer frame snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct TimerMemFrameSnapshot {
    #[n(0)]
    pub cntp_cval: u64,
    #[n(1)]
    pub cntp_ctl: u32,
}

/// Canonical `24 MHz` `arm,armv7-timer-mem` MMIO timer snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct TimerMemSnapshot {
    #[n(0)]
    pub freq_hz: u64,
    #[n(1)]
    pub counter_value: u64,
    #[n(2)]
    pub frames: Vec<TimerMemFrameSnapshot>,
}

/// Complete virtual motherboard device state bundle.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct MotherboardDeviceSnapshot {
    #[n(0)]
    pub pl011: Pl011Snapshot,
    #[n(1)]
    pub pl031: Pl031Snapshot,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub vmgenid_uuid: Vec<u8>,
    #[n(3)]
    pub timer_mem: TimerMemSnapshot,
    #[n(4)]
    pub virtio_mmio: Vec<VirtioMmioDeviceSnapshot>,
    #[n(5)]
    pub virtio_mem_requested_bytes: Option<u64>,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub virtio_mem_plugged_bitmap: Option<Vec<u8>>,
    #[n(7)]
    pub virtio_balloon_num_pages: Option<u32>,
    #[n(8)]
    pub virtio_mem_region_bytes: Option<u64>,
    /// The number of the last request for free pages that `virtio-balloon` made. The driver answers no number twice.
    #[n(9)]
    pub virtio_balloon_free_page_request: Option<u32>,
}

/// Full portable cross-OS `core.vmm` ARM64 VM snapshot envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CoreVmmSnapshot {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub magic: Vec<u8>,
    #[n(1)]
    pub version: u32,
    #[n(2)]
    pub vcpus_count: u32,
    #[n(3)]
    pub memory_bytes: u64,
    #[n(4)]
    pub ram_base_gpa: u64,
    #[n(5)]
    pub source_profile: CoreVmmHostProfile,
    #[n(6)]
    pub effective_baseline: Arm64FeatureBaseline,
    #[n(7)]
    pub vcpus: Vec<Arm64VcpuState>,
    #[n(8)]
    pub gic: GicV3Snapshot,
    #[n(9)]
    pub devices: MotherboardDeviceSnapshot,
    #[n(10)]
    pub level0_unmodified: bool,
    #[cbor(n(11), with = "minicbor::bytes")]
    pub fdt_bytes: Vec<u8>,
    #[n(12)]
    pub fdt_gpa: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu_abi::{LateIdRegs, UntrappedFeatures};

    fn profile(os: &str, page: u64, cntfrq_hz: u64) -> CoreVmmHostProfile {
        let features = UntrappedFeatures { ssbs: 0, late: Some(LateIdRegs::default()) };
        let cpu = Arm64HostCpu {
            silicon: "midr:410fd4f1".into(),
            os_version: os.into(),
            ctr_el0: 0x8444_c004,
            clidr_el1: 0,
            max_ipa_bits: 40,
            max_vcpus: 8,
            midr_writable: false,
            present: features,
            visible: features,
        };
        CoreVmmHostProfile {
            os: os.into(),
            arch: "aarch64".into(),
            host_page_size: page,
            ipa_granule_bytes: 4096,
            cntfrq_hz,
            cache_geometry: Arm64CacheGeometry::from_ctr_and_dczid(0x8444_c004, 0x4),
            host_dax_enabled: false,
            supported: true,
            id_aa64: Arm64FeatureBaseline::default(),
            guest_cpu: Some(cpu.guest(1, 40)),
            host_cpu: Some(cpu),
        }
    }

    const ARCH: GuestTimerSource = GuestTimerSource::ArchitecturalCounter;
    const PARAVIRT: GuestTimerSource = GuestTimerSource::ParavirtualTimer;

    #[test]
    fn a_guest_that_reads_the_counter_frequency_needs_equal_frequencies() {
        let mac = profile("macos", 16_384, 24_000_000);
        let linux = profile("linux", 4096, 1_000_000_000);
        assert!(validate_core_vmm_migration_pair(&mac, &linux, ARCH).is_err());
        assert!(validate_core_vmm_migration_pair(&linux, &mac, ARCH).is_err());
        assert!(validate_core_vmm_migration_pair(&mac, &linux, PARAVIRT).is_ok());
        let same = profile("linux", 4096, 24_000_000);
        assert!(validate_core_vmm_migration_pair(&mac, &same, ARCH).is_ok());
    }

    #[test]
    fn two_linux_hosts_need_the_same_host_page_size() {
        let a = profile("linux", 4096, 25_000_000);
        let b = profile("linux", 16_384, 25_000_000);
        assert!(validate_core_vmm_migration_pair(&a, &b, ARCH).is_err());
        assert!(validate_core_vmm_migration_pair(&b, &a, PARAVIRT).is_err());
        assert!(validate_core_vmm_migration_pair(&a, &a.clone(), ARCH).is_ok());
        assert!(validate_core_vmm_migration_pair(&b, &b.clone(), ARCH).is_ok());
    }

    #[test]
    fn a_macos_host_is_paired_only_with_a_linux_host_of_4_kib_pages() {
        let mac = profile("macos", 16_384, 24_000_000);
        for page in [16_384, 65_536] {
            let linux = profile("linux", page, 24_000_000);
            assert!(validate_core_vmm_migration_pair(&mac, &linux, ARCH).is_err(), "src mac, linux {page}");
            assert!(validate_core_vmm_migration_pair(&linux, &mac, ARCH).is_err(), "dst mac, linux {page}");
        }
        let linux = profile("linux", 4096, 24_000_000);
        assert!(validate_core_vmm_migration_pair(&mac, &linux, ARCH).is_ok());
        assert!(validate_core_vmm_migration_pair(&linux, &mac, ARCH).is_ok());
        assert!(validate_core_vmm_migration_pair(&mac, &mac.clone(), ARCH).is_ok());
    }

    #[test]
    fn hosts_of_different_page_sizes_need_dax_off() {
        let mac = profile("macos", 16_384, 24_000_000);
        let mut linux = profile("linux", 4096, 24_000_000);
        linux.host_dax_enabled = true;
        assert!(validate_core_vmm_migration_pair(&mac, &linux, ARCH).is_err());
    }

    #[test]
    fn a_host_page_above_16_kib_or_an_unknown_os_or_unsupported_host_is_refused() {
        let linux = profile("linux", 4096, 24_000_000);
        assert!(validate_core_vmm_migration_pair(&linux, &profile("linux", 65_536, 24_000_000), ARCH).is_err());
        assert!(validate_core_vmm_migration_pair(&linux, &profile("windows", 4096, 24_000_000), ARCH).is_err());
        let mut unsupported = linux.clone();
        unsupported.supported = false;
        assert!(validate_core_vmm_migration_pair(&linux, &unsupported, ARCH).is_err());
        let mut x86 = linux.clone();
        x86.arch = "x86_64".into();
        assert!(validate_core_vmm_migration_pair(&linux, &x86, ARCH).is_err());
    }

    #[test]
    fn a_different_cache_geometry_is_refused() {
        let linux = profile("linux", 4096, 24_000_000);
        let mut other = linux.clone();
        other.cache_geometry.dcache_line_bytes = 128;
        assert!(validate_core_vmm_migration_pair(&linux, &other, PARAVIRT).is_err());
    }

    #[test]
    fn arm64_mpidr_round_trips_linear_vcpu_indices() {
        for idx in 0..=20u32 {
            let aff = arm64_vcpu_mpidr_aff(idx);
            assert_eq!(arm64_mpidr_to_vcpu_index(aff), idx as usize);
            assert_eq!(arm64_mpidr_to_vcpu_index(0x8000_0000 | aff), idx as usize);
        }
        assert_eq!(arm64_vcpu_mpidr_aff(15), 0x0f);
        assert_eq!(arm64_vcpu_mpidr_aff(16), 0x100);
        assert_eq!(arm64_vcpu_mpidr_aff(19), 0x103);
    }
}
