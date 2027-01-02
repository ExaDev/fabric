//! Full pure-Rust Apple Silicon `Hypervisor.framework` backend for `core.vmm`
//! (`macOS >= 15.0` for `hv_gic_*`, optional `HV_IPA_GRANULE_4KB` on `macOS >= 26.0`,
//! `16 KiB` XNU reclaim gating, dirty-page tracking, and full vCPU/GICv3 save/restore).

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use fabric_schema::arm64_state::{
    Arm64CacheGeometry, Arm64FeatureBaseline, Arm64VcpuState, CORE_VMM_DEVICE_STRIDE, CORE_VMM_GICD_BASE,
    CORE_VMM_GICR_BASE, CORE_VMM_MAX_VCPUS, CORE_VMM_RAM_BASE_GPA, CORE_VMM_VIRTIO_MEM_BASE_GPA,
    CORE_VMM_VIRTIO_MEM_BLOCK_BYTES, GicV3IccSnapshot, GicV3RedistSnapshot, GicV3Snapshot,
};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use fabric_schema::cpu_abi::{Arm64HostCpu, HvfMaskableIdRegs, LateIdRegs, UntrappedFeatures, hvf_maskable_id_regs};
use fabric_schema::arm64_state::CoreVmmHostProfile;

/// Decoded exit reason from one `hv_vcpu_run()` call on macOS ARM64.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HvfVcpuExitEvent {
    MmioRead {
        ipa: u64,
        len: usize,
        srt: u32,
        sse: bool,
    },
    MmioWrite {
        ipa: u64,
        len: usize,
        srt: u32,
        val: u64,
    },
    DirtyWriteFault {
        ipa: u64,
    },
    RemotePageFault {
        ipa: u64,
    },
    Hvc {
        imm: u16,
    },
    Wfi,
    SysRegTrap {
        is_write: bool,
        rt: u32,
    },
    VTimerActivated,
    Canceled,
    Unknown(u32),
}

/// Merge aligned byte offsets of length `step` into sorted, disjoint `(start, len)` runs.
pub fn coalesce_aligned_runs(offsets: &[usize], step: usize) -> Vec<(usize, usize)> {
    if offsets.is_empty() || step == 0 {
        return Vec::new();
    }
    let mut aligned: Vec<usize> = offsets.iter().map(|&o| (o / step) * step).collect();
    aligned.sort_unstable();
    aligned.dedup();
    let mut runs = Vec::new();
    let mut start = aligned[0];
    let mut end = start + step;
    for off in aligned.into_iter().skip(1) {
        if off <= end {
            end = end.max(off + step);
        } else {
            runs.push((start, end - start));
            start = off;
            end = off + step;
        }
    }
    runs.push((start, end - start));
    runs
}

/// Probe `Hypervisor.framework` host profile (`CTR_EL0`, `DCZID_EL0`, `CNTFRQ_EL0`, `ID_AA64*`).
pub fn probe_hvf_host_profile() -> Result<CoreVmmHostProfile, String> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        darwin::probe_hvf_host_profile_inner()
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        Err("Hypervisor.framework requires macOS aarch64".to_string())
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod darwin {
    use super::*;
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::ptr;
    use std::sync::Mutex;

    /// Page size of XNU on Apple Silicon.
    const HOST_PAGE_SIZE: u64 = 16_384;
    const HV_SUCCESS: i32 = 0;
    const HV_MEMORY_READ: u64 = 1 << 0;
    const HV_MEMORY_WRITE: u64 = 1 << 1;
    const HV_MEMORY_EXEC: u64 = 1 << 2;
    const HV_MEMORY_RWX: u64 = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;

    const HV_EXIT_REASON_CANCELED: u32 = 0;
    const HV_EXIT_REASON_EXCEPTION: u32 = 1;
    const HV_EXIT_REASON_VTIMER_ACTIVATED: u32 = 2;

    const HV_IPA_GRANULE_4KB: u32 = 0;

    // hv_feature_reg_t values (hv_vcpu_config.h)
    const HV_FEATURE_REG_ID_AA64DFR0_EL1: u32 = 0;
    const HV_FEATURE_REG_ID_AA64ISAR0_EL1: u32 = 2;
    const HV_FEATURE_REG_ID_AA64ISAR1_EL1: u32 = 3;
    const HV_FEATURE_REG_ID_AA64MMFR0_EL1: u32 = 4;
    const HV_FEATURE_REG_ID_AA64MMFR1_EL1: u32 = 5;
    const HV_FEATURE_REG_ID_AA64MMFR2_EL1: u32 = 6;
    const HV_FEATURE_REG_ID_AA64PFR0_EL1: u32 = 7;
    const HV_FEATURE_REG_ID_AA64PFR1_EL1: u32 = 8;
    const HV_FEATURE_REG_CTR_EL0: u32 = 9;
    const HV_FEATURE_REG_CLIDR_EL1: u32 = 10;
    const HV_FEATURE_REG_DCZID_EL0: u32 = 11;
    // From macOS 27.0 on.
    const HV_FEATURE_REG_ID_AA64ISAR2_EL1: u32 = 14;
    const HV_FEATURE_REG_ID_AA64PFR2_EL1: u32 = 15;
    const HV_FEATURE_REG_ID_AA64MMFR3_EL1: u32 = 16;
    const HV_FEATURE_REG_ID_AA64MMFR4_EL1: u32 = 17;

    // hv_reg_t values (hv_vcpu_types.h)
    const HV_REG_PC: u32 = 31;
    const HV_REG_FPCR: u32 = 32;
    const HV_REG_FPSR: u32 = 33;
    const HV_REG_CPSR: u32 = 34;

    // hv_sys_reg_t values (hv_vcpu_types.h)
    const HV_SYS_REG_MDSCR_EL1: u32 = 0x8012;
    const HV_SYS_REG_MIDR_EL1: u32 = 0xc000;
    const HV_SYS_REG_MPIDR_EL1: u32 = 0xc005;
    const HV_SYS_REG_ID_AA64PFR0_EL1: u32 = 0xc020;
    const HV_SYS_REG_ID_AA64PFR1_EL1: u32 = 0xc021;
    // From macOS 27.0 on.
    const HV_SYS_REG_ID_AA64PFR2_EL1: u32 = 0xc022;
    // From macOS 15.2 on.
    const HV_SYS_REG_ID_AA64ZFR0_EL1: u32 = 0xc024;
    // From macOS 15.2 on.
    const HV_SYS_REG_ID_AA64SMFR0_EL1: u32 = 0xc025;
    const HV_SYS_REG_ID_AA64DFR0_EL1: u32 = 0xc028;
    const HV_SYS_REG_ID_AA64ISAR0_EL1: u32 = 0xc030;
    const HV_SYS_REG_ID_AA64ISAR1_EL1: u32 = 0xc031;
    // From macOS 27.0 on.
    const HV_SYS_REG_ID_AA64ISAR2_EL1: u32 = 0xc032;
    const HV_SYS_REG_ID_AA64MMFR0_EL1: u32 = 0xc038;
    const HV_SYS_REG_ID_AA64MMFR1_EL1: u32 = 0xc039;
    const HV_SYS_REG_ID_AA64MMFR2_EL1: u32 = 0xc03a;
    // From macOS 27.0 on.
    const HV_SYS_REG_ID_AA64MMFR3_EL1: u32 = 0xc03b;
    // From macOS 27.0 on.
    const HV_SYS_REG_ID_AA64MMFR4_EL1: u32 = 0xc03c;
    const HV_SYS_REG_SCTLR_EL1: u32 = 0xc080;
    const HV_SYS_REG_ACTLR_EL1: u32 = 0xc081;
    const HV_SYS_REG_CPACR_EL1: u32 = 0xc082;
    const HV_SYS_REG_TTBR0_EL1: u32 = 0xc100;
    const HV_SYS_REG_TTBR1_EL1: u32 = 0xc101;
    const HV_SYS_REG_TCR_EL1: u32 = 0xc102;
    const HV_SYS_REG_SPSR_EL1: u32 = 0xc200;
    const HV_SYS_REG_ELR_EL1: u32 = 0xc201;
    const HV_SYS_REG_SP_EL0: u32 = 0xc208;
    const HV_SYS_REG_AFSR0_EL1: u32 = 0xc288;
    const HV_SYS_REG_AFSR1_EL1: u32 = 0xc289;
    const HV_SYS_REG_ESR_EL1: u32 = 0xc290;
    const HV_SYS_REG_FAR_EL1: u32 = 0xc300;
    const HV_SYS_REG_PAR_EL1: u32 = 0xc3a0;
    const HV_SYS_REG_MAIR_EL1: u32 = 0xc510;
    const HV_SYS_REG_AMAIR_EL1: u32 = 0xc518;
    const HV_SYS_REG_VBAR_EL1: u32 = 0xc600;
    const HV_SYS_REG_CONTEXTIDR_EL1: u32 = 0xc681;
    const HV_SYS_REG_TPIDR_EL1: u32 = 0xc684;
    const HV_SYS_REG_CNTKCTL_EL1: u32 = 0xc708;
    const HV_SYS_REG_CSSELR_EL1: u32 = 0xd000;
    const HV_SYS_REG_TPIDR_EL0: u32 = 0xde82;
    const HV_SYS_REG_TPIDRRO_EL0: u32 = 0xde83;
    const HV_SYS_REG_CNTV_CTL_EL0: u32 = 0xdf19;
    const HV_SYS_REG_CNTV_CVAL_EL0: u32 = 0xdf1a;
    const HV_SYS_REG_SP_EL1: u32 = 0xe208;

    // hv_gic register offsets (hv_gic_types.h)
    const GICD_CTLR: u32 = 0x0000;
    const GICD_IGROUPR1: u32 = 0x0084;
    const GICD_ISENABLER1: u32 = 0x0104;
    const GICD_ISPENDR1: u32 = 0x0204;
    const GICD_ISACTIVER1: u32 = 0x0304;
    const GICD_IPRIORITYR8: u32 = 0x0420;
    const GICD_ICFGR2: u32 = 0x0c08;
    const GICD_IROUTER32: u32 = 0x6100;

    const GICR_IGROUPR0: u32 = 0x10080;
    const GICR_ISENABLER0: u32 = 0x10100;
    const GICR_ISPENDR0: u32 = 0x10200;
    const GICR_ISACTIVER0: u32 = 0x10300;
    const GICR_IPRIORITYR0: u32 = 0x10400;
    const GICR_ICFGR0: u32 = 0x10c00;
    const GICR_ICFGR1: u32 = 0x10c04;

    const ICC_PMR_EL1: u32 = 0xc230;
    const ICC_BPR0_EL1: u32 = 0xc643;
    const ICC_AP0R0_EL1: u32 = 0xc644;
    const ICC_AP1R0_EL1: u32 = 0xc648;
    const ICC_BPR1_EL1: u32 = 0xc663;
    const ICC_CTLR_EL1: u32 = 0xc664;
    const ICC_SRE_EL1: u32 = 0xc665;
    const ICC_IGRPEN0_EL1: u32 = 0xc666;
    const ICC_IGRPEN1_EL1: u32 = 0xc667;

    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    struct HvVcpuExitException {
        syndrome: u64,
        virtual_address: u64,
        physical_address: u64,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    struct HvVcpuExit {
        reason: u32,
        exception: HvVcpuExitException,
    }

    #[link(name = "Hypervisor", kind = "framework")]
    unsafe extern "C" {
        fn hv_vm_config_create() -> *mut c_void;
        fn hv_vm_get_max_vcpu_count(max_vcpu_count: *mut u32) -> i32;
        fn hv_vm_config_get_max_ipa_size(ipa_bit_length: *mut u32) -> i32;
        fn hv_vm_config_set_ipa_size(config: *mut c_void, ipa_bit_length: u32) -> i32;
        fn hv_vm_create(config: *mut c_void) -> i32;
        fn hv_vm_destroy() -> i32;
        fn hv_vm_map(addr: *mut c_void, ipa: u64, size: usize, flags: u64) -> i32;
        fn hv_vm_unmap(ipa: u64, size: usize) -> i32;
        fn hv_vm_protect(ipa: u64, size: usize, flags: u64) -> i32;

        fn hv_vcpu_config_create() -> *mut c_void;
        fn hv_vcpu_config_get_feature_reg(cfg: *mut c_void, reg: u32, value: *mut u64) -> i32;
        fn hv_vcpu_create(vcpu: *mut u64, exit: *mut *mut HvVcpuExit, config: *mut c_void) -> i32;
        fn hv_vcpu_destroy(vcpu: u64) -> i32;
        fn hv_vcpu_run(vcpu: u64) -> i32;
        fn hv_vcpus_exit(vcpus: *mut u64, vcpu_count: u32) -> i32;
        fn hv_vcpu_get_reg(vcpu: u64, reg: u32, value: *mut u64) -> i32;
        fn hv_vcpu_set_reg(vcpu: u64, reg: u32, value: u64) -> i32;
        fn hv_vcpu_get_simd_fp_reg(vcpu: u64, reg: u32, value: *mut u8) -> i32;
        fn hv_vcpu_get_sys_reg(vcpu: u64, reg: u32, value: *mut u64) -> i32;
        fn hv_vcpu_set_sys_reg(vcpu: u64, reg: u32, value: u64) -> i32;
        fn hv_vcpu_set_vtimer_mask(vcpu: u64, masked: bool) -> i32;
        fn hv_vcpu_get_vtimer_offset(vcpu: u64, vtimer_offset: *mut u64) -> i32;
        fn hv_vcpu_set_vtimer_offset(vcpu: u64, vtimer_offset: u64) -> i32;

        fn hv_gic_config_create() -> *mut c_void;
        fn hv_gic_config_set_distributor_base(cfg: *mut c_void, base: u64) -> i32;
        fn hv_gic_config_set_redistributor_base(cfg: *mut c_void, base: u64) -> i32;
        fn hv_gic_create(cfg: *mut c_void) -> i32;
        fn hv_gic_set_spi(intid: u32, level: bool) -> i32;
        fn hv_gic_get_distributor_reg(reg: u32, value: *mut u64) -> i32;
        fn hv_gic_set_distributor_reg(reg: u32, value: u64) -> i32;
        fn hv_gic_get_redistributor_reg(vcpu: u64, reg: u32, value: *mut u64) -> i32;
        fn hv_gic_set_redistributor_reg(vcpu: u64, reg: u32, value: u64) -> i32;
        fn hv_gic_get_icc_reg(vcpu: u64, reg: u32, value: *mut u64) -> i32;
        fn hv_gic_set_icc_reg(vcpu: u64, reg: u32, value: u64) -> i32;
    }

    unsafe extern "C" {
        fn os_release(obj: *mut c_void);
    }

    fn call_hv_vcpu_set_simd_fp_reg(vcpu: u64, reg: u32, val: &[u8; 16]) -> i32 {
        static FN_ADDR: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let addr = *FN_ADDR.get_or_init(|| {
            let sym = c"hv_vcpu_set_simd_fp_reg";
            // SAFETY: Resolves the system Hypervisor.framework symbol once via dlsym.
            unsafe { libc::dlsym(libc::RTLD_DEFAULT, sym.as_ptr()) as usize }
        });
        if addr == 0 {
            return -1;
        }
        let rc: u64;
        // SAFETY: Apple's `hv_vcpu_set_simd_fp_reg(hv_vcpu_t, hv_simd_fp_reg_t, hv_simd_fp_uchar16_t)`
        // expects `vcpu` in `x0`, `reg` in `w1`, and the 16-byte ext_vector value in `q0`/`v0`,
        // returning `hv_return_t` in `w0`. Using inline asm avoids unstable `simd_ffi` while
        // preserving exact AAPCS64 vector register passing.
        unsafe {
            std::arch::asm!(
                "ldr q0, [{ptr}]",
                "blr {fn_ptr}",
                ptr = in(reg) val.as_ptr(),
                fn_ptr = in(reg) addr,
                inout("x0") vcpu => rc,
                in("w1") reg,
                clobber_abi("C"),
            );
        }
        rc as i32
    }

    type SetIpaGranuleFn = unsafe extern "C" fn(*mut c_void, u32) -> i32;

    fn try_set_4kb_ipa_granule(cfg: *mut c_void) -> u64 {
        let sym = c"hv_vm_config_set_ipa_granule";
        // SAFETY: Looks up an optional macOS >= 26.0 Hypervisor symbol via dlsym.
        let p = unsafe { libc::dlsym(libc::RTLD_DEFAULT, sym.as_ptr()) };
        if p.is_null() {
            return 16_384;
        }
        // SAFETY: Matches Apple's `hv_return_t hv_vm_config_set_ipa_granule(hv_vm_config_t, hv_ipa_granule_t)`.
        let f: SetIpaGranuleFn = unsafe { std::mem::transmute(p) };
        let rc = unsafe { f(cfg, HV_IPA_GRANULE_4KB) };
        if rc == HV_SUCCESS { 4_096 } else { 16_384 }
    }

    unsafe extern "C" {
        fn mach_absolute_time() -> u64;
        fn mach_continuous_time() -> u64;
    }

    /// The time of the host that [`HvfArm64Vcpu::set_counter_offset`] is subtracted from. It stands still while the host sleeps.
    pub fn host_counter() -> u64 {
        // SAFETY: Reads a clock and has no preconditions.
        unsafe { mach_absolute_time() }
    }

    /// For how much of the time since its boot the host slept, in ticks of [`host_counter`].
    pub fn host_asleep() -> u64 {
        // SAFETY: Reads two clocks and has no preconditions.
        let (with_sleep, without) = unsafe { (mach_continuous_time(), mach_absolute_time()) };
        // Nothing but sleep sets the clocks apart, and the second is read later.
        with_sleep.saturating_sub(without)
    }

    fn check_hv(op: &str, rc: i32) -> Result<(), String> {
        if rc == HV_SUCCESS {
            Ok(())
        } else {
            Err(format!("{op} failed: hv_return_t=0x{rc:08x}"))
        }
    }

    fn read_cntfrq_hz() -> u64 {
        let mut freq: u64;
        // SAFETY: CNTFRQ_EL0 is an unprivileged read-only architected timer frequency sysreg.
        unsafe {
            std::arch::asm!("mrs {0}, cntfrq_el0", out(reg) freq, options(nomem, nostack, preserves_flags));
        }
        freq
    }

    /// The value of a sysctl that is a 32-bit number.
    fn sysctl_u32(name: &std::ffi::CStr) -> Result<u32, String> {
        let mut value = 0u32;
        let mut len = size_of::<u32>();
        // SAFETY: `value` is writable for the `len` bytes that the call may write, and `name` ends in a zero byte.
        let rc = unsafe { libc::sysctlbyname(name.as_ptr(), (&raw mut value).cast(), &mut len, ptr::null_mut(), 0) };
        if rc != 0 {
            return Err(format!("sysctl {name:?}: {}", std::io::Error::last_os_error()));
        }
        if len != size_of::<u32>() {
            return Err(format!("sysctl {name:?} has {len} bytes"));
        }
        Ok(value)
    }

    /// The version of the running system, such as `15.2.1`.
    fn macos_version() -> Result<String, String> {
        let name = c"kern.osproductversion";
        let mut text = [0u8; 64];
        let mut len = text.len();
        // SAFETY: `text` is writable for the `len` bytes that the call may write, and `name` ends in a zero byte.
        let rc = unsafe { libc::sysctlbyname(name.as_ptr(), text.as_mut_ptr().cast(), &mut len, ptr::null_mut(), 0) };
        if rc != 0 {
            return Err(format!("sysctl {name:?}: {}", std::io::Error::last_os_error()));
        }
        let version = std::ffi::CStr::from_bytes_until_nul(&text[..len]).map_err(|e| format!("sysctl {name:?}: {e}"))?;
        Ok(version.to_string_lossy().into_owned())
    }

    /// The widest addresses that `core.vmm` gives to a VM on Hypervisor.framework.
    const HVF_MAX_IPA_BITS: u32 = 40;

    /// The configuration of a vCPU, from which the features of the processors are read.
    struct VcpuConfig(*mut c_void);

    impl VcpuConfig {
        fn new() -> Result<Self, String> {
            // SAFETY: Creates an object that this value owns until its drop.
            let config = unsafe { hv_vcpu_config_create() };
            if config.is_null() {
                return Err("hv_vcpu_config_create returned null".into());
            }
            Ok(Self(config))
        }

        fn feature_reg(&self, reg: u32) -> Result<u64, String> {
            let mut value = 0u64;
            // SAFETY: The configuration lives as long as `self`, and `value` is writable.
            check_hv(&format!("hv_vcpu_config_get_feature_reg({reg})"), unsafe {
                hv_vcpu_config_get_feature_reg(self.0, reg, &mut value)
            })?;
            Ok(value)
        }
    }

    impl Drop for VcpuConfig {
        fn drop(&mut self) {
            // SAFETY: `self` owns the object, and nothing uses it after this.
            unsafe { os_release(self.0) };
        }
    }

    /// What guests see of the untrapped features is what [`HvfArm64Vcpu::create`] makes of them, and [`HvfArm64Vcpu::untrapped_features`] reads it back from a vCPU.
    fn probe_host_cpu(config: &VcpuConfig, id_aa64pfr1_el1: u64) -> Result<Arm64HostCpu, String> {
        let get = |reg| config.feature_reg(reg);
        let os_version = macos_version()?;
        let maskable = hvf_maskable_id_regs(&os_version)?;
        let present = if maskable.late {
            Some(LateIdRegs {
                id_aa64isar2_el1: get(HV_FEATURE_REG_ID_AA64ISAR2_EL1)?,
                id_aa64pfr2_el1: get(HV_FEATURE_REG_ID_AA64PFR2_EL1)?,
                id_aa64mmfr3_el1: get(HV_FEATURE_REG_ID_AA64MMFR3_EL1)?,
                id_aa64mmfr4_el1: get(HV_FEATURE_REG_ID_AA64MMFR4_EL1)?,
            })
        } else {
            None
        };
        let mut max_ipa_bits = 0u32;
        // SAFETY: Writes the limit to `max_ipa_bits`.
        check_hv("hv_vm_config_get_max_ipa_size", unsafe { hv_vm_config_get_max_ipa_size(&mut max_ipa_bits) })?;
        let mut max_vcpus = 0u32;
        // SAFETY: Writes the limit to `max_vcpus`.
        check_hv("hv_vm_get_max_vcpu_count", unsafe { hv_vm_get_max_vcpu_count(&mut max_vcpus) })?;
        Ok(Arm64HostCpu {
            silicon: format!(
                "apple:{:08x}:{}",
                sysctl_u32(c"hw.cpufamily")?,
                sysctl_u32(c"hw.cpusubfamily")?
            ),
            os_version: format!("macos {os_version}"),
            ctr_el0: get(HV_FEATURE_REG_CTR_EL0)?,
            clidr_el1: get(HV_FEATURE_REG_CLIDR_EL1)?,
            max_ipa_bits: max_ipa_bits.min(HVF_MAX_IPA_BITS),
            max_vcpus: max_vcpus.min(CORE_VMM_MAX_VCPUS),
            midr_writable: false,
            present: UntrappedFeatures::new(id_aa64pfr1_el1, present),
            visible: UntrappedFeatures::new(0, maskable.late.then(LateIdRegs::default)),
        })
    }

    pub fn probe_hvf_host_profile_inner() -> Result<CoreVmmHostProfile, String> {
        let config = VcpuConfig::new()?;
        let get = |reg| config.feature_reg(reg);
        // SAFETY: Looks up symbols of the loaded frameworks by name.
        unsafe {
            let ctr = get(HV_FEATURE_REG_CTR_EL0)?;
            let dczid = get(HV_FEATURE_REG_DCZID_EL0)?;
            let raw = Arm64FeatureBaseline {
                id_aa64pfr0_el1: get(HV_FEATURE_REG_ID_AA64PFR0_EL1)?,
                id_aa64pfr1_el1: get(HV_FEATURE_REG_ID_AA64PFR1_EL1)?,
                id_aa64isar0_el1: get(HV_FEATURE_REG_ID_AA64ISAR0_EL1)?,
                id_aa64isar1_el1: get(HV_FEATURE_REG_ID_AA64ISAR1_EL1)?,
                id_aa64mmfr0_el1: get(HV_FEATURE_REG_ID_AA64MMFR0_EL1)?,
                id_aa64mmfr1_el1: get(HV_FEATURE_REG_ID_AA64MMFR1_EL1)?,
                id_aa64mmfr2_el1: get(HV_FEATURE_REG_ID_AA64MMFR2_EL1)?,
                id_aa64dfr0_el1: get(HV_FEATURE_REG_ID_AA64DFR0_EL1)?,
            };
            let host_cpu = probe_host_cpu(&config, raw.id_aa64pfr1_el1)?;

            let sym = c"hv_vm_config_set_ipa_granule";
            let has_4k = !libc::dlsym(libc::RTLD_DEFAULT, sym.as_ptr()).is_null();
            let gic_sym = c"hv_gic_create";
            let has_gic = !libc::dlsym(libc::RTLD_DEFAULT, gic_sym.as_ptr()).is_null();

            Ok(CoreVmmHostProfile {
                os: "macos".to_string(),
                arch: "aarch64".to_string(),
                host_page_size: HOST_PAGE_SIZE,
                ipa_granule_bytes: if has_4k { 4_096 } else { 16_384 },
                cntfrq_hz: read_cntfrq_hz(),
                cache_geometry: Arm64CacheGeometry::from_ctr_and_dczid(ctr, dczid),
                host_dax_enabled: false,
                supported: has_gic,
                id_aa64: Arm64FeatureBaseline::sanitize_host(raw),
                host_cpu: Some(host_cpu),
                guest_cpu: None,
            })
        }
    }

    struct RamMeta {
        dirty_logging: bool,
        subpage_prot: Vec<u8>,
        host_16k_mapped: Vec<bool>,
        dirty_4k_bitmap: Vec<bool>,
        hotplug_plugged_2m: Vec<bool>,
        hotplug_dirty_4k: Vec<bool>,
    }

    /// Process-scoped Apple Silicon `Hypervisor.framework` ARM64 VM + GICv3 backend.
    pub struct HvfArm64Vm {
        ram_ptr: *mut u8,
        ram_len: usize,
        ram_base_gpa: u64,
        hotplug_ptr: *mut u8,
        hotplug_len: usize,
        hotplug_base_gpa: u64,
        ipa_granule_bytes: u64,
        meta: Mutex<RamMeta>,
        /// Where the guest has what it only reads, where this process has it, and for how many bytes.
        read_only: Mutex<Vec<(u64, usize, usize)>>,
    }

    // SAFETY: `ram_ptr` owns an anonymous `mmap` region valid until `Drop`; Hypervisor APIs
    // synchronize stage-2 mappings internally and `meta` guards all per-page tracking state.
    unsafe impl Send for HvfArm64Vm {}
    unsafe impl Sync for HvfArm64Vm {}

    impl HvfArm64Vm {
        /// Create an HVF VM whose guest has addresses of `ipa_bits`, base memory of `memory_bytes` at `CORE_VMM_RAM_BASE_GPA`, a GICv3 and a sparse, initially unmapped `virtio-mem` region of `hotplug_bytes`, so that a smaller host never commits or maps unused elastic capacity (`M22-3`). The caller aligns both sizes and has them end within the addresses.
        pub fn create(memory_bytes: u64, hotplug_bytes: u64, ipa_bits: u32) -> Result<Self, String> {
            let aligned_len = memory_bytes as usize;
            let hotplug_len = hotplug_bytes as usize;
            // SAFETY: Allocates anonymous read-write page-aligned memory and initializes HVF VM + GICv3.
            unsafe {
                let ptr = libc::mmap(
                    ptr::null_mut(),
                    aligned_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
                if ptr == libc::MAP_FAILED {
                    return Err(format!("mmap guest RAM ({aligned_len}) failed"));
                }
                let hotplug_ptr = if hotplug_len > 0 {
                    let hp = libc::mmap(
                        ptr::null_mut(),
                        hotplug_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANON,
                        -1,
                        0,
                    );
                    if hp == libc::MAP_FAILED {
                        libc::munmap(ptr, aligned_len);
                        return Err(format!("mmap virtio-mem region ({hotplug_len}) failed"));
                    }
                    hp.cast::<u8>()
                } else {
                    ptr::null_mut()
                };
                let cfg = hv_vm_config_create();
                if cfg.is_null() {
                    if !hotplug_ptr.is_null() {
                        libc::munmap(hotplug_ptr.cast(), hotplug_len);
                    }
                    libc::munmap(ptr, aligned_len);
                    return Err("hv_vm_config_create returned null".into());
                }
                let ipa_set = check_hv("hv_vm_config_set_ipa_size", hv_vm_config_set_ipa_size(cfg, ipa_bits));
                if let Err(e) = ipa_set {
                    os_release(cfg);
                    if !hotplug_ptr.is_null() {
                        libc::munmap(hotplug_ptr.cast(), hotplug_len);
                    }
                    libc::munmap(ptr, aligned_len);
                    return Err(e);
                }
                let ipa_granule = try_set_4kb_ipa_granule(cfg);
                let cr = hv_vm_create(cfg);
                os_release(cfg);
                if cr != HV_SUCCESS {
                    if !hotplug_ptr.is_null() {
                        libc::munmap(hotplug_ptr.cast(), hotplug_len);
                    }
                    libc::munmap(ptr, aligned_len);
                    return Err(format!("hv_vm_create failed: 0x{cr:08x}"));
                }
                if let Err(e) = check_hv(
                    "hv_vm_map(ram)",
                    hv_vm_map(ptr, CORE_VMM_RAM_BASE_GPA, aligned_len, HV_MEMORY_RWX),
                ) {
                    let _ = hv_vm_destroy();
                    if !hotplug_ptr.is_null() {
                        libc::munmap(hotplug_ptr.cast(), hotplug_len);
                    }
                    libc::munmap(ptr, aligned_len);
                    return Err(e);
                }
                let gcfg = hv_gic_config_create();
                if gcfg.is_null() {
                    let _ = hv_vm_unmap(CORE_VMM_RAM_BASE_GPA, aligned_len);
                    let _ = hv_vm_destroy();
                    if !hotplug_ptr.is_null() {
                        libc::munmap(hotplug_ptr.cast(), hotplug_len);
                    }
                    libc::munmap(ptr, aligned_len);
                    return Err("hv_gic_config_create returned null".into());
                }
                let _ = hv_gic_config_set_distributor_base(gcfg, CORE_VMM_GICD_BASE);
                let _ = hv_gic_config_set_redistributor_base(gcfg, CORE_VMM_GICR_BASE);
                let gr = hv_gic_create(gcfg);
                os_release(gcfg);
                if gr != HV_SUCCESS {
                    let _ = hv_vm_unmap(CORE_VMM_RAM_BASE_GPA, aligned_len);
                    let _ = hv_vm_destroy();
                    if !hotplug_ptr.is_null() {
                        libc::munmap(hotplug_ptr.cast(), hotplug_len);
                    }
                    libc::munmap(ptr, aligned_len);
                    return Err(format!("hv_gic_create failed: 0x{gr:08x}"));
                }
                let n4k = aligned_len / 4096;
                let n16k = aligned_len / 16_384;
                let hp_blocks = hotplug_len / (CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize);
                let hp_4k = hotplug_len / 4096;
                Ok(Self {
                    ram_ptr: ptr.cast::<u8>(),
                    ram_len: aligned_len,
                    ram_base_gpa: CORE_VMM_RAM_BASE_GPA,
                    hotplug_ptr,
                    hotplug_len,
                    hotplug_base_gpa: CORE_VMM_VIRTIO_MEM_BASE_GPA,
                    ipa_granule_bytes: ipa_granule,
                    meta: Mutex::new(RamMeta {
                        dirty_logging: false,
                        subpage_prot: vec![HV_MEMORY_RWX as u8; n4k],
                        host_16k_mapped: vec![true; n16k],
                        dirty_4k_bitmap: vec![false; n4k],
                        hotplug_plugged_2m: vec![false; hp_blocks],
                        hotplug_dirty_4k: vec![false; hp_4k],
                    }),
                    read_only: Mutex::default(),
                })
            }
        }

        /// Let the guest read the first `len` bytes of `file` at `gpa`, in the memory in which the host caches the file. What the guest writes there is reported like a write to a device.
        ///
        /// # Errors
        ///
        /// If the hypervisor refuses.
        pub fn map_image(&self, gpa: u64, file: &File, len: usize) -> Result<(), String> {
            // SAFETY: a new mapping at an address that the kernel chooses touches no other memory.
            let ptr = unsafe {
                libc::mmap(ptr::null_mut(), len, libc::PROT_READ, libc::MAP_SHARED, file.as_raw_fd(), 0)
            };
            if ptr == libc::MAP_FAILED {
                return Err(format!("map an image of {len} bytes: {}", std::io::Error::last_os_error()));
            }
            self.show(gpa, ptr, len)
        }

        /// Let the guest read `content` at `gpa`, in memory of its own, so that it may load any number of bytes at once. A hypervisor cannot tell a device what a load of a pair of registers asks for. What the guest writes there is reported like a write to a device.
        ///
        /// # Errors
        ///
        /// If the hypervisor refuses, or `content` has more than [`CORE_VMM_DEVICE_STRIDE`] bytes, which is the length of the memory.
        pub fn map_content(&self, gpa: u64, content: &[u8]) -> Result<(), String> {
            let len = CORE_VMM_DEVICE_STRIDE;
            if content.len() > len {
                return Err(format!("{} bytes do not fit in {len}", content.len()));
            }
            // SAFETY: a new mapping at an address that the kernel chooses touches no other memory.
            let ptr = unsafe {
                libc::mmap(ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0)
            };
            if ptr == libc::MAP_FAILED {
                return Err(format!("map {len} bytes for the guest to read: {}", std::io::Error::last_os_error()));
            }
            // SAFETY: the mapping is longer than `content`, and nothing else has it.
            unsafe { ptr::copy_nonoverlapping(content.as_ptr(), ptr.cast::<u8>(), content.len()) };
            self.show(gpa, ptr, len)
        }

        /// Let the guest read the `len` bytes at `ptr`, which are a mapping that from here on lasts as long as the VM.
        fn show(&self, gpa: u64, ptr: *mut c_void, len: usize) -> Result<(), String> {
            self.read_only.lock().map_err(|_| "a thread panicked while it mapped memory")?.push((gpa, ptr as usize, len));
            // SAFETY: the region is a mapping of its length that is unmapped only with the VM.
            check_hv("hv_vm_map(read only)", unsafe { hv_vm_map(ptr, gpa, len, HV_MEMORY_READ | HV_MEMORY_EXEC) })
        }

        pub fn hotplug_base_gpa(&self) -> u64 {
            self.hotplug_base_gpa
        }

        pub fn hotplug_len(&self) -> usize {
            self.hotplug_len
        }

        /// Stage-2 map a `2 MiB`-aligned `virtio-mem` block range into HVF guest IPA space.
        pub fn plug_hotplug_range(&self, gpa: u64, len: usize) -> Result<(), String> {
            let off = gpa
                .checked_sub(self.hotplug_base_gpa)
                .ok_or_else(|| format!("hotplug GPA 0x{gpa:x} below base"))? as usize;
            if len == 0 || off + len > self.hotplug_len || !off.is_multiple_of(16_384) || !len.is_multiple_of(16_384) {
                return Err(format!("invalid hotplug plug range 0x{gpa:x}+{len}"));
            }
            let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
            let mut meta = self.meta.lock().map_err(|_| "meta poisoned".to_string())?;
            let flags = if meta.dirty_logging {
                HV_MEMORY_READ | HV_MEMORY_EXEC
            } else {
                HV_MEMORY_RWX
            };
            let b0 = off / bs;
            let b1 = (off + len) / bs;
            let b_end = b1.min(meta.hotplug_plugged_2m.len());
            // Map only newly-plugged 2 MiB blocks so restore_virtio_mem stays idempotent.
            let mut run_start: Option<usize> = None;
            for b in b0..b_end {
                if !meta.hotplug_plugged_2m[b] {
                    if run_start.is_none() {
                        run_start = Some(b);
                    }
                } else if let Some(rs) = run_start.take() {
                    let r_off = rs * bs;
                    let r_len = (b - rs) * bs;
                    // SAFETY: Bounded inside `[hotplug_ptr, hotplug_ptr + hotplug_len)` and 16 KiB aligned.
                    check_hv("hv_vm_map(virtio-mem)", unsafe {
                        hv_vm_map(
                            self.hotplug_ptr.add(r_off).cast(),
                            self.hotplug_base_gpa + r_off as u64,
                            r_len,
                            flags,
                        )
                    })?;
                    meta.hotplug_plugged_2m[rs..b].fill(true);
                }
            }
            if let Some(rs) = run_start {
                let r_off = rs * bs;
                let r_len = (b_end - rs) * bs;
                // SAFETY: Bounded inside `[hotplug_ptr, hotplug_ptr + hotplug_len)` and 16 KiB aligned.
                check_hv("hv_vm_map(virtio-mem)", unsafe {
                    hv_vm_map(
                        self.hotplug_ptr.add(r_off).cast(),
                        self.hotplug_base_gpa + r_off as u64,
                        r_len,
                        flags,
                    )
                })?;
                meta.hotplug_plugged_2m[rs..b_end].fill(true);
            }
            Ok(())
        }

        /// Stage-2 unmap and advise XNU to reclaim a `virtio-mem` block range.
        pub fn unplug_hotplug_range(&self, gpa: u64, len: usize) -> Result<(), String> {
            let off = gpa
                .checked_sub(self.hotplug_base_gpa)
                .ok_or_else(|| format!("hotplug GPA 0x{gpa:x} below base"))? as usize;
            if len == 0 || off + len > self.hotplug_len || !off.is_multiple_of(16_384) || !len.is_multiple_of(16_384) {
                return Err(format!("invalid hotplug unplug range 0x{gpa:x}+{len}"));
            }
            let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
            let mut meta = self.meta.lock().map_err(|_| "meta poisoned".to_string())?;
            // SAFETY: Unmaps the aligned hotplug slice and advises XNU to reclaim backing pages.
            unsafe {
                let _ = hv_vm_unmap(gpa, len);
                let _ = libc::madvise(self.hotplug_ptr.add(off).cast(), len, libc::MADV_FREE_REUSABLE);
            }
            let b0 = off / bs;
            let b1 = (off + len) / bs;
            for b in b0..b1.min(meta.hotplug_plugged_2m.len()) {
                meta.hotplug_plugged_2m[b] = false;
            }
            let p0 = off / 4096;
            let p1 = (off + len) / 4096;
            for p in p0..p1.min(meta.hotplug_dirty_4k.len()) {
                meta.hotplug_dirty_4k[p] = false;
            }
            Ok(())
        }

        /// Size of one page of the host, in which XNU takes guest memory back.
        pub fn host_page_size(&self) -> u64 {
            HOST_PAGE_SIZE
        }

        /// Advise XNU that `[gpa, gpa + len)` of guest RAM is reusable (`MADV_FREE_REUSABLE`), for `virtio-balloon` inflate.
        ///
        /// `gpa` and `len` are multiples of the `16 KiB` host page and the range lies in base RAM or the `virtio-mem` region.
        pub fn reclaim_host_frame(&self, gpa: u64, len: usize) -> Result<(), String> {
            self.advise_host_frame(gpa, len, libc::MADV_FREE_REUSABLE, "MADV_FREE_REUSABLE")
        }

        /// Tell XNU that the guest uses `[gpa, gpa + len)` again (`MADV_FREE_REUSE`), before the guest touches it after a `virtio-balloon` deflate.
        pub fn restore_host_frame(&self, gpa: u64, len: usize) -> Result<(), String> {
            self.advise_host_frame(gpa, len, libc::MADV_FREE_REUSE, "MADV_FREE_REUSE")
        }

        fn advise_host_frame(
            &self,
            gpa: u64,
            len: usize,
            advice: libc::c_int,
            name: &str,
        ) -> Result<(), String> {
            let page = HOST_PAGE_SIZE;
            if !gpa.is_multiple_of(page) || !(len as u64).is_multiple_of(page) {
                return Err(format!("{name} range 0x{gpa:x}+{len} is not host-page aligned"));
            }
            let (base, off, _) = self.gpa_to_ptr_off(gpa, len)?;
            // SAFETY: `gpa_to_ptr_off` bounds `[base + off, base + off + len)` inside one owned anonymous mapping.
            let rc = unsafe { libc::madvise(base.add(off).cast(), len, advice) };
            if rc != 0 {
                return Err(format!(
                    "madvise({name}) 0x{gpa:x}+{len}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }

        pub fn ram_base_gpa(&self) -> u64 {
            self.ram_base_gpa
        }

        pub fn ram_len(&self) -> usize {
            self.ram_len
        }

        pub fn ipa_granule_bytes(&self) -> u64 {
            self.ipa_granule_bytes
        }

        pub fn raw_ram_ptr(&self) -> *mut u8 {
            self.ram_ptr
        }

        fn gpa_to_off(&self, gpa: u64, len: usize) -> Result<usize, String> {
            let off = gpa
                .checked_sub(self.ram_base_gpa)
                .ok_or_else(|| format!("GPA 0x{gpa:x} below RAM base"))?;
            let off = usize::try_from(off).map_err(|_| "GPA overflow".to_string())?;
            let end = off
                .checked_add(len)
                .ok_or_else(|| "GPA len overflow".to_string())?;
            if end > self.ram_len {
                return Err(format!("GPA 0x{gpa:x}+{len} beyond RAM len {}", self.ram_len));
            }
            Ok(off)
        }

        fn gpa_to_ptr_off(&self, gpa: u64, len: usize) -> Result<(*mut u8, usize, bool), String> {
            if gpa >= self.ram_base_gpa && gpa < self.ram_base_gpa + self.ram_len as u64 {
                let off = (gpa - self.ram_base_gpa) as usize;
                let end = off.checked_add(len).ok_or_else(|| "GPA len overflow".to_string())?;
                if end > self.ram_len {
                    return Err(format!("GPA 0x{gpa:x}+{len} beyond base RAM len {}", self.ram_len));
                }
                return Ok((self.ram_ptr, off, false));
            }
            if !self.hotplug_ptr.is_null()
                && gpa >= self.hotplug_base_gpa
                && gpa < self.hotplug_base_gpa + self.hotplug_len as u64
            {
                let off = (gpa - self.hotplug_base_gpa) as usize;
                let end = off.checked_add(len).ok_or_else(|| "GPA len overflow".to_string())?;
                if end > self.hotplug_len {
                    return Err(format!("GPA 0x{gpa:x}+{len} beyond hotplug RAM len {}", self.hotplug_len));
                }
                return Ok((self.hotplug_ptr, off, true));
            }
            Err(format!("GPA 0x{gpa:x}+{len} outside guest RAM"))
        }

        pub fn read_guest(&self, gpa: u64, out: &mut [u8]) -> Result<(), String> {
            let (base, off, _) = self.gpa_to_ptr_off(gpa, out.len())?;
            // SAFETY: Bounds checked against owned base or hotplug mmap region.
            unsafe {
                ptr::copy_nonoverlapping(base.add(off), out.as_mut_ptr(), out.len());
            }
            Ok(())
        }

        pub fn write_guest(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
            let (base, off, is_hp) = self.gpa_to_ptr_off(gpa, data.len())?;
            // SAFETY: Bounds checked against owned base or hotplug mmap region.
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), base.add(off), data.len());
            }
            if !data.is_empty() {
                if let Ok(mut meta) = self.meta.lock() {
                    if meta.dirty_logging {
                        let p0 = off / 4096;
                        let p1 = (off + data.len().saturating_sub(1)) / 4096;
                        let bm = if is_hp {
                            &mut meta.hotplug_dirty_4k
                        } else {
                            &mut meta.dirty_4k_bitmap
                        };
                        for idx in p0..=p1.min(bm.len().saturating_sub(1)) {
                            bm[idx] = true;
                        }
                    }
                }
            }
            Ok(())
        }

        pub fn is_subpage_evicted(&self, ipa: u64) -> bool {
            let Some(off) = ipa.checked_sub(self.ram_base_gpa) else {
                return false;
            };
            let idx = (off as usize) / 4096;
            self.meta
                .lock()
                .ok()
                .and_then(|m| m.subpage_prot.get(idx).copied())
                .is_some_and(|p| p == 0)
        }

        pub fn is_dirty_logging(&self) -> bool {
            self.meta.lock().map(|m| m.dirty_logging).unwrap_or(false)
        }

        fn apply_prot_runs(&self, meta: &mut RamMeta, flags: u64) {
            let step = self.ipa_granule_bytes as usize;
            let mut off = 0usize;
            let mut run_start: Option<usize> = None;
            while off < self.ram_len {
                let any_evicted = (off / 4096..((off + step) / 4096))
                    .any(|i| meta.subpage_prot[i] == 0);
                if !any_evicted {
                    if run_start.is_none() {
                        run_start = Some(off);
                    }
                } else if let Some(rs) = run_start.take() {
                    let rlen = off - rs;
                    // SAFETY: Aligned to `ipa_granule_bytes` within mapped guest RAM.
                    let rc = unsafe {
                        hv_vm_protect(self.ram_base_gpa + rs as u64, rlen, flags)
                    };
                    if rc == HV_SUCCESS {
                        meta.subpage_prot[rs / 4096..((rs + rlen) / 4096)].fill(flags as u8);
                    } else {
                        eprintln!(
                            "core.vmm hvf hv_vm_protect(0x{:x}, len=0x{rlen:x}, flags=0x{flags:x}) failed: 0x{rc:08x}",
                            self.ram_base_gpa + rs as u64
                        );
                    }
                }
                off += step;
            }
            if let Some(rs) = run_start {
                let rlen = self.ram_len - rs;
                // SAFETY: Aligned to `ipa_granule_bytes` within mapped guest RAM.
                let rc = unsafe {
                    hv_vm_protect(self.ram_base_gpa + rs as u64, rlen, flags)
                };
                if rc == HV_SUCCESS {
                    meta.subpage_prot[rs / 4096..((rs + rlen) / 4096)].fill(flags as u8);
                } else {
                    eprintln!(
                        "core.vmm hvf hv_vm_protect(0x{:x}, len=0x{rlen:x}, flags=0x{flags:x}) failed: 0x{rc:08x}",
                        self.ram_base_gpa + rs as u64
                    );
                }
            }
        }

        fn apply_hotplug_prot(&self, meta: &RamMeta, flags: u64) {
            if self.hotplug_ptr.is_null() || self.hotplug_len == 0 {
                return;
            }
            let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
            let mut run_start: Option<usize> = None;
            for (idx, &plugged) in meta.hotplug_plugged_2m.iter().enumerate() {
                let off = idx * bs;
                if plugged {
                    if run_start.is_none() {
                        run_start = Some(off);
                    }
                } else if let Some(rs) = run_start.take() {
                    let rlen = off - rs;
                    // SAFETY: Aligned contiguous span of stage-2 mapped hotplug 2 MiB blocks.
                    let rc = unsafe {
                        hv_vm_protect(self.hotplug_base_gpa + rs as u64, rlen, flags)
                    };
                    if rc != HV_SUCCESS {
                        eprintln!(
                            "core.vmm hvf hotplug hv_vm_protect(0x{:x}, len=0x{rlen:x}, flags=0x{flags:x}) failed: 0x{rc:08x}",
                            self.hotplug_base_gpa + rs as u64
                        );
                    }
                }
            }
            if let Some(rs) = run_start {
                let rlen = self.hotplug_len - rs;
                // SAFETY: Aligned contiguous span of stage-2 mapped hotplug 2 MiB blocks.
                let rc = unsafe {
                    hv_vm_protect(self.hotplug_base_gpa + rs as u64, rlen, flags)
                };
                if rc != HV_SUCCESS {
                    eprintln!(
                        "core.vmm hvf hotplug hv_vm_protect(0x{:x}, len=0x{rlen:x}, flags=0x{flags:x}) failed: 0x{rc:08x}",
                        self.hotplug_base_gpa + rs as u64
                    );
                }
            }
        }

        pub fn enable_dirty_log(&self) -> Result<(), String> {
            let mut meta = self.meta.lock().map_err(|_| "meta poisoned".to_string())?;
            meta.dirty_logging = true;
            meta.dirty_4k_bitmap.fill(false);
            meta.hotplug_dirty_4k.fill(false);
            self.apply_prot_runs(&mut meta, HV_MEMORY_READ | HV_MEMORY_EXEC);
            self.apply_hotplug_prot(&meta, HV_MEMORY_READ | HV_MEMORY_EXEC);
            Ok(())
        }

        pub fn disable_dirty_log(&self) -> Result<(), String> {
            let mut meta = self.meta.lock().map_err(|_| "meta poisoned".to_string())?;
            meta.dirty_logging = false;
            self.apply_prot_runs(&mut meta, HV_MEMORY_RWX);
            self.apply_hotplug_prot(&meta, HV_MEMORY_RWX);
            Ok(())
        }

        pub fn mark_dirty_and_unprotect(&self, ipa: u64) -> Result<(), String> {
            let aligned_ipa = ipa & !0xfff;
            let (_, off, is_hp) = self.gpa_to_ptr_off(aligned_ipa, 4096)?;
            let mut meta = self.meta.lock().map_err(|_| "meta poisoned".to_string())?;
            let step = self.ipa_granule_bytes as usize;
            let aligned_off = (off / step) * step;
            let base_gpa = if is_hp {
                self.hotplug_base_gpa
            } else {
                self.ram_base_gpa
            };
            if is_hp {
                let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
                let b_idx = aligned_off / bs;
                if !meta.hotplug_plugged_2m.get(b_idx).copied().unwrap_or(false) {
                    return Err(format!("hotplug GPA 0x{aligned_ipa:x} is not plugged"));
                }
            }
            // SAFETY: Unprotects the enclosing IPA granule to RWX after recording dirty 4K pages.
            check_hv(
                "hv_vm_protect(rw)",
                unsafe { hv_vm_protect(base_gpa + aligned_off as u64, step, HV_MEMORY_RWX) },
            )?;
            if is_hp {
                for i in (aligned_off / 4096)..((aligned_off + step) / 4096) {
                    if let Some(slot) = meta.hotplug_dirty_4k.get_mut(i) {
                        *slot = true;
                    }
                }
            } else {
                for i in (aligned_off / 4096)..((aligned_off + step) / 4096) {
                    meta.subpage_prot[i] = HV_MEMORY_RWX as u8;
                    meta.dirty_4k_bitmap[i] = true;
                }
            }
            Ok(())
        }

        pub fn take_dirty_4kb_pages(&self) -> Result<Vec<u64>, String> {
            let mut meta = self.meta.lock().map_err(|_| "meta poisoned".to_string())?;
            let mut out = Vec::new();
            let mut hp_rearm_offsets = Vec::new();
            let step = self.ipa_granule_bytes as usize;
            let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
            for (idx, dirty) in meta.dirty_4k_bitmap.iter_mut().enumerate() {
                if *dirty {
                    *dirty = false;
                    let gpa = self.ram_base_gpa + (idx as u64) * 4096;
                    out.push(gpa);
                }
            }
            let mut base_rearm_offsets = Vec::new();
            if meta.dirty_logging {
                for gpa in &out {
                    let off = (gpa - self.ram_base_gpa) as usize;
                    let aligned_off = (off / step) * step;
                    let p0 = aligned_off / 4096;
                    let p1 = (aligned_off + step) / 4096;
                    let any_evicted = (p0..p1).any(|i| meta.subpage_prot[i] == 0);
                    if !any_evicted {
                        base_rearm_offsets.push(aligned_off);
                    }
                }
            }
            let RamMeta {
                hotplug_dirty_4k,
                hotplug_plugged_2m,
                dirty_logging,
                ..
            } = &mut *meta;
            let hp_dirty_logging = *dirty_logging;
            for (idx, dirty) in hotplug_dirty_4k.iter_mut().enumerate() {
                if *dirty {
                    *dirty = false;
                    let off = idx * 4096;
                    let b_idx = off / bs;
                    if hotplug_plugged_2m.get(b_idx).copied().unwrap_or(false) {
                        out.push(self.hotplug_base_gpa + off as u64);
                        if hp_dirty_logging {
                            hp_rearm_offsets.push((off / step) * step);
                        }
                    }
                }
            }
            if meta.dirty_logging {
                for (rs, rlen) in coalesce_aligned_runs(&base_rearm_offsets, step) {
                    // SAFETY: Re-arms write protection for next dirty round on contiguous aligned span.
                    let rc = unsafe {
                        hv_vm_protect(
                            self.ram_base_gpa + rs as u64,
                            rlen,
                            HV_MEMORY_READ | HV_MEMORY_EXEC,
                        )
                    };
                    if rc == HV_SUCCESS {
                        meta.subpage_prot[rs / 4096..((rs + rlen) / 4096)]
                            .fill((HV_MEMORY_READ | HV_MEMORY_EXEC) as u8);
                    } else {
                        eprintln!(
                            "core.vmm hvf take_dirty rearm hv_vm_protect(0x{:x}, len=0x{rlen:x}) failed: 0x{rc:08x}",
                            self.ram_base_gpa + rs as u64
                        );
                    }
                }
                for (rs, rlen) in coalesce_aligned_runs(&hp_rearm_offsets, step) {
                    // SAFETY: Re-arms write protection on plugged hotplug span.
                    let rc = unsafe {
                        hv_vm_protect(
                            self.hotplug_base_gpa + rs as u64,
                            rlen,
                            HV_MEMORY_READ | HV_MEMORY_EXEC,
                        )
                    };
                    if rc != HV_SUCCESS {
                        eprintln!(
                            "core.vmm hvf hotplug take_dirty rearm hv_vm_protect(0x{:x}, len=0x{rlen:x}) failed: 0x{rc:08x}",
                            self.hotplug_base_gpa + rs as u64
                        );
                    }
                }
            }
            Ok(out)
        }

        /// Evict one `4 KiB` sub-page; reclaims enclosing `16 KiB` XNU host page ONLY when all
        /// four `4 KiB` sub-pages have been cleared (`hv_vm_protect(..., 0)` + `hv_vm_unmap`).
        pub fn evict_4kb_subpage(&self, gpa: u64) -> Result<bool, String> {
            let sub_gpa = gpa & !0xfff;
            let off = self.gpa_to_off(sub_gpa, 4096)?;
            let sub_idx = off / 4096;
            let mut meta = self.meta.lock().map_err(|_| "meta poisoned".to_string())?;
            if self.ipa_granule_bytes == 4096 {
                check_hv(
                    "hv_vm_protect(0)",
                    // SAFETY: Valid 4 KiB-aligned guest IPA when HV_IPA_GRANULE_4KB is active.
                    unsafe { hv_vm_protect(sub_gpa, 4096, 0) },
                )?;
            }
            meta.subpage_prot[sub_idx] = 0;

            let host_idx = off / 16_384;
            let base_sub = host_idx * 4;
            let all_cleared = (base_sub..base_sub + 4).all(|i| meta.subpage_prot[i] == 0);
            if all_cleared && meta.host_16k_mapped[host_idx] {
                let host_gpa = self.ram_base_gpa + (host_idx as u64) * 16_384;
                let host_ptr = unsafe { self.ram_ptr.add(host_idx * 16_384) };
                // SAFETY: All four 4 KiB sub-pages are cleared; safe to unmap & mark reusable.
                check_hv(
                    "hv_vm_unmap(16k)",
                    unsafe { hv_vm_unmap(host_gpa, 16_384) },
                )?;
                let _ = unsafe { libc::madvise(host_ptr.cast(), 16_384, libc::MADV_FREE_REUSABLE) };
                meta.host_16k_mapped[host_idx] = false;
                return Ok(true);
            }
            Ok(false)
        }

        /// Fault in a previously evicted `4 KiB` sub-page, remapping its enclosing `16 KiB` host
        /// page (`MADV_FREE_REUSE` + `hv_vm_map`) while preserving sibling protections.
        pub fn fault_in_4kb_subpage(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
            if data.len() != 4096 {
                return Err("fault_in_4kb_subpage expects 4096 bytes".into());
            }
            let sub_gpa = gpa & !0xfff;
            let off = self.gpa_to_off(sub_gpa, 4096)?;
            let sub_idx = off / 4096;
            let host_idx = off / 16_384;
            let mut meta = self.meta.lock().map_err(|_| "meta poisoned".to_string())?;
            if !meta.host_16k_mapped[host_idx] {
                let host_off = host_idx * 16_384;
                let host_gpa = self.ram_base_gpa + host_off as u64;
                let host_ptr = unsafe { self.ram_ptr.add(host_off) };
                let _ = unsafe { libc::madvise(host_ptr.cast(), 16_384, libc::MADV_FREE_REUSE) };
                let init_prot = if self.ipa_granule_bytes == 4096 {
                    0
                } else {
                    HV_MEMORY_RWX
                };
                // SAFETY: Re-maps valid 16 KiB-aligned anonymous mmap page back into guest IPA space.
                check_hv(
                    "hv_vm_map(16k-reuse)",
                    unsafe { hv_vm_map(host_ptr.cast(), host_gpa, 16_384, init_prot) },
                )?;
                meta.host_16k_mapped[host_idx] = true;
            }
            // SAFETY: Bounds checked above.
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), self.ram_ptr.add(off), 4096);
            }
            meta.subpage_prot[sub_idx] = HV_MEMORY_RWX as u8;
            if self.ipa_granule_bytes == 4096 {
                check_hv(
                    "hv_vm_protect(4k-rwx)",
                    unsafe { hv_vm_protect(sub_gpa, 4096, HV_MEMORY_RWX) },
                )?;
            }
            Ok(())
        }

        /// Evict the whole IPA granule that holds `gpa`: one `4 KiB` page when the VM has `4 KiB` granules, else the four sub-pages of a `16 KiB` granule, of which the last takes the `16 KiB` host page away. A part of a `16 KiB` granule cannot be unmapped alone, so a granule is never left half out.
        pub fn evict_granule(&self, gpa: u64) -> Result<(), String> {
            let granule = self.ipa_granule_bytes;
            let base = gpa & !(granule - 1);
            for sub in 0..granule / 4096 {
                self.evict_4kb_subpage(base + sub * 4096)?;
            }
            Ok(())
        }

        /// Put the whole content of an evicted IPA granule back, `data` being the granule.
        ///
        /// With `16 KiB` granules the page is filled in the host mapping before `hv_vm_map` gives it to the guest, so no vCPU sees a granule of which only some sub-pages are back. Errors when `data` is not exactly one granule or the granule is mapped already.
        pub fn fault_in_granule(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
            let granule = self.ipa_granule_bytes;
            if data.len() as u64 != granule {
                return Err(format!("fault_in_granule expects {granule} bytes, got {}", data.len()));
            }
            if granule == 4096 {
                return self.fault_in_4kb_subpage(gpa, data);
            }
            let base = gpa & !(granule - 1);
            let off = self.gpa_to_off(base, granule as usize)?;
            let host_idx = off / 16_384;
            let mut meta = self.meta.lock().map_err(|_| "meta poisoned".to_string())?;
            if meta.host_16k_mapped[host_idx] {
                return Err(format!("granule 0x{base:x} is mapped already"));
            }
            // SAFETY: `off` is a 16 KiB-aligned offset inside the guest RAM mapping, checked above.
            let host_ptr = unsafe { self.ram_ptr.add(off) };
            // SAFETY: Marks the evicted host page reusable before it is written.
            let _ = unsafe { libc::madvise(host_ptr.cast(), 16_384, libc::MADV_FREE_REUSE) };
            // SAFETY: `data` is 16 KiB and the destination is the host page of this granule.
            unsafe { ptr::copy_nonoverlapping(data.as_ptr(), host_ptr, 16_384) };
            // SAFETY: Re-maps the filled host page into guest IPA space.
            check_hv(
                "hv_vm_map(16k-granule)",
                unsafe { hv_vm_map(host_ptr.cast(), base, 16_384, HV_MEMORY_RWX) },
            )?;
            meta.host_16k_mapped[host_idx] = true;
            meta.subpage_prot[host_idx * 4..host_idx * 4 + 4].fill(HV_MEMORY_RWX as u8);
            Ok(())
        }

        pub fn set_spi(&self, intid: u32, level: bool) -> Result<(), String> {
            // SAFETY: Thread-safe Hypervisor.framework SPI assertion call for INTID >= 32.
            check_hv("hv_gic_set_spi", unsafe { hv_gic_set_spi(intid, level) })
        }

        pub fn save_gic_dist(&self) -> Result<GicV3Snapshot, String> {
            let get_d = |reg: u32| -> Result<u64, String> {
                let mut v = 0u64;
                check_hv("hv_gic_get_distributor_reg", unsafe {
                    hv_gic_get_distributor_reg(reg, &mut v)
                })?;
                Ok(v)
            };
            let ctlr = get_d(GICD_CTLR)? as u32;
            let mut igroupr = Vec::with_capacity(4);
            let mut isenabler = Vec::with_capacity(4);
            let mut ispendr = Vec::with_capacity(4);
            let mut isactiver = Vec::with_capacity(4);
            for i in 0..4u32 {
                igroupr.push(get_d(GICD_IGROUPR1 + i * 4)? as u32);
                isenabler.push(get_d(GICD_ISENABLER1 + i * 4)? as u32);
                ispendr.push(get_d(GICD_ISPENDR1 + i * 4)? as u32);
                isactiver.push(get_d(GICD_ISACTIVER1 + i * 4)? as u32);
            }
            let mut ipriorityr = Vec::with_capacity(32);
            for i in 0..32u32 {
                ipriorityr.push(get_d(GICD_IPRIORITYR8 + i * 4)? as u32);
            }
            let mut icfgr = Vec::with_capacity(8);
            for i in 0..8u32 {
                icfgr.push(get_d(GICD_ICFGR2 + i * 4)? as u32);
            }
            let mut irouter = Vec::with_capacity(128);
            for i in 0..128u32 {
                irouter.push(get_d(GICD_IROUTER32 + i * 8)?);
            }
            Ok(GicV3Snapshot {
                gicd_ctlr: ctlr,
                gicd_igroupr: igroupr,
                gicd_isenabler: isenabler,
                gicd_ispendr: ispendr,
                gicd_isactiver: isactiver,
                gicd_ipriorityr: ipriorityr,
                gicd_icfgr: icfgr,
                gicd_irouter: irouter,
                spi_line_levels: vec![0; 4],
                redistributors: Vec::new(),
                icc: Vec::new(),
            })
        }

        pub fn restore_gic_dist(&self, snap: &GicV3Snapshot) -> Result<(), String> {
            let set_d = |name: &str, reg: u32, v: u64| {
                if let Err(e) = check_hv(name, unsafe { hv_gic_set_distributor_reg(reg, v) }) {
                    eprintln!("core.vmm hvf restore_gic_dist({name}, 0x{reg:x}): {e}");
                }
            };
            for (i, &w) in snap.gicd_igroupr.iter().take(4).enumerate() {
                set_d("GICD_IGROUPR", GICD_IGROUPR1 + (i as u32) * 4, u64::from(w));
            }
            for (i, &w) in snap.gicd_ipriorityr.iter().take(32).enumerate() {
                set_d("GICD_IPRIORITYR", GICD_IPRIORITYR8 + (i as u32) * 4, u64::from(w));
            }
            for (i, &w) in snap.gicd_icfgr.iter().take(8).enumerate() {
                set_d("GICD_ICFGR", GICD_ICFGR2 + (i as u32) * 4, u64::from(w));
            }
            for (i, &w) in snap.gicd_irouter.iter().take(128).enumerate() {
                set_d("GICD_IROUTER", GICD_IROUTER32 + (i as u32) * 8, w);
            }
            for (i, &w) in snap.gicd_isenabler.iter().take(4).enumerate() {
                set_d("GICD_ISENABLER", GICD_ISENABLER1 + (i as u32) * 4, u64::from(w));
            }
            for (i, &w) in snap.gicd_isactiver.iter().take(4).enumerate() {
                set_d("GICD_ISACTIVER", GICD_ISACTIVER1 + (i as u32) * 4, u64::from(w));
            }
            for (i, &w) in snap.gicd_ispendr.iter().take(4).enumerate() {
                set_d("GICD_ISPENDR", GICD_ISPENDR1 + (i as u32) * 4, u64::from(w));
            }
            // Ensure EnableGrp1 (bit 0) | EnableGrp1A (bit 1) | ARE_NS (bit 4) stay enabled on HVF.
            set_d("GICD_CTLR", GICD_CTLR, u64::from(snap.gicd_ctlr | 0x13));
            for (wi, &word) in snap.spi_line_levels.iter().take(4).enumerate() {
                for bit in 0..32u32 {
                    if (word >> bit) & 1 != 0 {
                        let _ = self.set_spi(32 + (wi as u32) * 32 + bit, true);
                    }
                }
            }
            Ok(())
        }

        pub fn exit_vcpus(&self, vcpu_handles: &[u64]) -> Result<(), String> {
            if vcpu_handles.is_empty() {
                return Ok(());
            }
            let mut copy = vcpu_handles.to_vec();
            check_hv("hv_vcpus_exit", unsafe {
                hv_vcpus_exit(copy.as_mut_ptr(), copy.len() as u32)
            })
        }
    }

    impl Drop for HvfArm64Vm {
        fn drop(&mut self) {
            // SAFETY: Unmaps and releases the owned guest RAM and hotplug regions and destroys the HVF VM.
            unsafe {
                if !self.hotplug_ptr.is_null() {
                    let _ = hv_vm_unmap(self.hotplug_base_gpa, self.hotplug_len);
                }
                let _ = hv_vm_unmap(self.ram_base_gpa, self.ram_len);
                let read_only = self.read_only.get_mut().map(std::mem::take).unwrap_or_default();
                for &(gpa, _, len) in &read_only {
                    let _ = hv_vm_unmap(gpa, len);
                }
                let _ = hv_vm_destroy();
                if !self.hotplug_ptr.is_null() {
                    let _ = libc::munmap(self.hotplug_ptr.cast(), self.hotplug_len);
                }
                let _ = libc::munmap(self.ram_ptr.cast(), self.ram_len);
                for (_, mapped, len) in read_only {
                    let _ = libc::munmap(mapped as *mut c_void, len);
                }
            }
        }
    }

    /// One HVF vCPU handle bound to the calling OS thread.
    pub struct HvfArm64Vcpu {
        vcpu: u64,
        exit_ptr: *mut HvVcpuExit,
        vcpu_index: u32,
        maskable: HvfMaskableIdRegs,
    }

    impl HvfArm64Vcpu {
        pub fn create(vcpu_index: u32, baseline: Option<&Arm64FeatureBaseline>) -> Result<Self, String> {
            let maskable = hvf_maskable_id_regs(&macos_version()?)?;
            let mut vcpu = 0u64;
            let mut exit_ptr: *mut HvVcpuExit = ptr::null_mut();
            // SAFETY: Creates one vCPU on the current thread inside the process-wide HVF VM.
            check_hv("hv_vcpu_create", unsafe {
                hv_vcpu_create(&mut vcpu, &mut exit_ptr, ptr::null_mut())
            })?;
            let me = Self {
                vcpu,
                exit_ptr,
                vcpu_index,
                maskable,
            };
            // Set canonical KVM-compatible MPIDR_EL1 affinity (16 vCPUs per Aff0 cluster).
            let _ = me.set_sys_reg(
                HV_SYS_REG_MPIDR_EL1,
                0x8000_0000 | fabric_schema::arm64_state::arm64_vcpu_mpidr_aff(vcpu_index),
            );
            if let Some(b) = baseline {
                me.apply_feature_baseline(b)?;
            }
            Ok(me)
        }

        /// Hide what `reg` names from the guest, or fail.
        fn clear_id_reg(&self, reg: u32) -> Result<(), String> {
            if self.get_sys_reg(reg)? == 0 {
                return Ok(());
            }
            self.set_sys_reg(reg, 0)?;
            match self.get_sys_reg(reg)? {
                0 => Ok(()),
                left => Err(format!("hv_vcpu_set_sys_reg(0x{reg:x}, 0) left 0x{left:x}")),
            }
        }

        /// What the guest of this vCPU sees of the features that the framework does not trap.
        pub fn untrapped_features(&self) -> Result<UntrappedFeatures, String> {
            let late = if self.maskable.late {
                Some(LateIdRegs {
                    id_aa64isar2_el1: self.get_sys_reg(HV_SYS_REG_ID_AA64ISAR2_EL1)?,
                    id_aa64pfr2_el1: self.get_sys_reg(HV_SYS_REG_ID_AA64PFR2_EL1)?,
                    id_aa64mmfr3_el1: self.get_sys_reg(HV_SYS_REG_ID_AA64MMFR3_EL1)?,
                    id_aa64mmfr4_el1: self.get_sys_reg(HV_SYS_REG_ID_AA64MMFR4_EL1)?,
                })
            } else {
                None
            };
            Ok(UntrappedFeatures::new(self.get_sys_reg(HV_SYS_REG_ID_AA64PFR1_EL1)?, late))
        }

        pub fn raw_handle(&self) -> u64 {
            self.vcpu
        }

        /// Set each field of the register that the framework lets the VMM choose. [`Self::untrapped_features`] tells what came of it for the fields that decide where the guest may move.
        fn apply_id_reg_nibblewise(&self, reg: u32, target: u64) -> Result<(), String> {
            if self.set_sys_reg(reg, target).is_ok() {
                return Ok(());
            }
            let mut cur = self.get_sys_reg(reg)?;
            for i in 0..16u32 {
                let shift = i * 4;
                let mask = 0xfu64 << shift;
                if (cur & mask) != (target & mask) {
                    let cand = (cur & !mask) | (target & mask);
                    if self.set_sys_reg(reg, cand).is_ok() {
                        cur = cand;
                    }
                }
            }
            Ok(())
        }

        pub fn apply_feature_baseline(&self, b: &Arm64FeatureBaseline) -> Result<(), String> {
            let sve = (self.get_sys_reg(HV_SYS_REG_ID_AA64PFR0_EL1)? >> 32) & 0xf;
            let sme = (self.get_sys_reg(HV_SYS_REG_ID_AA64PFR1_EL1)? >> 24) & 0xf;
            if self.maskable.sve_and_sme && (sve != 0 || sme != 0) {
                self.clear_id_reg(HV_SYS_REG_ID_AA64ZFR0_EL1)?;
                self.clear_id_reg(HV_SYS_REG_ID_AA64SMFR0_EL1)?;
            }
            if self.maskable.late {
                for reg in [
                    HV_SYS_REG_ID_AA64ISAR2_EL1,
                    HV_SYS_REG_ID_AA64PFR2_EL1,
                    HV_SYS_REG_ID_AA64MMFR3_EL1,
                    HV_SYS_REG_ID_AA64MMFR4_EL1,
                ] {
                    self.clear_id_reg(reg)?;
                }
            }
            self.apply_id_reg_nibblewise(HV_SYS_REG_ID_AA64PFR0_EL1, b.id_aa64pfr0_el1)?;
            self.apply_id_reg_nibblewise(HV_SYS_REG_ID_AA64PFR1_EL1, b.id_aa64pfr1_el1)?;
            self.apply_id_reg_nibblewise(HV_SYS_REG_ID_AA64ISAR0_EL1, b.id_aa64isar0_el1)?;
            self.apply_id_reg_nibblewise(HV_SYS_REG_ID_AA64ISAR1_EL1, b.id_aa64isar1_el1)?;
            self.apply_id_reg_nibblewise(HV_SYS_REG_ID_AA64MMFR0_EL1, b.id_aa64mmfr0_el1)?;
            self.apply_id_reg_nibblewise(HV_SYS_REG_ID_AA64MMFR1_EL1, b.id_aa64mmfr1_el1)?;
            self.apply_id_reg_nibblewise(HV_SYS_REG_ID_AA64MMFR2_EL1, b.id_aa64mmfr2_el1)?;
            self.apply_id_reg_nibblewise(HV_SYS_REG_ID_AA64DFR0_EL1, b.id_aa64dfr0_el1)?;
            Ok(())
        }

        pub fn get_reg(&self, reg: u32) -> Result<u64, String> {
            let mut val = 0u64;
            check_hv("hv_vcpu_get_reg", unsafe {
                hv_vcpu_get_reg(self.vcpu, reg, &mut val)
            })?;
            Ok(val)
        }

        pub fn set_reg(&self, reg: u32, val: u64) -> Result<(), String> {
            if reg == 31 {
                return self.set_pc(val);
            }
            check_hv("hv_vcpu_set_reg", unsafe {
                hv_vcpu_set_reg(self.vcpu, reg, val)
            })
        }

        pub fn get_pc(&self) -> Result<u64, String> {
            self.get_reg(HV_REG_PC)
        }

        pub fn set_pc(&self, pc: u64) -> Result<(), String> {
            check_hv("hv_vcpu_set_reg(PC)", unsafe {
                hv_vcpu_set_reg(self.vcpu, HV_REG_PC, pc)
            })
        }

        pub fn set_cpsr(&self, cpsr: u64) -> Result<(), String> {
            check_hv("hv_vcpu_set_reg(CPSR)", unsafe {
                hv_vcpu_set_reg(self.vcpu, HV_REG_CPSR, cpsr)
            })
        }

        pub fn get_sys_reg(&self, reg: u32) -> Result<u64, String> {
            let mut val = 0u64;
            check_hv("hv_vcpu_get_sys_reg", unsafe {
                hv_vcpu_get_sys_reg(self.vcpu, reg, &mut val)
            })?;
            Ok(val)
        }

        pub fn set_sys_reg(&self, reg: u32, val: u64) -> Result<(), String> {
            check_hv("hv_vcpu_set_sys_reg", unsafe {
                hv_vcpu_set_sys_reg(self.vcpu, reg, val)
            })
        }

        pub fn advance_pc_4(&self) -> Result<(), String> {
            let pc = self.get_pc()?;
            self.set_pc(pc.wrapping_add(4))
        }

        pub fn run_once(&self, vm: &HvfArm64Vm) -> Result<HvfVcpuExitEvent, String> {
            check_hv("hv_vcpu_run", unsafe { hv_vcpu_run(self.vcpu) })?;
            // SAFETY: `exit_ptr` is owned by this vCPU and valid until `hv_vcpu_destroy`.
            let exit = unsafe { *self.exit_ptr };
            match exit.reason {
                HV_EXIT_REASON_CANCELED => Ok(HvfVcpuExitEvent::Canceled),
                HV_EXIT_REASON_VTIMER_ACTIVATED => {
                    let _ = unsafe { hv_vcpu_set_vtimer_mask(self.vcpu, false) };
                    Ok(HvfVcpuExitEvent::VTimerActivated)
                }
                HV_EXIT_REASON_EXCEPTION => {
                    let esr = exit.exception.syndrome;
                    let ec = (esr >> 26) & 0x3f;
                    let ipa = exit.exception.physical_address;
                    match ec {
                        0x24 => {
                            if vm.is_subpage_evicted(ipa) {
                                return Ok(HvfVcpuExitEvent::RemotePageFault { ipa });
                            }
                            let is_base_ram = ipa >= vm.ram_base_gpa()
                                && ipa < vm.ram_base_gpa() + (vm.ram_len() as u64);
                            let is_hotplug_ram = vm.hotplug_len() > 0
                                && ipa >= vm.hotplug_base_gpa()
                                && ipa < vm.hotplug_base_gpa() + (vm.hotplug_len() as u64);
                            let is_ram = is_base_ram || is_hotplug_ram;
                            let wnr = (esr >> 6) & 1 != 0;
                            let dfsc = esr & 0x3f;
                            let is_perm_fault = (0x0c..=0x0f).contains(&dfsc);
                            if is_ram && (wnr || is_perm_fault) && vm.is_dirty_logging() {
                                return Ok(HvfVcpuExitEvent::DirtyWriteFault { ipa });
                            }
                            let sas = (esr >> 22) & 3;
                            let len = 1usize << sas;
                            let sse = (esr >> 21) & 1 != 0;
                            let srt = ((esr >> 16) & 0x1f) as u32;
                            if wnr {
                                let val = if srt == 31 { 0 } else { self.get_reg(srt)? };
                                Ok(HvfVcpuExitEvent::MmioWrite { ipa, len, srt, val })
                            } else {
                                Ok(HvfVcpuExitEvent::MmioRead { ipa, len, srt, sse })
                            }
                        }
                        0x16 => Ok(HvfVcpuExitEvent::Hvc {
                            imm: (esr & 0xffff) as u16,
                        }),
                        0x01 => Ok(HvfVcpuExitEvent::Wfi),
                        0x18 => {
                            let is_write = (esr & 1) == 0;
                            let rt = ((esr >> 5) & 0x1f) as u32;
                            Ok(HvfVcpuExitEvent::SysRegTrap { is_write, rt })
                        }
                        _ => Err(format!(
                            "unexpected HVF exception EC=0x{ec:02x} ESR=0x{esr:016x} IPA=0x{ipa:x} PC=0x{:x}",
                            self.get_pc().unwrap_or(0)
                        )),
                    }
                }
                other => Ok(HvfVcpuExitEvent::Unknown(other)),
            }
        }

        pub fn save_state(&self, powered_on: bool) -> Result<Arm64VcpuState, String> {
            let mut x = Vec::with_capacity(31);
            for i in 0..31u32 {
                x.push(self.get_reg(i)?);
            }
            let mut v_regs = Vec::with_capacity(512);
            for i in 0..32u32 {
                let mut q = [0u8; 16];
                check_hv("hv_vcpu_get_simd_fp_reg", unsafe {
                    hv_vcpu_get_simd_fp_reg(self.vcpu, i, q.as_mut_ptr())
                })?;
                v_regs.extend_from_slice(&q);
            }
            Ok(Arm64VcpuState {
                vcpu_index: self.vcpu_index,
                powered_on,
                x,
                sp_el0: self.get_sys_reg(HV_SYS_REG_SP_EL0)?,
                sp_el1: self.get_sys_reg(HV_SYS_REG_SP_EL1)?,
                pc: self.get_pc()?,
                pstate: self.get_reg(HV_REG_CPSR)?,
                elr_el1: self.get_sys_reg(HV_SYS_REG_ELR_EL1)?,
                spsr_el1: self.get_sys_reg(HV_SYS_REG_SPSR_EL1)?,
                v_regs,
                fpcr: self.get_reg(HV_REG_FPCR)?,
                fpsr: self.get_reg(HV_REG_FPSR)?,
                sctlr_el1: self.get_sys_reg(HV_SYS_REG_SCTLR_EL1)?,
                actlr_el1: self.get_sys_reg(HV_SYS_REG_ACTLR_EL1).unwrap_or(0),
                cpacr_el1: self.get_sys_reg(HV_SYS_REG_CPACR_EL1)?,
                ttbr0_el1: self.get_sys_reg(HV_SYS_REG_TTBR0_EL1)?,
                ttbr1_el1: self.get_sys_reg(HV_SYS_REG_TTBR1_EL1)?,
                tcr_el1: self.get_sys_reg(HV_SYS_REG_TCR_EL1)?,
                esr_el1: self.get_sys_reg(HV_SYS_REG_ESR_EL1)?,
                far_el1: self.get_sys_reg(HV_SYS_REG_FAR_EL1)?,
                par_el1: self.get_sys_reg(HV_SYS_REG_PAR_EL1)?,
                mair_el1: self.get_sys_reg(HV_SYS_REG_MAIR_EL1)?,
                amair_el1: self.get_sys_reg(HV_SYS_REG_AMAIR_EL1)?,
                vbar_el1: self.get_sys_reg(HV_SYS_REG_VBAR_EL1)?,
                contextidr_el1: self.get_sys_reg(HV_SYS_REG_CONTEXTIDR_EL1)?,
                tpidr_el0: self.get_sys_reg(HV_SYS_REG_TPIDR_EL0)?,
                tpidrro_el0: self.get_sys_reg(HV_SYS_REG_TPIDRRO_EL0)?,
                tpidr_el1: self.get_sys_reg(HV_SYS_REG_TPIDR_EL1)?,
                cntkctl_el1: self.get_sys_reg(HV_SYS_REG_CNTKCTL_EL1)?,
                csselr_el1: self.get_sys_reg(HV_SYS_REG_CSSELR_EL1)?,
                mdscr_el1: self.get_sys_reg(HV_SYS_REG_MDSCR_EL1)?,
                afsr0_el1: self.get_sys_reg(HV_SYS_REG_AFSR0_EL1)?,
                afsr1_el1: self.get_sys_reg(HV_SYS_REG_AFSR1_EL1)?,
                mpidr_el1: self.get_sys_reg(HV_SYS_REG_MPIDR_EL1)?,
                midr_el1: self.get_sys_reg(HV_SYS_REG_MIDR_EL1)?,
                cntv_ctl_el0: self.get_sys_reg(HV_SYS_REG_CNTV_CTL_EL0)?,
                cntv_cval_el0: self.get_sys_reg(HV_SYS_REG_CNTV_CVAL_EL0)?,
                cntvct_el0: Some(host_counter().wrapping_sub(self.counter_offset()?)),
            })
        }

        /// What `CNTVCT_EL0` of this vCPU is behind [`host_counter`].
        pub fn counter_offset(&self) -> Result<u64, String> {
            let mut offset = 0u64;
            // SAFETY: `offset` is writable, and this is the thread of the vCPU.
            check_hv("hv_vcpu_get_vtimer_offset", unsafe { hv_vcpu_get_vtimer_offset(self.vcpu, &mut offset) })?;
            Ok(offset)
        }

        /// Set [`Self::counter_offset`]. Every vCPU of a VM needs the same, since the framework keeps one for each and the guest expects one counter.
        pub fn set_counter_offset(&self, offset: u64) -> Result<(), String> {
            // SAFETY: This is the thread of the vCPU.
            check_hv("hv_vcpu_set_vtimer_offset", unsafe { hv_vcpu_set_vtimer_offset(self.vcpu, offset) })
        }

        /// Give the vCPU its saved state. The counter is not part of it: [`Self::set_counter_offset`] comes first.
        pub fn restore_state(&self, st: &Arm64VcpuState) -> Result<(), String> {
            for (i, &val) in st.x.iter().take(31).enumerate() {
                self.set_reg(i as u32, val)?;
            }
            for i in 0..32usize {
                if (i + 1) * 16 <= st.v_regs.len() {
                    let mut q = [0u8; 16];
                    q.copy_from_slice(&st.v_regs[i * 16..(i + 1) * 16]);
                    check_hv(
                        "hv_vcpu_set_simd_fp_reg",
                        call_hv_vcpu_set_simd_fp_reg(self.vcpu, i as u32, &q),
                    )?;
                }
            }
            self.set_pc(st.pc)?;
            self.set_cpsr(st.pstate)?;
            let _ = unsafe { hv_vcpu_set_reg(self.vcpu, HV_REG_FPCR, st.fpcr) };
            let _ = unsafe { hv_vcpu_set_reg(self.vcpu, HV_REG_FPSR, st.fpsr) };
            self.set_sys_reg(HV_SYS_REG_SP_EL0, st.sp_el0)?;
            self.set_sys_reg(HV_SYS_REG_SP_EL1, st.sp_el1)?;
            self.set_sys_reg(HV_SYS_REG_ELR_EL1, st.elr_el1)?;
            self.set_sys_reg(HV_SYS_REG_SPSR_EL1, st.spsr_el1)?;
            self.set_sys_reg(HV_SYS_REG_SCTLR_EL1, st.sctlr_el1)?;
            let _ = self.set_sys_reg(HV_SYS_REG_ACTLR_EL1, st.actlr_el1);
            self.set_sys_reg(HV_SYS_REG_CPACR_EL1, st.cpacr_el1)?;
            self.set_sys_reg(HV_SYS_REG_TTBR0_EL1, st.ttbr0_el1)?;
            self.set_sys_reg(HV_SYS_REG_TTBR1_EL1, st.ttbr1_el1)?;
            self.set_sys_reg(HV_SYS_REG_TCR_EL1, st.tcr_el1)?;
            self.set_sys_reg(HV_SYS_REG_ESR_EL1, st.esr_el1)?;
            self.set_sys_reg(HV_SYS_REG_FAR_EL1, st.far_el1)?;
            self.set_sys_reg(HV_SYS_REG_PAR_EL1, st.par_el1)?;
            self.set_sys_reg(HV_SYS_REG_MAIR_EL1, st.mair_el1)?;
            self.set_sys_reg(HV_SYS_REG_AMAIR_EL1, st.amair_el1)?;
            self.set_sys_reg(HV_SYS_REG_VBAR_EL1, st.vbar_el1)?;
            self.set_sys_reg(HV_SYS_REG_CONTEXTIDR_EL1, st.contextidr_el1)?;
            self.set_sys_reg(HV_SYS_REG_TPIDR_EL0, st.tpidr_el0)?;
            self.set_sys_reg(HV_SYS_REG_TPIDRRO_EL0, st.tpidrro_el0)?;
            self.set_sys_reg(HV_SYS_REG_TPIDR_EL1, st.tpidr_el1)?;
            self.set_sys_reg(HV_SYS_REG_CNTKCTL_EL1, st.cntkctl_el1)?;
            self.set_sys_reg(HV_SYS_REG_CSSELR_EL1, st.csselr_el1)?;
            self.set_sys_reg(HV_SYS_REG_MDSCR_EL1, st.mdscr_el1)?;
            self.set_sys_reg(HV_SYS_REG_AFSR0_EL1, st.afsr0_el1)?;
            self.set_sys_reg(HV_SYS_REG_AFSR1_EL1, st.afsr1_el1)?;
            let _ = self.set_sys_reg(HV_SYS_REG_MPIDR_EL1, st.mpidr_el1);
            let _ = self.set_sys_reg(HV_SYS_REG_MIDR_EL1, st.midr_el1);
            self.set_sys_reg(HV_SYS_REG_CNTV_CVAL_EL0, st.cntv_cval_el0)?;
            self.set_sys_reg(HV_SYS_REG_CNTV_CTL_EL0, st.cntv_ctl_el0)?;
            // Unmask vtimer delivery immediately after restoring cross-OS timer state.
            let _ = unsafe { hv_vcpu_set_vtimer_mask(self.vcpu, false) };
            Ok(())
        }

        pub fn save_gic_local(&self) -> Result<(GicV3RedistSnapshot, GicV3IccSnapshot), String> {
            let get_r = |reg: u32| -> Result<u64, String> {
                let mut v = 0u64;
                check_hv("hv_gic_get_redistributor_reg", unsafe {
                    hv_gic_get_redistributor_reg(self.vcpu, reg, &mut v)
                })?;
                Ok(v)
            };
            let mut ipriorityr = Vec::with_capacity(8);
            for i in 0..8u32 {
                ipriorityr.push(get_r(GICR_IPRIORITYR0 + i * 4)? as u32);
            }
            let redist = GicV3RedistSnapshot {
                vcpu_index: self.vcpu_index,
                ctlr: 0,
                waker: 0,
                igroupr0: get_r(GICR_IGROUPR0)? as u32,
                isenabler0: get_r(GICR_ISENABLER0)? as u32,
                ispendr0: get_r(GICR_ISPENDR0)? as u32,
                isactiver0: get_r(GICR_ISACTIVER0)? as u32,
                ipriorityr,
                icfgr0: get_r(GICR_ICFGR0)? as u32,
                icfgr1: get_r(GICR_ICFGR1)? as u32,
            };
            let get_i = |reg: u32| -> u64 {
                let mut v = 0u64;
                let _ = unsafe { hv_gic_get_icc_reg(self.vcpu, reg, &mut v) };
                v
            };
            let icc = GicV3IccSnapshot {
                vcpu_index: self.vcpu_index,
                pmr_el1: get_i(ICC_PMR_EL1),
                bpr0_el1: get_i(ICC_BPR0_EL1),
                bpr1_el1: get_i(ICC_BPR1_EL1),
                ap0r0_el1: get_i(ICC_AP0R0_EL1),
                ap1r0_el1: get_i(ICC_AP1R0_EL1),
                ctlr_el1: get_i(ICC_CTLR_EL1),
                sre_el1: get_i(ICC_SRE_EL1),
                igrpen0_el1: get_i(ICC_IGRPEN0_EL1),
                igrpen1_el1: get_i(ICC_IGRPEN1_EL1),
            };
            Ok((redist, icc))
        }

        pub fn restore_gic_local(
            &self,
            redist: &GicV3RedistSnapshot,
            icc: &GicV3IccSnapshot,
        ) -> Result<(), String> {
            let set_r = |reg: u32, val: u64| {
                let _ = unsafe { hv_gic_set_redistributor_reg(self.vcpu, reg, val) };
            };
            set_r(GICR_IGROUPR0, u64::from(redist.igroupr0));
            for (i, &w) in redist.ipriorityr.iter().take(8).enumerate() {
                set_r(GICR_IPRIORITYR0 + (i as u32) * 4, u64::from(w));
            }
            // Note: HVF treats GICR_ICFGR0 as read-only for SGIs (KVM exports 0xaaaaaaaa),
            // so ignore individual write rejections rather than skipping ISENABLER0 / ICC_*.
            set_r(GICR_ICFGR0, u64::from(redist.icfgr0));
            set_r(GICR_ICFGR1, u64::from(redist.icfgr1));
            set_r(GICR_ISENABLER0, u64::from(redist.isenabler0));
            set_r(GICR_ISACTIVER0, u64::from(redist.isactiver0));
            set_r(GICR_ISPENDR0, u64::from(redist.ispendr0));

            let set_i = |reg: u32, val: u64| {
                let _ = unsafe { hv_gic_set_icc_reg(self.vcpu, reg, val) };
            };
            set_i(ICC_SRE_EL1, icc.sre_el1 | 1);
            set_i(ICC_PMR_EL1, icc.pmr_el1);
            set_i(ICC_BPR0_EL1, icc.bpr0_el1);
            set_i(ICC_BPR1_EL1, icc.bpr1_el1);
            set_i(ICC_AP0R0_EL1, icc.ap0r0_el1);
            set_i(ICC_AP1R0_EL1, icc.ap1r0_el1);
            set_i(ICC_CTLR_EL1, icc.ctlr_el1);
            set_i(ICC_IGRPEN0_EL1, icc.igrpen0_el1);
            set_i(ICC_IGRPEN1_EL1, icc.igrpen1_el1);
            Ok(())
        }
    }

    impl Drop for HvfArm64Vcpu {
        fn drop(&mut self) {
            // SAFETY: Destroys vCPU owned by this struct on its creating thread.
            unsafe {
                let _ = hv_vcpu_destroy(self.vcpu);
            }
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use darwin::{HvfArm64Vcpu, HvfArm64Vm, host_asleep, host_counter};

#[cfg(test)]
mod tests {
    use super::coalesce_aligned_runs;

    #[test]
    fn coalesce_aligned_runs_merges_adjacent_and_dedups() {
        assert!(coalesce_aligned_runs(&[], 4096).is_empty());
        assert!(coalesce_aligned_runs(&[0, 4096], 0).is_empty());

        let runs = coalesce_aligned_runs(
            &[16384, 0, 4096, 4096, 8192, 32768, 36864, 41000],
            4096,
        );
        assert_eq!(runs, vec![(0, 12288), (16384, 4096), (32768, 12288)]);

        let runs_16k = coalesce_aligned_runs(&[0x100, 0x3fff, 0x4000, 0xc000], 16_384);
        assert_eq!(runs_16k, vec![(0, 32_768), (49_152, 16_384)]);
    }
}
