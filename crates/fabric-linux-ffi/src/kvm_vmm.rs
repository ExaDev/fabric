//! Pure-Rust Linux ARM64 `/dev/kvm` + GICv3 backend for `core.vmm` (`M21-1`, `M21-2`).

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
use fabric_schema::arm64_state::{
    Arm64CacheGeometry, Arm64FeatureBaseline, Arm64VcpuState, CORE_VMM_DEVICE_STRIDE, CORE_VMM_GICD_BASE,
    CORE_VMM_GICR_BASE, CORE_VMM_MAX_VCPUS, CORE_VMM_RAM_BASE_GPA, CORE_VMM_VIRTIO_MEM_BASE_GPA,
    CORE_VMM_VIRTIO_MEM_BLOCK_BYTES, GicV3Snapshot,
};
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
use fabric_schema::cpu_abi::{Arm64HostCpu, CTR_IDC, LateIdRegs, UntrappedFeatures, clidr_without_idc};
use fabric_schema::arm64_state::CoreVmmHostProfile;

/// Decoded exit event from one `KVM_RUN` iteration on Linux ARM64.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvmVcpuExitEvent {
    MmioRead {
        ipa: u64,
        len: usize,
    },
    MmioWrite {
        ipa: u64,
        data: [u8; 8],
        len: usize,
    },
    SystemEvent {
        kind: u32,
    },
    Interrupted,
    Unknown,
}

/// Probe Linux ARM64 KVM host profile (`CTR_EL0`, `DCZID_EL0`, `CNTFRQ_EL0`, `ID_AA64*`).
pub fn probe_kvm_host_profile() -> Result<CoreVmmHostProfile, String> {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        linux_arm64::probe_kvm_host_profile_inner()
    }
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
    {
        Err("KvmArm64Vm requires Linux aarch64".to_string())
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod linux_arm64 {
    use super::*;
    use crate::host_identity::host_identity;
    use crate::kvm_uffd::KvmUserfaultfd;
    use crate::kvm_dirty::dirty_bitmap_to_4kb_pages;
    use crate::kvm_vgic::{self, VgicDevice};
    use kvm_bindings::{
        KVM_ARM_VCPU_PSCI_0_2, KVM_DEV_ARM_VGIC_CTRL_INIT, KVM_DEV_ARM_VGIC_GRP_ADDR,
        KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, KVM_DEV_ARM_VGIC_GRP_CTRL, KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
        KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS,
        KVM_DEV_ARM_VGIC_LINE_LEVEL_INFO_SHIFT, KVM_DEV_ARM_VGIC_V3_MPIDR_SHIFT, KVM_MEM_LOG_DIRTY_PAGES, KVM_MEM_READONLY,
        KVM_MP_STATE_RUNNABLE,
        KVM_MP_STATE_STOPPED, KVM_REG_ARM_CORE, KVM_REG_ARM64, KVM_REG_ARM64_SYSREG,
        KVM_REG_ARM64_SYSREG_CRM_MASK, KVM_REG_ARM64_SYSREG_CRM_SHIFT,
        KVM_REG_ARM64_SYSREG_CRN_MASK, KVM_REG_ARM64_SYSREG_CRN_SHIFT,
        KVM_REG_ARM64_SYSREG_OP0_MASK, KVM_REG_ARM64_SYSREG_OP0_SHIFT,
        KVM_REG_ARM64_SYSREG_OP1_MASK, KVM_REG_ARM64_SYSREG_OP1_SHIFT,
        KVM_REG_ARM64_SYSREG_OP2_MASK, KVM_REG_ARM64_SYSREG_OP2_SHIFT, KVM_REG_SIZE_U64,
        KVM_REG_SIZE_U128, KVM_VGIC_V3_ADDR_TYPE_DIST, KVM_VGIC_V3_ADDR_TYPE_REDIST,
        kvm_create_device, kvm_device_attr, kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3, kvm_mp_state,
        kvm_userspace_memory_region, kvm_vcpu_init, VGIC_LEVEL_INFO_LINE_LEVEL,
    };
    use kvm_ioctls::{Cap, DeviceFd, Kvm, VcpuExit, VcpuFd, VmFd};
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, Once};

    const KVM_ARM_IRQ_TYPE_SPI: u32 = 1;
    const KVM_ARM_IRQ_TYPE_SHIFT: u32 = 24;

    // The portable GIC code in `kvm_vgic` carries its own copies of these uapi values.
    const _: () = {
        assert!(kvm_vgic::GRP_DIST_REGS == KVM_DEV_ARM_VGIC_GRP_DIST_REGS);
        assert!(kvm_vgic::GRP_REDIST_REGS == KVM_DEV_ARM_VGIC_GRP_REDIST_REGS);
        assert!(kvm_vgic::GRP_CPU_SYSREGS == KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS);
        assert!(kvm_vgic::GRP_LEVEL_INFO == KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO);
        assert!(kvm_vgic::LEVEL_INFO_SHIFT == KVM_DEV_ARM_VGIC_LINE_LEVEL_INFO_SHIFT);
        assert!(kvm_vgic::LEVEL_INFO_LINE_LEVEL == VGIC_LEVEL_INFO_LINE_LEVEL as u64);
        assert!(kvm_vgic::MPIDR_SHIFT == KVM_DEV_ARM_VGIC_V3_MPIDR_SHIFT);
        assert!(kvm_vgic::SYSREG_OP0_SHIFT == KVM_REG_ARM64_SYSREG_OP0_SHIFT);
        assert!(kvm_vgic::SYSREG_OP1_SHIFT == KVM_REG_ARM64_SYSREG_OP1_SHIFT);
        assert!(kvm_vgic::SYSREG_CRN_SHIFT == KVM_REG_ARM64_SYSREG_CRN_SHIFT);
        assert!(kvm_vgic::SYSREG_CRM_SHIFT == KVM_REG_ARM64_SYSREG_CRM_SHIFT);
        assert!(kvm_vgic::SYSREG_OP2_SHIFT == KVM_REG_ARM64_SYSREG_OP2_SHIFT);
    };

    const fn sys_reg_id(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
        KVM_REG_ARM64
            | KVM_REG_SIZE_U64
            | (KVM_REG_ARM64_SYSREG as u64)
            | ((op0 << KVM_REG_ARM64_SYSREG_OP0_SHIFT) & (KVM_REG_ARM64_SYSREG_OP0_MASK as u64))
            | ((op1 << KVM_REG_ARM64_SYSREG_OP1_SHIFT) & (KVM_REG_ARM64_SYSREG_OP1_MASK as u64))
            | ((crn << KVM_REG_ARM64_SYSREG_CRN_SHIFT) & (KVM_REG_ARM64_SYSREG_CRN_MASK as u64))
            | ((crm << KVM_REG_ARM64_SYSREG_CRM_SHIFT) & (KVM_REG_ARM64_SYSREG_CRM_MASK as u64))
            | ((op2 << KVM_REG_ARM64_SYSREG_OP2_SHIFT) & (KVM_REG_ARM64_SYSREG_OP2_MASK as u64))
    }

    const fn core_reg_id(u64_offset: u64) -> u64 {
        KVM_REG_ARM64 | KVM_REG_SIZE_U64 | (KVM_REG_ARM_CORE as u64) | (u64_offset * 2)
    }

    const CORE_SP_EL1: u64 = core_reg_id(34);
    const CORE_ELR_EL1: u64 = core_reg_id(35);
    const CORE_SPSR_EL1: u64 = core_reg_id(36);

    const fn fp_reg_id(v_index: u64) -> u64 {
        // struct kvm_regs: fp_regs.vregs[0] starts at u32 offset 84 (after user_pt_regs + sp_el1 + elr_el1 + spsr[5]).
        KVM_REG_ARM64 | KVM_REG_SIZE_U128 | (KVM_REG_ARM_CORE as u64) | (84 + v_index * 4)
    }

    const FP_FPSR_ID: u64 = KVM_REG_ARM64 | 0x0020_0000_0000_0000 | (KVM_REG_ARM_CORE as u64) | 212;
    const FP_FPCR_ID: u64 = KVM_REG_ARM64 | 0x0020_0000_0000_0000 | (KVM_REG_ARM_CORE as u64) | 213;

    // Sysreg IDs (ARMv8 architecture encoding)
    const SR_MIDR_EL1: u64 = sys_reg_id(3, 0, 0, 0, 0);
    const SR_MPIDR_EL1: u64 = sys_reg_id(3, 0, 0, 0, 5);
    const SR_ID_AA64PFR0_EL1: u64 = sys_reg_id(3, 0, 0, 4, 0);
    const SR_ID_AA64PFR1_EL1: u64 = sys_reg_id(3, 0, 0, 4, 1);
    const SR_ID_AA64PFR2_EL1: u64 = sys_reg_id(3, 0, 0, 4, 2);
    const SR_ID_AA64DFR0_EL1: u64 = sys_reg_id(3, 0, 0, 5, 0);
    const SR_ID_AA64ISAR0_EL1: u64 = sys_reg_id(3, 0, 0, 6, 0);
    const SR_ID_AA64ISAR1_EL1: u64 = sys_reg_id(3, 0, 0, 6, 1);
    const SR_ID_AA64ISAR2_EL1: u64 = sys_reg_id(3, 0, 0, 6, 2);
    const SR_ID_AA64MMFR0_EL1: u64 = sys_reg_id(3, 0, 0, 7, 0);
    const SR_ID_AA64MMFR1_EL1: u64 = sys_reg_id(3, 0, 0, 7, 1);
    const SR_ID_AA64MMFR2_EL1: u64 = sys_reg_id(3, 0, 0, 7, 2);
    const SR_ID_AA64MMFR3_EL1: u64 = sys_reg_id(3, 0, 0, 7, 3);
    const SR_ID_AA64MMFR4_EL1: u64 = sys_reg_id(3, 0, 0, 7, 4);
    const SR_CLIDR_EL1: u64 = sys_reg_id(3, 1, 0, 0, 1);
    const SR_SCTLR_EL1: u64 = sys_reg_id(3, 0, 1, 0, 0);
    const SR_ACTLR_EL1: u64 = sys_reg_id(3, 0, 1, 0, 1);
    const SR_CPACR_EL1: u64 = sys_reg_id(3, 0, 1, 0, 2);
    const SR_TTBR0_EL1: u64 = sys_reg_id(3, 0, 2, 0, 0);
    const SR_TTBR1_EL1: u64 = sys_reg_id(3, 0, 2, 0, 1);
    const SR_TCR_EL1: u64 = sys_reg_id(3, 0, 2, 0, 2);
    const SR_AFSR0_EL1: u64 = sys_reg_id(3, 0, 5, 1, 0);
    const SR_AFSR1_EL1: u64 = sys_reg_id(3, 0, 5, 1, 1);
    const SR_ESR_EL1: u64 = sys_reg_id(3, 0, 5, 2, 0);
    const SR_FAR_EL1: u64 = sys_reg_id(3, 0, 6, 0, 0);
    const SR_PAR_EL1: u64 = sys_reg_id(3, 0, 7, 4, 0);
    const SR_MAIR_EL1: u64 = sys_reg_id(3, 0, 10, 2, 0);
    const SR_AMAIR_EL1: u64 = sys_reg_id(3, 0, 10, 3, 0);
    const SR_VBAR_EL1: u64 = sys_reg_id(3, 0, 12, 0, 0);
    const SR_CONTEXTIDR_EL1: u64 = sys_reg_id(3, 0, 13, 0, 1);
    const SR_TPIDR_EL1: u64 = sys_reg_id(3, 0, 13, 0, 4);
    const SR_TPIDR_EL0: u64 = sys_reg_id(3, 3, 13, 0, 2);
    const SR_TPIDRRO_EL0: u64 = sys_reg_id(3, 3, 13, 0, 3);
    const SR_CNTKCTL_EL1: u64 = sys_reg_id(3, 0, 14, 1, 0);
    const SR_CSSELR_EL1: u64 = sys_reg_id(3, 2, 0, 0, 0);
    const SR_MDSCR_EL1: u64 = sys_reg_id(2, 0, 0, 2, 2);
    const SR_CNTV_CTL_EL0: u64 = sys_reg_id(3, 3, 14, 3, 1);
    // Linux KVM UAPI historically swaps KVM_REG_ARM_TIMER_CVAL and KVM_REG_ARM_TIMER_CNT
    // (see asm/kvm.h); (3, 3, 14, 0, 2) addresses CNTV_CVAL_EL0 while (3, 3, 14, 3, 2) is CNTVCT_EL0.
    const SR_CNTV_CVAL_EL0: u64 = sys_reg_id(3, 3, 14, 0, 2);
    const SR_CNTVCT_EL0: u64 = sys_reg_id(3, 3, 14, 3, 2);
    const SR_CTR_EL0: u64 = sys_reg_id(3, 3, 0, 0, 1);

    extern "C" fn noop_sigusr1(_: libc::c_int) {}

    pub fn install_pause_signal_handler() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            // SAFETY: Registers an async-signal-safe empty handler for SIGUSR1 without SA_RESTART
            // so `pthread_kill` reliably interrupts blocking `KVM_RUN` ioctls on pause.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = noop_sigusr1 as *const () as usize;
                sa.sa_flags = 0;
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(libc::SIGUSR1, &sa, ptr::null_mut());
            }
        });
    }

    pub fn current_pthread_id() -> u64 {
        // SAFETY: `pthread_self()` is always safe and returns the calling thread's opaque ID.
        unsafe { libc::pthread_self() as u64 }
    }

    pub fn kick_vcpu_pthread(tid: u64) {
        // SAFETY: Sends SIGUSR1 (registered with no-op handler without SA_RESTART) to wake a
        // vCPU thread blocked inside `KVM_RUN`.
        unsafe {
            let _ = libc::pthread_kill(tid as libc::pthread_t, libc::SIGUSR1);
        }
    }

    fn read_cntfrq_and_dczid() -> (u64, u64) {
        let mut freq: u64;
        let mut dczid: u64;
        // SAFETY: Both CNTFRQ_EL0 and DCZID_EL0 are unprivileged read-only ARM64 sysregs.
        unsafe {
            std::arch::asm!("mrs {0}, cntfrq_el0", out(reg) freq, options(nomem, nostack, preserves_flags));
            std::arch::asm!("mrs {0}, dczid_el0", out(reg) dczid, options(nomem, nostack, preserves_flags));
        }
        (freq, dczid)
    }

    fn get_one_u64(vcpu: &VcpuFd, id: u64) -> Result<u64, String> {
        let mut buf = [0u8; 8];
        vcpu.get_one_reg(id, &mut buf)
            .map_err(|e| format!("KVM_GET_ONE_REG(0x{id:x}): {e}"))?;
        Ok(u64::from_ne_bytes(buf))
    }

    fn set_one_u64(vcpu: &VcpuFd, id: u64, val: u64) -> Result<(), String> {
        vcpu.set_one_reg(id, &val.to_ne_bytes())
            .map(|_| ())
            .map_err(|e| format!("KVM_SET_ONE_REG(0x{id:x}): {e}"))
    }

    /// Size of one page of this host.
    fn host_page_size() -> Result<u64, String> {
        // SAFETY: `sysconf` with a valid name has no preconditions.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        u64::try_from(size)
            .ok()
            .filter(|s| s.is_power_of_two() && *s >= 4096)
            .ok_or_else(|| format!("sysconf(_SC_PAGESIZE) returned {size}"))
    }

    fn open_kvm() -> Result<Kvm, String> {
        let device = crate::vmm_devices::kvm()?.try_clone_to_owned().map_err(|e| format!("/dev/kvm: {e}"))?;
        // SAFETY: the descriptor is one of `/dev/kvm`, and nothing else owns it.
        Ok(unsafe { Kvm::from_raw_fd(device.into_raw_fd()) })
    }

    /// The width of the addresses of a VM of type 0, the only one of a kernel without `KVM_CAP_ARM_VM_IPA_SIZE`.
    const DEFAULT_IPA_BITS: u32 = 40;

    fn max_ipa_bits(kvm: &Kvm) -> u32 {
        match u32::try_from(kvm.check_extension_int(Cap::ArmVmIPASize)) {
            Ok(bits) if bits > 0 => bits,
            _ => DEFAULT_IPA_BITS,
        }
    }

    fn create_vm(kvm: &Kvm, ipa_bits: u32) -> Result<VmFd, String> {
        let vm_type = if ipa_bits == DEFAULT_IPA_BITS { 0 } else { u64::from(ipa_bits) };
        kvm.create_vm_with_type(vm_type)
            .map_err(|e| format!("KVM_CREATE_VM with {ipa_bits}-bit addresses: {e}"))
    }

    pub fn probe_kvm_host_profile_inner() -> Result<CoreVmmHostProfile, String> {
        let kvm = open_kvm()?;
        let max_ipa_bits = max_ipa_bits(&kvm);
        let vm = create_vm(&kvm, max_ipa_bits)?;
        let vcpu = vm.create_vcpu(0).map_err(|e| format!("create probe vcpu: {e}"))?;
        let mut kvi = kvm_vcpu_init::default();
        vm.get_preferred_target(&mut kvi)
            .map_err(|e| format!("KVM_ARM_PREFERRED_TARGET: {e}"))?;
        kvi.features[0] |= 1 << KVM_ARM_VCPU_PSCI_0_2;
        vcpu.vcpu_init(&kvi)
            .map_err(|e| format!("KVM_ARM_VCPU_INIT: {e}"))?;

        let vcpu = KvmArm64Vcpu { vcpu, vcpu_index: 0 };
        let get = |reg| get_one_u64(&vcpu.vcpu, reg);
        let ctr = get(SR_CTR_EL0)?;
        let (freq, dczid) = read_cntfrq_and_dczid();
        let raw = Arm64FeatureBaseline {
            id_aa64pfr0_el1: get(SR_ID_AA64PFR0_EL1)?,
            id_aa64pfr1_el1: get(SR_ID_AA64PFR1_EL1)?,
            id_aa64isar0_el1: get(SR_ID_AA64ISAR0_EL1)?,
            id_aa64isar1_el1: get(SR_ID_AA64ISAR1_EL1)?,
            id_aa64mmfr0_el1: get(SR_ID_AA64MMFR0_EL1)?,
            id_aa64mmfr1_el1: get(SR_ID_AA64MMFR1_EL1)?,
            id_aa64mmfr2_el1: get(SR_ID_AA64MMFR2_EL1)?,
            id_aa64dfr0_el1: get(SR_ID_AA64DFR0_EL1)?,
        };
        let id_aa64 = Arm64FeatureBaseline::sanitize_host(raw);
        let present = vcpu.untrapped_features()?;
        let midr = get(SR_MIDR_EL1)?;
        // Another revision of the same processor, which a kernel that lets a VMM choose the register accepts.
        let midr_writable = set_one_u64(&vcpu.vcpu, SR_MIDR_EL1, midr ^ 1).is_ok();
        vcpu.apply_feature_baseline(&id_aa64)?;
        let identity = host_identity()?;
        let host_cpu = Arm64HostCpu {
            silicon: identity.silicon.clone(),
            os_version: identity.os_version.clone(),
            ctr_el0: ctr,
            clidr_el1: get(SR_CLIDR_EL1)?,
            max_ipa_bits,
            max_vcpus: CORE_VMM_MAX_VCPUS.min(u32::try_from(kvm.get_max_vcpus()).unwrap_or(u32::MAX)),
            midr_writable,
            present,
            visible: vcpu.untrapped_features()?,
        };
        let host_page_size = host_page_size()?;
        Ok(CoreVmmHostProfile {
            os: "linux".to_string(),
            arch: "aarch64".to_string(),
            host_page_size,
            ipa_granule_bytes: 4096,
            cntfrq_hz: freq,
            cache_geometry: Arm64CacheGeometry::from_ctr_and_dczid(ctr, dczid),
            host_dax_enabled: false,
            supported: host_page_size <= 16_384,
            id_aa64,
            host_cpu: Some(host_cpu),
            guest_cpu: None,
        })
    }

    /// Linux ARM64 `/dev/kvm` + VGICv3 + optional `userfaultfd` VM backend.
    pub struct KvmArm64Vm {
        _kvm: Kvm,
        vm: VmFd,
        gic: DeviceFd,
        ram_ptr: *mut u8,
        ram_len: usize,
        /// Whether the base memory is a private mapping of a file ([`Self::map_ram`]).
        ram_is_file: AtomicBool,
        ram_base_gpa: u64,
        hotplug_ptr: *mut u8,
        hotplug_len: usize,
        hotplug_base_gpa: u64,
        hotplug_plugged_2m: Mutex<Vec<bool>>,
        host_dirty_hp_4k: Mutex<Vec<bool>>,
        /// Why there is none is told to whoever pages.
        uffd: Mutex<Result<KvmUserfaultfd, String>>,
        dirty_logging: Mutex<bool>,
        host_dirty_4k: Mutex<Vec<bool>>,
        host_page_size: u64,
        /// Where this process has what the guest only reads, and for how many bytes. The first is in slot 2 of KVM.
        read_only: Mutex<Vec<(usize, usize)>>,
    }

    // SAFETY: `ram_ptr` owns a private `mmap` region alive until `Drop`; KVM FDs are thread-safe.
    unsafe impl Send for KvmArm64Vm {}
    unsafe impl Sync for KvmArm64Vm {}

    impl KvmArm64Vm {
        /// Create a VM whose guest has addresses of `ipa_bits`, base memory of `memory_bytes` and a sparse `virtio-mem` region of `hotplug_bytes`. The caller aligns both sizes and has them end within the addresses.
        pub fn create(memory_bytes: u64, hotplug_bytes: u64, ipa_bits: u32) -> Result<Self, String> {
            install_pause_signal_handler();
            let aligned_len = memory_bytes as usize;
            let hotplug_len = hotplug_bytes as usize;
            let kvm = open_kvm()?;
            let vm = create_vm(&kvm, ipa_bits)?;

            // SAFETY: Allocates anonymous read-write page-aligned guest RAM.
            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    aligned_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(format!("mmap guest RAM ({aligned_len}) failed"));
            }

            let region = kvm_userspace_memory_region {
                slot: 0,
                flags: KVM_MEM_LOG_DIRTY_PAGES,
                guest_phys_addr: CORE_VMM_RAM_BASE_GPA,
                memory_size: aligned_len as u64,
                userspace_addr: ptr as u64,
            };
            if let Err(e) = unsafe { vm.set_user_memory_region(region) } {
                unsafe { libc::munmap(ptr, aligned_len) };
                return Err(format!("KVM_SET_USER_MEMORY_REGION: {e}"));
            }

            let hotplug_ptr = if hotplug_len > 0 {
                let hp = unsafe {
                    libc::mmap(
                        ptr::null_mut(),
                        hotplug_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                        -1,
                        0,
                    )
                };
                if hp == libc::MAP_FAILED {
                    unsafe { libc::munmap(ptr, aligned_len) };
                    return Err(format!("mmap virtio-mem region ({hotplug_len}) failed"));
                }
                let hp_region = kvm_userspace_memory_region {
                    slot: 1,
                    flags: KVM_MEM_LOG_DIRTY_PAGES,
                    guest_phys_addr: CORE_VMM_VIRTIO_MEM_BASE_GPA,
                    memory_size: hotplug_len as u64,
                    userspace_addr: hp as u64,
                };
                if let Err(e) = unsafe { vm.set_user_memory_region(hp_region) } {
                    unsafe {
                        libc::munmap(hp, hotplug_len);
                        libc::munmap(ptr, aligned_len);
                    }
                    return Err(format!("KVM_SET_USER_MEMORY_REGION(slot1): {e}"));
                }
                hp.cast::<u8>()
            } else {
                ptr::null_mut()
            };

            let mut dev = kvm_create_device {
                type_: kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3,
                fd: 0,
                flags: 0,
            };
            let gic = match vm.create_device(&mut dev) {
                Ok(g) => g,
                Err(e) => {
                    unsafe {
                        if !hotplug_ptr.is_null() {
                            libc::munmap(hotplug_ptr.cast(), hotplug_len);
                        }
                        libc::munmap(ptr, aligned_len);
                    }
                    return Err(format!("KVM_CREATE_DEVICE(VGIC_V3): {e}"));
                }
            };

            let hp_blocks = hotplug_len / (CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize);
            let hp_4k = hotplug_len / 4096;
            let uffd = KvmUserfaultfd::open_and_register(ptr as usize, aligned_len);
            Ok(Self {
                _kvm: kvm,
                vm,
                gic,
                ram_ptr: ptr.cast::<u8>(),
                ram_len: aligned_len,
                ram_is_file: AtomicBool::new(false),
                ram_base_gpa: CORE_VMM_RAM_BASE_GPA,
                hotplug_ptr,
                hotplug_len,
                hotplug_base_gpa: CORE_VMM_VIRTIO_MEM_BASE_GPA,
                hotplug_plugged_2m: Mutex::new(vec![false; hp_blocks]),
                host_dirty_hp_4k: Mutex::new(vec![false; hp_4k]),
                uffd: Mutex::new(uffd),
                dirty_logging: Mutex::new(true),
                host_dirty_4k: Mutex::new(vec![false; aligned_len / 4096]),
                host_page_size: host_page_size()?,
                read_only: Mutex::default(),
            })
        }

        /// Make the contents of `file` the base memory of the guest, before any vCPU runs. A page that the guest does not write to stays in the memory in which the host caches the file, which all VMs with this file share, so nothing may ever change the file.
        ///
        /// No page of this memory can be evicted, because `userfaultfd` does not see a mapping of a file.
        ///
        /// # Errors
        ///
        /// If the file is not as long as the memory, or cannot be mapped. The VM is of no use then.
        pub fn map_ram(&self, file: &File) -> Result<(), String> {
            let bytes = file.metadata().map_err(|e| format!("look at the memory file: {e}"))?.len();
            if bytes != self.ram_len as u64 {
                return Err(format!("the memory file has {bytes} bytes and the guest has {}", self.ram_len));
            }
            *self.uffd.lock().map_err(|_| "uffd lock")? = Err("the memory of a copy of a guest cannot be evicted".into());
            self.replace_ram(0, self.ram_len, Some(file))?;
            self.ram_is_file.store(true, Ordering::Release);
            Ok(())
        }

        /// Have the pages at `off` of the base memory start again as those of `file`, or as zeroes.
        fn replace_ram(&self, off: usize, len: usize, file: Option<&File>) -> Result<(), String> {
            let (flags, fd) = file.map_or((libc::MAP_ANON, -1), |file| (0, file.as_raw_fd()));
            // SAFETY: the caller has checked that the range is in the base memory, which this VM owns and only reaches through its address.
            let mapped = unsafe {
                libc::mmap(
                    self.ram_ptr.add(off).cast(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_FIXED | flags,
                    fd,
                    0,
                )
            };
            if mapped == libc::MAP_FAILED {
                return Err(format!("map {len} bytes of guest memory: {}", std::io::Error::last_os_error()));
            }
            Ok(())
        }

        /// Let the guest read the first `len` bytes of `file` at `gpa`, in the memory in which the host caches the file. What the guest writes there is reported like a write to a device.
        ///
        /// # Errors
        ///
        /// If KVM refuses.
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
        fn show(&self, gpa: u64, ptr: *mut libc::c_void, len: usize) -> Result<(), String> {
            let mut read_only = self.read_only.lock().map_err(|_| "a thread panicked while it mapped memory")?;
            let slot = 2 + read_only.len() as u32;
            read_only.push((ptr as usize, len));
            let region = kvm_userspace_memory_region {
                slot,
                flags: KVM_MEM_READONLY,
                guest_phys_addr: gpa,
                memory_size: len as u64,
                userspace_addr: ptr as u64,
            };
            // SAFETY: the region is a mapping of its length that is unmapped only with the VM.
            unsafe { self.vm.set_user_memory_region(region) }.map_err(|e| format!("KVM_SET_USER_MEMORY_REGION(slot{slot}): {e}"))
        }

        pub fn hotplug_base_gpa(&self) -> u64 {
            self.hotplug_base_gpa
        }

        pub fn hotplug_len(&self) -> usize {
            self.hotplug_len
        }

        pub fn plug_hotplug_range(&self, gpa: u64, len: usize) -> Result<(), String> {
            let off = gpa
                .checked_sub(self.hotplug_base_gpa)
                .ok_or_else(|| format!("hotplug GPA 0x{gpa:x} below base"))? as usize;
            if len == 0 || off + len > self.hotplug_len {
                return Err(format!("invalid hotplug plug range 0x{gpa:x}+{len}"));
            }
            let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
            if let Ok(mut bm) = self.hotplug_plugged_2m.lock() {
                let b0 = off / bs;
                let b1 = (off + len) / bs;
                let end = b1.min(bm.len());
                for slot in &mut bm[b0..end] {
                    *slot = true;
                }
            }
            Ok(())
        }

        pub fn unplug_hotplug_range(&self, gpa: u64, len: usize) -> Result<(), String> {
            let off = gpa
                .checked_sub(self.hotplug_base_gpa)
                .ok_or_else(|| format!("hotplug GPA 0x{gpa:x} below base"))? as usize;
            if len == 0 || off + len > self.hotplug_len {
                return Err(format!("invalid hotplug unplug range 0x{gpa:x}+{len}"));
            }
            unsafe {
                let _ = libc::madvise(self.hotplug_ptr.add(off).cast(), len, libc::MADV_DONTNEED);
            }
            let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES as usize;
            if let Ok(mut bm) = self.hotplug_plugged_2m.lock() {
                let b0 = off / bs;
                let b1 = (off + len) / bs;
                let end = b1.min(bm.len());
                for slot in &mut bm[b0..end] {
                    *slot = false;
                }
            }
            if let Ok(mut hd) = self.host_dirty_hp_4k.lock() {
                let p0 = off / 4096;
                let p1 = (off + len) / 4096;
                let end = p1.min(hd.len());
                for flag in &mut hd[p0..end] {
                    *flag = false;
                }
            }
            Ok(())
        }

        /// Size of one page of the host, in which the host takes guest memory back.
        pub fn host_page_size(&self) -> u64 {
            self.host_page_size
        }

        /// Drop the backing of `[gpa, gpa + len)` of guest RAM, which the guest reads back as zeroes.
        ///
        /// `gpa` and `len` are multiples of the host page size and the range lies in base RAM or the `virtio-mem` region.
        pub fn reclaim_host_frame(&self, gpa: u64, len: usize) -> Result<(), String> {
            let page = self.host_page_size;
            if !gpa.is_multiple_of(page) || !(len as u64).is_multiple_of(page) {
                return Err(format!("reclaim range 0x{gpa:x}+{len} is not host-page aligned"));
            }
            let (base, off, _) = self.gpa_to_ptr_off(gpa, len)?;
            if base == self.ram_ptr && self.ram_is_file.load(Ordering::Acquire) {
                // The advice would bring the contents of the file back.
                return self.replace_ram(off, len, None);
            }
            // SAFETY: `gpa_to_ptr_off` bounds `[base + off, base + off + len)` inside one owned anonymous mapping.
            let rc = unsafe { libc::madvise(base.add(off).cast(), len, libc::MADV_DONTNEED) };
            if rc != 0 {
                return Err(format!(
                    "madvise(MADV_DONTNEED) 0x{gpa:x}+{len}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }

        /// Finalize GICv3 address map and initialize after creating all vCPUs.
        pub fn finalize_gic(&self) -> Result<(), String> {
            let dist_addr = CORE_VMM_GICD_BASE;
            let redist_addr = CORE_VMM_GICR_BASE;
            self.gic
                .set_device_attr(&kvm_device_attr {
                    flags: 0,
                    group: KVM_DEV_ARM_VGIC_GRP_ADDR,
                    attr: u64::from(KVM_VGIC_V3_ADDR_TYPE_DIST),
                    addr: (&dist_addr as *const u64) as u64,
                })
                .map_err(|e| format!("VGIC DIST addr: {e}"))?;
            self.gic
                .set_device_attr(&kvm_device_attr {
                    flags: 0,
                    group: KVM_DEV_ARM_VGIC_GRP_ADDR,
                    attr: u64::from(KVM_VGIC_V3_ADDR_TYPE_REDIST),
                    addr: (&redist_addr as *const u64) as u64,
                })
                .map_err(|e| format!("VGIC REDIST addr: {e}"))?;
            self.gic
                .set_device_attr(&kvm_device_attr {
                    flags: 0,
                    group: KVM_DEV_ARM_VGIC_GRP_CTRL,
                    attr: u64::from(KVM_DEV_ARM_VGIC_CTRL_INIT),
                    addr: 0,
                })
                .map_err(|e| format!("VGIC CTRL_INIT: {e}"))?;
            Ok(())
        }

        pub fn create_vcpu(
            &self,
            vcpu_index: u32,
            baseline: Option<&Arm64FeatureBaseline>,
        ) -> Result<KvmArm64Vcpu, String> {
            let vcpu = self
                .vm
                .create_vcpu(u64::from(vcpu_index))
                .map_err(|e| format!("KVM_CREATE_VCPU({vcpu_index}): {e}"))?;
            let mut kvi = kvm_vcpu_init::default();
            self.vm
                .get_preferred_target(&mut kvi)
                .map_err(|e| format!("KVM_ARM_PREFERRED_TARGET: {e}"))?;
            kvi.features[0] |= 1 << KVM_ARM_VCPU_PSCI_0_2;
            vcpu.vcpu_init(&kvi)
                .map_err(|e| format!("KVM_ARM_VCPU_INIT({vcpu_index}): {e}"))?;
            let wrap = KvmArm64Vcpu { vcpu, vcpu_index };
            if let Some(b) = baseline {
                wrap.apply_feature_baseline(b)?;
            }
            Ok(wrap)
        }

        pub fn ram_base_gpa(&self) -> u64 {
            self.ram_base_gpa
        }

        pub fn ram_len(&self) -> usize {
            self.ram_len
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
                    return Err(format!("GPA 0x{gpa:x}+{len} beyond RAM len {}", self.ram_len));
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
            unsafe {
                ptr::copy_nonoverlapping(base.add(off), out.as_mut_ptr(), out.len());
            }
            Ok(())
        }

        pub fn write_guest(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
            let (base, off, is_hp) = self.gpa_to_ptr_off(gpa, data.len())?;
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), base.add(off), data.len());
            }
            if !data.is_empty() && self.dirty_logging.lock().is_ok_and(|g| *g) {
                let target_lock = if is_hp {
                    &self.host_dirty_hp_4k
                } else {
                    &self.host_dirty_4k
                };
                if let Ok(mut hd) = target_lock.lock() {
                    let p0 = off / 4096;
                    let p1 = (off + data.len() - 1) / 4096;
                    let max_idx = hd.len().saturating_sub(1);
                    if !hd.is_empty() {
                        for flag in &mut hd[p0.min(max_idx)..=p1.min(max_idx)] {
                            *flag = true;
                        }
                    }
                }
            }
            Ok(())
        }

        pub fn set_spi(&self, intid: u32, level: bool) -> Result<(), String> {
            let irq = (KVM_ARM_IRQ_TYPE_SPI << KVM_ARM_IRQ_TYPE_SHIFT) | intid;
            self.vm
                .set_irq_line(irq, level)
                .map_err(|e| format!("KVM_IRQ_LINE({intid}, {level}): {e}"))
        }

        /// Take the 4 KiB guest pages written since the last call, in ascending order.
        ///
        /// Errors when either memory slot's dirty log cannot be read. KVM clears a log as it hands it over, so when the hotplug slot fails after the base slot has been read, the base slot's pages are kept in the host-side flags and the next call reports them.
        pub fn take_dirty_4kb_pages(&self) -> Result<Vec<u64>, String> {
            let ram_bitmap = self
                .vm
                .get_dirty_log(0, self.ram_len)
                .map_err(|e| format!("KVM_GET_DIRTY_LOG(slot 0): {e}"))?;
            let mut dirty = dirty_bitmap_to_4kb_pages(
                &ram_bitmap,
                self.host_page_size,
                self.ram_len as u64,
                self.ram_base_gpa,
            )?;
            let hotplug_pages = if !self.hotplug_ptr.is_null() && self.hotplug_len > 0 {
                self.vm
                    .get_dirty_log(1, self.hotplug_len)
                    .map_err(|e| format!("KVM_GET_DIRTY_LOG(slot 1): {e}"))
                    .and_then(|bitmap| {
                        dirty_bitmap_to_4kb_pages(
                            &bitmap,
                            self.host_page_size,
                            self.hotplug_len as u64,
                            self.hotplug_base_gpa,
                        )
                    })
            } else {
                Ok(Vec::new())
            };
            let hotplug_pages = match hotplug_pages {
                Ok(pages) => pages,
                Err(e) => {
                    let mut flags = self.host_dirty_4k.lock().map_err(|_| "host dirty lock".to_string())?;
                    for gpa in &dirty {
                        flags[((gpa - self.ram_base_gpa) / 4096) as usize] = true;
                    }
                    return Err(e);
                }
            };
            if let Ok(mut hd) = self.host_dirty_4k.lock() {
                for (page_idx, flag) in hd.iter_mut().enumerate() {
                    if *flag {
                        *flag = false;
                        dirty.push(self.ram_base_gpa + (page_idx as u64) * 4096);
                    }
                }
            }
            if !self.hotplug_ptr.is_null() && self.hotplug_len > 0 {
                let bs = CORE_VMM_VIRTIO_MEM_BLOCK_BYTES;
                let plugged = self
                    .hotplug_plugged_2m
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let is_plugged = |gpa: u64| {
                    plugged
                        .get(((gpa - self.hotplug_base_gpa) / bs) as usize)
                        .copied()
                        .unwrap_or(false)
                };
                dirty.extend(hotplug_pages.into_iter().filter(|&gpa| is_plugged(gpa)));
                if let Ok(mut hd) = self.host_dirty_hp_4k.lock() {
                    for (page_idx, flag) in hd.iter_mut().enumerate() {
                        if *flag {
                            *flag = false;
                            let gpa = self.hotplug_base_gpa + (page_idx as u64) * 4096;
                            if is_plugged(gpa) {
                                dirty.push(gpa);
                            }
                        }
                    }
                }
            }
            dirty.sort_unstable();
            dirty.dedup();
            Ok(dirty)
        }

        pub fn enable_dirty_log(&self) -> Result<(), String> {
            *self.dirty_logging.lock().map_err(|_| "dirty lock".to_string())? = true;
            if let Ok(mut hd) = self.host_dirty_4k.lock() {
                hd.fill(false);
            }
            if let Ok(mut hd) = self.host_dirty_hp_4k.lock() {
                hd.fill(false);
            }
            let _ = self.take_dirty_4kb_pages();
            Ok(())
        }

        pub fn disable_dirty_log(&self) -> Result<(), String> {
            *self.dirty_logging.lock().map_err(|_| "dirty lock".to_string())? = false;
            Ok(())
        }

        /// Drop the backing of the host page that holds `gpa` (see [`KvmUserfaultfd::evict_page`]); `gpa` is in base RAM.
        pub fn evict_host_page(&self, gpa: u64) -> Result<(), String> {
            let page = self.host_page_size;
            let off = self.gpa_to_off(gpa & !(page - 1), page as usize)?;
            let guard = self.uffd.lock().map_err(|_| "uffd lock".to_string())?;
            guard.as_ref().map_err(Clone::clone)?.evict_page((self.ram_ptr as usize) + off)
        }

        /// The start of a host page that the guest faulted on, if one is waiting.
        pub fn poll_uffd_fault_gpa(&self) -> Result<Option<u64>, String> {
            self.wait_uffd_fault_gpa(0)
        }

        /// Wait up to `timeout_ms` for a fault on an evicted host page and return the start of that page.
        pub fn wait_uffd_fault_gpa(&self, timeout_ms: i32) -> Result<Option<u64>, String> {
            let guard = self.uffd.lock().map_err(|_| "uffd lock".to_string())?;
            let Ok(uffd) = guard.as_ref() else {
                return Ok(None);
            };
            let Some(haddr) = uffd.wait_missing_fault(timeout_ms)? else {
                return Ok(None);
            };
            let off = haddr
                .checked_sub(self.ram_ptr as u64)
                .filter(|&off| off < self.ram_len as u64)
                .ok_or_else(|| format!("userfaultfd fault at 0x{haddr:x} is outside guest RAM"))?;
            Ok(Some(self.ram_base_gpa + off))
        }

        /// Fill the evicted host page that holds `gpa` with `data`, the whole page, and wake whoever faulted on it.
        pub fn resolve_uffd_page(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
            let page = self.host_page_size;
            let off = self.gpa_to_off(gpa & !(page - 1), page as usize)?;
            let guard = self.uffd.lock().map_err(|_| "uffd lock".to_string())?;
            guard.as_ref().map_err(Clone::clone)?.resolve_page((self.ram_ptr as usize) + off, data)
        }

        /// Whether guest faults on evicted pages can reach a fault server: a descriptor was opened, and it comes from `/dev/userfaultfd` so it sees the faults that the kernel takes for the guest.
        pub fn uffd_serves_evictions(&self) -> bool {
            self.uffd.lock().ok().is_some_and(|g| g.is_ok())
        }

        fn gic_get_u32(&self, group: u32, attr: u64) -> Result<u32, String> {
            let mut val = 0u32;
            let mut da = kvm_device_attr {
                flags: 0,
                group,
                attr,
                addr: (&mut val as *mut u32) as u64,
            };
            // SAFETY: `val` is a valid stack `u32` whose address is passed to KVM_GET_DEVICE_ATTR.
            unsafe {
                self.gic
                    .get_device_attr(&mut da)
                    .map_err(|e| format!("VGIC get_u32(g={group}, a=0x{attr:x}): {e}"))?;
            }
            Ok(val)
        }

        fn gic_set_u32(&self, group: u32, attr: u64, val: u32) -> Result<(), String> {
            let da = kvm_device_attr {
                flags: 0,
                group,
                attr,
                addr: (&val as *const u32) as u64,
            };
            self.gic
                .set_device_attr(&da)
                .map_err(|e| format!("VGIC set_u32(g={group}, a=0x{attr:x}): {e}"))
        }

        fn gic_get_u64(&self, group: u32, attr: u64) -> Result<u64, String> {
            let mut val = 0u64;
            let mut da = kvm_device_attr {
                flags: 0,
                group,
                attr,
                addr: (&mut val as *mut u64) as u64,
            };
            // SAFETY: `val` is a valid stack `u64` whose address is passed to KVM_GET_DEVICE_ATTR.
            unsafe {
                self.gic
                    .get_device_attr(&mut da)
                    .map_err(|e| format!("VGIC get_u64(g={group}, a=0x{attr:x}): {e}"))?;
            }
            Ok(val)
        }

        fn gic_set_u64(&self, group: u32, attr: u64, val: u64) -> Result<(), String> {
            let da = kvm_device_attr {
                flags: 0,
                group,
                attr,
                addr: (&val as *const u64) as u64,
            };
            self.gic
                .set_device_attr(&da)
                .map_err(|e| format!("VGIC set_u64(g={group}, a=0x{attr:x}): {e}"))
        }

        pub fn save_gic_snapshot(&self, vcpus_count: u32) -> Result<GicV3Snapshot, String> {
            kvm_vgic::save(self, vcpus_count)
        }

        pub fn restore_gic_snapshot(&self, snap: &GicV3Snapshot) -> Result<(), String> {
            kvm_vgic::restore(self, snap)
        }
    }

    impl VgicDevice for KvmArm64Vm {
        fn get_u32(&self, group: u32, attr: u64) -> Result<u32, String> {
            self.gic_get_u32(group, attr)
        }
        fn set_u32(&self, group: u32, attr: u64, val: u32) -> Result<(), String> {
            self.gic_set_u32(group, attr, val)
        }
        fn get_u64(&self, group: u32, attr: u64) -> Result<u64, String> {
            self.gic_get_u64(group, attr)
        }
        fn set_u64(&self, group: u32, attr: u64, val: u64) -> Result<(), String> {
            self.gic_set_u64(group, attr, val)
        }
    }

    impl Drop for KvmArm64Vm {
        fn drop(&mut self) {
            unsafe {
                if !self.hotplug_ptr.is_null() {
                    let _ = libc::munmap(self.hotplug_ptr.cast(), self.hotplug_len);
                }
                let _ = libc::munmap(self.ram_ptr.cast(), self.ram_len);
                for (mapped, len) in self.read_only.get_mut().map(std::mem::take).unwrap_or_default() {
                    let _ = libc::munmap(mapped as *mut libc::c_void, len);
                }
            }
        }
    }

    /// One Linux ARM64 KVM vCPU handle.
    pub struct KvmArm64Vcpu {
        vcpu: VcpuFd,
        vcpu_index: u32,
    }

    impl KvmArm64Vcpu {
        /// Set each field of the register that the kernel lets the VMM choose. [`Self::untrapped_features`] tells what came of it for the fields that decide where the guest may move.
        fn apply_id_reg_nibblewise(vcpu: &VcpuFd, reg_id: u64, target: u64) -> Result<(), String> {
            if set_one_u64(vcpu, reg_id, target).is_ok() {
                return Ok(());
            }
            let mut cur = get_one_u64(vcpu, reg_id)?;
            for i in 0..16u32 {
                let shift = i * 4;
                let mask = 0xfu64 << shift;
                if (cur & mask) != (target & mask) {
                    let cand = (cur & !mask) | (target & mask);
                    if set_one_u64(vcpu, reg_id, cand).is_ok() {
                        cur = cand;
                    }
                }
            }
            Ok(())
        }

        /// What the guest of this vCPU sees of the features that KVM does not trap.
        pub fn untrapped_features(&self) -> Result<UntrappedFeatures, String> {
            let get = |reg| get_one_u64(&self.vcpu, reg);
            Ok(UntrappedFeatures::new(
                get(SR_ID_AA64PFR1_EL1)?,
                Some(LateIdRegs {
                    id_aa64isar2_el1: get(SR_ID_AA64ISAR2_EL1)?,
                    id_aa64pfr2_el1: get(SR_ID_AA64PFR2_EL1)?,
                    id_aa64mmfr3_el1: get(SR_ID_AA64MMFR3_EL1)?,
                    id_aa64mmfr4_el1: get(SR_ID_AA64MMFR4_EL1)?,
                }),
            ))
        }

        /// Take the bits `hidden` of `CTR_EL0` from the guest, which Linux allows from 6.11 on. Returns `CTR_EL0` and `CLIDR_EL1` as the guest then sees them, so the caller learns if the kernel refused.
        pub fn hide_coherence(&self, hidden: u64) -> Result<(u64, u64), String> {
            let ctr = get_one_u64(&self.vcpu, SR_CTR_EL0)?;
            let lowered = ctr & !hidden;
            // The kernel keeps CTR_EL0 for the VM and CLIDR_EL1 for each vCPU, so a later vCPU finds the first one lowered already.
            let hides = hidden != 0 && (lowered == ctr || set_one_u64(&self.vcpu, SR_CTR_EL0, lowered).is_ok());
            if hides && hidden & CTR_IDC != 0 {
                set_one_u64(&self.vcpu, SR_CLIDR_EL1, clidr_without_idc(lowered))?;
            }
            Ok((get_one_u64(&self.vcpu, SR_CTR_EL0)?, get_one_u64(&self.vcpu, SR_CLIDR_EL1)?))
        }

        pub fn apply_feature_baseline(&self, b: &Arm64FeatureBaseline) -> Result<(), String> {
            let pfr0 = if ((b.id_aa64pfr0_el1 >> 24) & 0xf) == 0 {
                b.id_aa64pfr0_el1 | (1u64 << 24)
            } else {
                b.id_aa64pfr0_el1
            };
            Self::apply_id_reg_nibblewise(&self.vcpu, SR_ID_AA64PFR0_EL1, pfr0)?;
            Self::apply_id_reg_nibblewise(&self.vcpu, SR_ID_AA64PFR1_EL1, b.id_aa64pfr1_el1)?;
            Self::apply_id_reg_nibblewise(&self.vcpu, SR_ID_AA64ISAR0_EL1, b.id_aa64isar0_el1)?;
            Self::apply_id_reg_nibblewise(&self.vcpu, SR_ID_AA64ISAR1_EL1, b.id_aa64isar1_el1)?;
            for reg in [SR_ID_AA64ISAR2_EL1, SR_ID_AA64PFR2_EL1, SR_ID_AA64MMFR3_EL1, SR_ID_AA64MMFR4_EL1] {
                Self::apply_id_reg_nibblewise(&self.vcpu, reg, 0)?;
            }
            Self::apply_id_reg_nibblewise(&self.vcpu, SR_ID_AA64MMFR0_EL1, b.id_aa64mmfr0_el1)?;
            Self::apply_id_reg_nibblewise(&self.vcpu, SR_ID_AA64MMFR1_EL1, b.id_aa64mmfr1_el1)?;
            Self::apply_id_reg_nibblewise(&self.vcpu, SR_ID_AA64MMFR2_EL1, b.id_aa64mmfr2_el1)?;
            Self::apply_id_reg_nibblewise(&self.vcpu, SR_ID_AA64DFR0_EL1, b.id_aa64dfr0_el1)?;
            Ok(())
        }

        pub fn set_boot_regs(&self, pc: u64, fdt_gpa: u64) -> Result<(), String> {
            set_one_u64(&self.vcpu, core_reg_id(0), fdt_gpa)?;
            set_one_u64(&self.vcpu, core_reg_id(32), pc)?;
            set_one_u64(&self.vcpu, core_reg_id(33), 0x3c5)?;
            Ok(())
        }

        pub fn set_powered_on(&self, on: bool) -> Result<(), String> {
            self.vcpu
                .set_mp_state(kvm_mp_state {
                    mp_state: if on {
                        KVM_MP_STATE_RUNNABLE
                    } else {
                        KVM_MP_STATE_STOPPED
                    },
                })
                .map_err(|e| format!("KVM_SET_MP_STATE: {e}"))
        }

        pub fn is_powered_on(&self) -> bool {
            self.vcpu
                .get_mp_state()
                .map(|m| m.mp_state == KVM_MP_STATE_RUNNABLE)
                .unwrap_or(self.vcpu_index == 0)
        }

        pub fn run_once_with_mmio<R, W>(
            &mut self,
            mut on_read: R,
            mut on_write: W,
        ) -> Result<KvmVcpuExitEvent, String>
        where
            R: FnMut(u64, &mut [u8]),
            W: FnMut(u64, &[u8]),
        {
            match self.vcpu.run() {
                Ok(VcpuExit::MmioRead(addr, data)) => {
                    on_read(addr, data);
                    Ok(KvmVcpuExitEvent::MmioRead {
                        ipa: addr,
                        len: data.len(),
                    })
                }
                Ok(VcpuExit::MmioWrite(addr, data)) => {
                    on_write(addr, data);
                    let mut buf = [0u8; 8];
                    let n = data.len().min(8);
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok(KvmVcpuExitEvent::MmioWrite {
                        ipa: addr,
                        data: buf,
                        len: n,
                    })
                }
                Ok(VcpuExit::SystemEvent(kind, _)) => Ok(KvmVcpuExitEvent::SystemEvent { kind }),
                Ok(_) => Ok(KvmVcpuExitEvent::Unknown),
                Err(e) if e.errno() == libc::EINTR || e.errno() == libc::EAGAIN => {
                    Ok(KvmVcpuExitEvent::Interrupted)
                }
                Err(e) => Err(format!("KVM_RUN failed: {e}")),
            }
        }

        pub fn save_state(&self) -> Result<Arm64VcpuState, String> {
            let mut x = Vec::with_capacity(31);
            for i in 0..31u64 {
                x.push(get_one_u64(&self.vcpu, core_reg_id(i))?);
            }
            let mut v_regs = Vec::with_capacity(512);
            for i in 0..32u64 {
                let mut q = [0u8; 16];
                let _ = self.vcpu.get_one_reg(fp_reg_id(i), &mut q);
                v_regs.extend_from_slice(&q);
            }
            let mut fpsr_b = [0u8; 4];
            let mut fpcr_b = [0u8; 4];
            let _ = self.vcpu.get_one_reg(FP_FPSR_ID, &mut fpsr_b);
            let _ = self.vcpu.get_one_reg(FP_FPCR_ID, &mut fpcr_b);
            Ok(Arm64VcpuState {
                vcpu_index: self.vcpu_index,
                powered_on: self.is_powered_on(),
                x,
                sp_el0: get_one_u64(&self.vcpu, core_reg_id(31))?,
                sp_el1: get_one_u64(&self.vcpu, CORE_SP_EL1)?,
                pc: get_one_u64(&self.vcpu, core_reg_id(32))?,
                pstate: get_one_u64(&self.vcpu, core_reg_id(33))?,
                elr_el1: get_one_u64(&self.vcpu, CORE_ELR_EL1)?,
                spsr_el1: get_one_u64(&self.vcpu, CORE_SPSR_EL1)?,
                v_regs,
                fpcr: u64::from(u32::from_ne_bytes(fpcr_b)),
                fpsr: u64::from(u32::from_ne_bytes(fpsr_b)),
                sctlr_el1: get_one_u64(&self.vcpu, SR_SCTLR_EL1)?,
                actlr_el1: get_one_u64(&self.vcpu, SR_ACTLR_EL1).unwrap_or(0),
                cpacr_el1: get_one_u64(&self.vcpu, SR_CPACR_EL1)?,
                ttbr0_el1: get_one_u64(&self.vcpu, SR_TTBR0_EL1)?,
                ttbr1_el1: get_one_u64(&self.vcpu, SR_TTBR1_EL1)?,
                tcr_el1: get_one_u64(&self.vcpu, SR_TCR_EL1)?,
                esr_el1: get_one_u64(&self.vcpu, SR_ESR_EL1)?,
                far_el1: get_one_u64(&self.vcpu, SR_FAR_EL1)?,
                par_el1: get_one_u64(&self.vcpu, SR_PAR_EL1)?,
                mair_el1: get_one_u64(&self.vcpu, SR_MAIR_EL1)?,
                amair_el1: get_one_u64(&self.vcpu, SR_AMAIR_EL1)?,
                vbar_el1: get_one_u64(&self.vcpu, SR_VBAR_EL1)?,
                contextidr_el1: get_one_u64(&self.vcpu, SR_CONTEXTIDR_EL1)?,
                tpidr_el0: get_one_u64(&self.vcpu, SR_TPIDR_EL0)?,
                tpidrro_el0: get_one_u64(&self.vcpu, SR_TPIDRRO_EL0)?,
                tpidr_el1: get_one_u64(&self.vcpu, SR_TPIDR_EL1)?,
                cntkctl_el1: get_one_u64(&self.vcpu, SR_CNTKCTL_EL1)?,
                csselr_el1: get_one_u64(&self.vcpu, SR_CSSELR_EL1)?,
                mdscr_el1: get_one_u64(&self.vcpu, SR_MDSCR_EL1)?,
                afsr0_el1: get_one_u64(&self.vcpu, SR_AFSR0_EL1)?,
                afsr1_el1: get_one_u64(&self.vcpu, SR_AFSR1_EL1)?,
                mpidr_el1: get_one_u64(&self.vcpu, SR_MPIDR_EL1)?,
                midr_el1: get_one_u64(&self.vcpu, SR_MIDR_EL1)?,
                cntv_ctl_el0: get_one_u64(&self.vcpu, SR_CNTV_CTL_EL0)?,
                cntv_cval_el0: get_one_u64(&self.vcpu, SR_CNTV_CVAL_EL0)?,
                cntvct_el0: Some(get_one_u64(&self.vcpu, SR_CNTVCT_EL0)?),
            })
        }

        /// Let `CNTVCT_EL0` of the whole VM go on from `counter`. The kernel keeps one offset for all vCPUs.
        pub fn set_counter(&self, counter: u64) -> Result<(), String> {
            set_one_u64(&self.vcpu, SR_CNTVCT_EL0, counter)
        }

        /// Give the vCPU its saved state. The counter of the VM is not part of it: [`Self::set_counter`] comes first.
        pub fn restore_state(&self, st: &Arm64VcpuState) -> Result<(), String> {
            for (i, &val) in st.x.iter().take(31).enumerate() {
                set_one_u64(&self.vcpu, core_reg_id(i as u64), val)?;
            }
            for i in 0..32usize {
                if (i + 1) * 16 <= st.v_regs.len() {
                    let _ = self
                        .vcpu
                        .set_one_reg(fp_reg_id(i as u64), &st.v_regs[i * 16..(i + 1) * 16]);
                }
            }
            let _ = self
                .vcpu
                .set_one_reg(FP_FPCR_ID, &(st.fpcr as u32).to_ne_bytes());
            let _ = self
                .vcpu
                .set_one_reg(FP_FPSR_ID, &(st.fpsr as u32).to_ne_bytes());
            set_one_u64(&self.vcpu, core_reg_id(31), st.sp_el0)?;
            set_one_u64(&self.vcpu, core_reg_id(32), st.pc)?;
            set_one_u64(&self.vcpu, core_reg_id(33), st.pstate)?;
            set_one_u64(&self.vcpu, CORE_SP_EL1, st.sp_el1)?;
            set_one_u64(&self.vcpu, CORE_ELR_EL1, st.elr_el1)?;
            set_one_u64(&self.vcpu, CORE_SPSR_EL1, st.spsr_el1)?;
            set_one_u64(&self.vcpu, SR_SCTLR_EL1, st.sctlr_el1)?;
            let _ = set_one_u64(&self.vcpu, SR_ACTLR_EL1, st.actlr_el1);
            set_one_u64(&self.vcpu, SR_CPACR_EL1, st.cpacr_el1)?;
            set_one_u64(&self.vcpu, SR_TTBR0_EL1, st.ttbr0_el1)?;
            set_one_u64(&self.vcpu, SR_TTBR1_EL1, st.ttbr1_el1)?;
            set_one_u64(&self.vcpu, SR_TCR_EL1, st.tcr_el1)?;
            set_one_u64(&self.vcpu, SR_ESR_EL1, st.esr_el1)?;
            set_one_u64(&self.vcpu, SR_FAR_EL1, st.far_el1)?;
            set_one_u64(&self.vcpu, SR_PAR_EL1, st.par_el1)?;
            set_one_u64(&self.vcpu, SR_MAIR_EL1, st.mair_el1)?;
            set_one_u64(&self.vcpu, SR_AMAIR_EL1, st.amair_el1)?;
            set_one_u64(&self.vcpu, SR_VBAR_EL1, st.vbar_el1)?;
            set_one_u64(&self.vcpu, SR_CONTEXTIDR_EL1, st.contextidr_el1)?;
            set_one_u64(&self.vcpu, SR_TPIDR_EL0, st.tpidr_el0)?;
            set_one_u64(&self.vcpu, SR_TPIDRRO_EL0, st.tpidrro_el0)?;
            set_one_u64(&self.vcpu, SR_TPIDR_EL1, st.tpidr_el1)?;
            set_one_u64(&self.vcpu, SR_CNTKCTL_EL1, st.cntkctl_el1)?;
            set_one_u64(&self.vcpu, SR_CSSELR_EL1, st.csselr_el1)?;
            set_one_u64(&self.vcpu, SR_MDSCR_EL1, st.mdscr_el1)?;
            set_one_u64(&self.vcpu, SR_AFSR0_EL1, st.afsr0_el1)?;
            set_one_u64(&self.vcpu, SR_AFSR1_EL1, st.afsr1_el1)?;
            let _ = set_one_u64(&self.vcpu, SR_MPIDR_EL1, st.mpidr_el1);
            let _ = set_one_u64(&self.vcpu, SR_MIDR_EL1, st.midr_el1);
            set_one_u64(&self.vcpu, SR_CNTV_CVAL_EL0, st.cntv_cval_el0)?;
            set_one_u64(&self.vcpu, SR_CNTV_CTL_EL0, st.cntv_ctl_el0)?;
            self.set_powered_on(st.powered_on)?;
            Ok(())
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub use linux_arm64::{
    KvmArm64Vcpu, KvmArm64Vm, current_pthread_id, install_pause_signal_handler, kick_vcpu_pthread,
};

#[cfg(all(test, target_os = "linux", target_arch = "aarch64"))]
mod tests {
    use std::fs;

    use fabric_schema::arm64_state::CORE_VMM_RAM_BASE_GPA;

    use super::{KvmArm64Vcpu, KvmArm64Vm, KvmVcpuExitEvent};

    /// A multiple of the page size of every host.
    const RAM: usize = 1 << 20;

    /// A VM with one vCPU and an interrupt controller that takes interrupts.
    fn vm() -> (KvmArm64Vm, KvmArm64Vcpu) {
        let vm = KvmArm64Vm::create(RAM as u64, 0, 40).unwrap();
        let vcpu = vm.create_vcpu(0, None).unwrap();
        vm.finalize_gic().unwrap();
        (vm, vcpu)
    }

    #[test]
    #[ignore = "needs a host with KVM"]
    fn the_interrupt_lines_that_a_device_holds_are_held_in_the_restored_vm() {
        /// In the first and in the second word of the lines, which start at interrupt 32.
        const HELD: [u32; 2] = [40, 70];
        let (source, _source_vcpu) = vm();
        // As a guest does, since they start as edge-triggered ones, whose lines have no level.
        let mut level_sensitive = source.save_gic_snapshot(1).unwrap();
        level_sensitive.gicd_icfgr.fill(0);
        source.restore_gic_snapshot(&level_sensitive).unwrap();
        for line in HELD {
            source.set_spi(line, true).unwrap();
        }
        let saved = source.save_gic_snapshot(1).unwrap();
        assert_eq!(saved.spi_line_levels[..2], [1 << 8, 1 << 6]);

        let (restored, _restored_vcpu) = vm();
        // The kernel of the restored VM is asked, not what was written to it.
        let lines = || restored.save_gic_snapshot(1).unwrap().spi_line_levels;
        assert!(lines().iter().all(|&word| word == 0));
        restored.restore_gic_snapshot(&saved).unwrap();
        assert_eq!(lines(), saved.spi_line_levels);

        // The device lets go of its line in the restored VM, as it would have in the source.
        restored.set_spi(HELD[0], false).unwrap();
        assert_eq!(lines()[..2], [0, 1 << 6]);

        let redistributor = |snapshot: fabric_schema::arm64_state::GicV3Snapshot| {
            let [only] = snapshot.redistributors.try_into().unwrap();
            only
        };
        let (before, after) = (redistributor(saved), redistributor(restored.save_gic_snapshot(1).unwrap()));
        assert_eq!(after.waker & 0b10, 0, "the redistributor of a restored vCPU sleeps");
        assert_eq!(after.ctlr, before.ctlr);
    }

    #[test]
    #[ignore = "needs a host with KVM"]
    fn the_state_of_the_interrupt_controller_of_a_missing_vcpu_is_an_error() {
        let (vm, _vcpu) = vm();
        assert!(vm.save_gic_snapshot(2).is_err());
    }

    #[test]
    #[ignore = "needs a host with KVM"]
    fn a_guest_that_reads_an_evicted_page_gets_what_the_fault_server_puts_there() {
        /// `ldr x1, [x0]`, `movz x2, #0x900, lsl #16`, `str x1, [x2]`, `b .`
        const PROGRAM: [u32; 4] = [0xf940_0001, 0xd2a1_2002, 0xf900_0041, 0x1400_0000];
        /// Where the program writes what it read. Nothing is there, so the write comes to the VMM.
        const REPORT: u64 = 0x0900_0000;
        const EVICTED: u64 = 0x5a5a_5a5a_5a5a_5a5a;
        const SERVED: u64 = 0x1122_3344_5566_7788;
        /// Milliseconds after which a fault that does not come fails the test.
        const LIMIT: i32 = 60_000;

        let (vm, mut vcpu) = vm();
        assert!(vm.uffd_serves_evictions());
        let program: Vec<u8> = PROGRAM.iter().flat_map(|instruction| instruction.to_le_bytes()).collect();
        vm.write_guest(CORE_VMM_RAM_BASE_GPA, &program).unwrap();
        let page = usize::try_from(vm.host_page_size()).unwrap();
        let data = CORE_VMM_RAM_BASE_GPA + (RAM / 2) as u64;
        vm.write_guest(data, &EVICTED.to_le_bytes()).unwrap();
        vm.evict_host_page(data).unwrap();

        vcpu.set_boot_regs(CORE_VMM_RAM_BASE_GPA, data).unwrap();
        vcpu.set_powered_on(true).unwrap();
        std::thread::scope(|scope| {
            let guest = scope.spawn(|| loop {
                if let KvmVcpuExitEvent::MmioWrite { ipa, data, len } = vcpu.run_once_with_mmio(|_, _| {}, |_, _| {}).unwrap() {
                    break (ipa, u64::from_le_bytes(data), len);
                }
            });
            let fault = vm.wait_uffd_fault_gpa(LIMIT);
            let mut contents = vec![0; page];
            contents[..8].copy_from_slice(&SERVED.to_le_bytes());
            // Before anything can fail, because the vCPU waits in the kernel until then.
            vm.resolve_uffd_page(data, &contents).unwrap();
            assert_eq!(fault, Ok(Some(data)));
            assert_eq!(guest.join().unwrap(), (REPORT, SERVED, 8));
        });
    }

    #[test]
    #[ignore = "needs a host with KVM"]
    fn guests_with_the_memory_of_one_file_keep_what_they_write_to_themselves() {
        /// A multiple of the page size of every host.
        const BLOCK: usize = 1 << 16;
        const BLOCKS: usize = 4;
        let path = std::env::temp_dir().join(format!("map-ram-{}", std::process::id()));
        fs::write(&path, vec![7; BLOCKS * BLOCK]).unwrap();
        let create = || KvmArm64Vm::create((BLOCKS * BLOCK) as u64, 0, 40).unwrap();
        let guests = [(); 2].map(|()| {
            let guest = create();
            guest.map_ram(&fs::File::open(&path).unwrap()).unwrap();
            guest
        });
        let at = |block: usize| CORE_VMM_RAM_BASE_GPA + (block * BLOCK) as u64;
        let first_bytes = |guest: &KvmArm64Vm| {
            [0, 1, 2, 3].map(|block| {
                let mut byte = [0];
                guest.read_guest(at(block), &mut byte).unwrap();
                byte[0]
            })
        };

        guests[0].write_guest(at(1), &[1; 8]).unwrap();
        // One that the guest wrote to, and one that is still that of the file.
        for block in [1, 2] {
            guests[0].reclaim_host_frame(at(block), BLOCK).unwrap();
        }
        guests[0].write_guest(at(3), &[1; 8]).unwrap();
        assert_eq!(first_bytes(&guests[0]), [7, 0, 0, 1]);
        assert_eq!(first_bytes(&guests[1]), [7; 4]);
        assert!(fs::read(&path).unwrap().iter().all(|&byte| byte == 7), "a guest changed the file");
        assert!(guests[0].evict_host_page(at(0)).is_err());

        let short = path.with_extension("short");
        fs::write(&short, vec![7; BLOCK]).unwrap();
        assert!(create().map_ram(&fs::File::open(&short).unwrap()).is_err());
        fs::remove_file(short).unwrap();
        fs::remove_file(path).unwrap();
    }
}
