//! Pure-Rust driver for Apple `Hypervisor.framework` (`core.hvf`, zero C headers/shims).

use serde::{Deserialize, Serialize};

/// Structured execution & dirty-page snapshot report from `AppleHypervisorDriver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HvfExecutionReport {
    pub executed: bool,
    pub exit_reason: u32,
    pub exception_syndrome: u64,
    pub final_x0: u64,
    pub dirty_fault_count: u32,
    pub dirty_page_hashes_hex: Vec<String>,
}

/// Pure-Rust Apple Silicon `Hypervisor.framework` driver (`core.hvf`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AppleHypervisorDriver;

impl AppleHypervisorDriver {
    /// Execute an Apple Silicon guest snippet trapping a write-protected dirty page (`HV_MEMORY_READ`),
    /// recording the faulted IPA page, restoring write access (`hv_vm_protect`), resuming until
    /// `HVC #0` exit, and returning 4 KB BLAKE3 dirty-page digests + register output.
    pub fn execute_arm64_dirty_ram_smoke() -> Result<HvfExecutionReport, String> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            run_arm64_hvf_smoke()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            Err("AppleHypervisorDriver ARM64 smoke requires macOS Apple Silicon".to_string())
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod darwin_arm64_ffi {
    use super::HvfExecutionReport;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::ffi::c_void;
    use std::ptr;

    const PAGE_SIZE: usize = 16_384;
    const HV_SUCCESS: i32 = 0;
    const HV_MEMORY_READ: u64 = 1 << 0;
    const HV_MEMORY_WRITE: u64 = 1 << 1;
    const HV_MEMORY_EXEC: u64 = 1 << 2;

    const HV_EXIT_REASON_EXCEPTION: u32 = 1;
    const HV_REG_X0: u32 = 0;
    const HV_REG_X1: u32 = 1;
    const HV_REG_PC: u32 = 31;
    const HV_REG_CPSR: u32 = 34;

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
        fn hv_vm_create(config: *mut c_void) -> i32;
        fn hv_vm_destroy() -> i32;
        fn hv_vm_map(addr: *mut c_void, ipa: u64, size: usize, flags: u64) -> i32;
        fn hv_vm_unmap(ipa: u64, size: usize) -> i32;
        fn hv_vm_protect(ipa: u64, size: usize, flags: u64) -> i32;
        fn hv_vcpu_create(vcpu: *mut u64, exit: *mut *mut HvVcpuExit, config: *mut c_void) -> i32;
        fn hv_vcpu_destroy(vcpu: u64) -> i32;
        fn hv_vcpu_run(vcpu: u64) -> i32;
        fn hv_vcpu_get_reg(vcpu: u64, reg: u32, value: *mut u64) -> i32;
        fn hv_vcpu_set_reg(vcpu: u64, reg: u32, value: u64) -> i32;
    }

    fn check_hv(op: &str, rc: i32) -> Result<(), String> {
        if rc == HV_SUCCESS {
            Ok(())
        } else {
            Err(format!("{op} failed with hv_return_t 0x{rc:08x}"))
        }
    }

    fn to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0xf) as usize] as char);
        }
        s
    }

    pub fn run_arm64_hvf_smoke() -> Result<HvfExecutionReport, String> {
        let layout = Layout::from_size_align(PAGE_SIZE * 2, PAGE_SIZE)
            .map_err(|e| format!("layout: {e}"))?;

        // SAFETY: Allocates two page-aligned zeroed 16 KB pages on Apple Silicon, maps them into
        // a dedicated HVF VM, executes 4 fixed AArch64 instructions trapping once on a RO data
        // page for dirty tracking, and cleanly tears down vCPU + VM + heap allocation on all paths.
        unsafe {
            let mem = alloc_zeroed(layout);
            if mem.is_null() {
                return Err("alloc_zeroed failed".into());
            }

            // Guest ARM64 code at IPA 0x4000_0000:
            //   movz x0, #42       -> 0xd280_0540
            //   add  x0, x0, #8    -> 0x9100_2000
            //   str  x0, [x1]      -> 0xf900_0020   (triggers dirty-RAM write fault on RO page!)
            //   hvc  #0            -> 0xd400_0002
            let code_words: [u32; 4] = [0xd280_0540, 0x9100_2000, 0xf900_0020, 0xd400_0002];
            for (idx, word) in code_words.iter().enumerate() {
                let le = word.to_le_bytes();
                ptr::copy_nonoverlapping(le.as_ptr(), mem.add(idx * 4), 4);
            }

            let code_ipa: u64 = 0x4000_0000;
            let data_ipa: u64 = code_ipa + (PAGE_SIZE as u64);

            check_hv("hv_vm_create", hv_vm_create(ptr::null_mut()))?;
            let res = (|| -> Result<HvfExecutionReport, String> {
                check_hv(
                    "hv_vm_map(code)",
                    hv_vm_map(
                        mem.cast(),
                        code_ipa,
                        PAGE_SIZE,
                        HV_MEMORY_READ | HV_MEMORY_EXEC,
                    ),
                )?;
                // Map data page read-only initially to force hardware dirty-tracking exit.
                check_hv(
                    "hv_vm_map(data-ro)",
                    hv_vm_map(
                        mem.add(PAGE_SIZE).cast(),
                        data_ipa,
                        PAGE_SIZE,
                        HV_MEMORY_READ,
                    ),
                )?;

                let mut vcpu: u64 = 0;
                let mut exit_ptr: *mut HvVcpuExit = ptr::null_mut();
                check_hv(
                    "hv_vcpu_create",
                    hv_vcpu_create(&mut vcpu, &mut exit_ptr, ptr::null_mut()),
                )?;

                let inner = (|| -> Result<HvfExecutionReport, String> {
                    check_hv("hv_vcpu_set_reg(PC)", hv_vcpu_set_reg(vcpu, HV_REG_PC, code_ipa))?;
                    // EL1h PSR (D|A|I|F masked, Mode=EL1h 0b0101 = 0x3c5)
                    check_hv(
                        "hv_vcpu_set_reg(CPSR)",
                        hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5),
                    )?;
                    check_hv("hv_vcpu_set_reg(X1)", hv_vcpu_set_reg(vcpu, HV_REG_X1, data_ipa))?;

                    let mut dirty_faults: u32 = 0;
                    let mut last_reason: u32 = 0;
                    let mut last_syndrome: u64 = 0;

                    for _ in 0..8 {
                        check_hv("hv_vcpu_run", hv_vcpu_run(vcpu))?;
                        let exit = *exit_ptr;
                        last_reason = exit.reason;
                        if exit.reason != HV_EXIT_REASON_EXCEPTION {
                            continue;
                        }
                        last_syndrome = exit.exception.syndrome;
                        let ec = (last_syndrome >> 26) & 0x3f;
                        // EC 0x24 = Data Abort from lower EL (dirty write trap on data_ipa)
                        if ec == 0x24 {
                            dirty_faults = dirty_faults.saturating_add(1);
                            check_hv(
                                "hv_vm_protect(data-rw)",
                                hv_vm_protect(data_ipa, PAGE_SIZE, HV_MEMORY_READ | HV_MEMORY_WRITE),
                            )?;
                            continue;
                        }
                        // EC 0x16 = HVC instruction execution in AArch64 -> clean guest stop
                        if ec == 0x16 {
                            break;
                        }
                        return Err(format!(
                            "unexpected guest exception EC=0x{ec:02x} ESR=0x{last_syndrome:016x}"
                        ));
                    }

                    let mut final_x0: u64 = 0;
                    check_hv("hv_vcpu_get_reg(X0)", hv_vcpu_get_reg(vcpu, HV_REG_X0, &mut final_x0))?;

                    let data_slice = std::slice::from_raw_parts(mem.add(PAGE_SIZE), PAGE_SIZE);
                    let mut stored = [0u8; 8];
                    stored.copy_from_slice(&data_slice[0..8]);
                    let mem_val = u64::from_le_bytes(stored);
                    if mem_val != 50 {
                        return Err(format!(
                            "expected guest dirty RAM value 50, observed {mem_val}"
                        ));
                    }

                    let dirty_page_hashes_hex: Vec<String> = data_slice
                        .chunks(4096)
                        .map(|c| to_hex(blake3::hash(c).as_bytes()))
                        .collect();

                    Ok(HvfExecutionReport {
                        executed: true,
                        exit_reason: last_reason,
                        exception_syndrome: last_syndrome,
                        final_x0,
                        dirty_fault_count: dirty_faults,
                        dirty_page_hashes_hex,
                    })
                })();

                let _ = hv_vcpu_destroy(vcpu);
                inner
            })();

            let _ = hv_vm_unmap(code_ipa, PAGE_SIZE);
            let _ = hv_vm_unmap(data_ipa, PAGE_SIZE);
            let _ = hv_vm_destroy();
            dealloc(mem, layout);
            res
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use darwin_arm64_ffi::run_arm64_hvf_smoke;
