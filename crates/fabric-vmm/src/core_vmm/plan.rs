//! How many vCPUs, which memory and which processor features a VM gets on a host.

use fabric_schema::arm64_state::{
    Arm64FeatureBaseline, CORE_VMM_RAM_BASE_GPA, CORE_VMM_VIRTIO_MEM_BASE_GPA,
    CORE_VMM_VIRTIO_MEM_BLOCK_BYTES, CORE_VMM_VIRTIO_MEM_SECTION_BYTES, CoreVmmHostProfile,
    CoreVmmSnapshot, GuestTimerSource, validate_core_vmm_migration_pair,
};
use fabric_schema::cpu_abi::{GuestMemoryMap, address_bits, cap_pa_range};
use fabric_schema::guest_rpc::ACTIVE_VCPUS_FLAG;

use crate::core_vmm::protocol::CoreVmmBootSpec;

const MIN_MEMORY_BYTES: u64 = 64 * 1024 * 1024;

/// The shape of a VM, which it keeps for its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VmPlan {
    /// All vCPUs of the VM, online or not.
    pub vcpus: u32,
    pub ipa_bits: u32,
    /// Base memory.
    pub memory_bytes: u64,
    /// The region of `virtio-mem`.
    pub hotplug_bytes: u64,
    pub baseline: Arm64FeatureBaseline,
    /// Bits of `CTR_EL0` to hide from the guest, where the hypervisor can.
    pub hidden_coherence: u64,
}

#[cfg(any(test, target_arch = "aarch64"))]
impl VmPlan {
    /// Where an image of `len` bytes goes: after all memory of the VM. Fails if the guest has no addresses for it.
    pub(crate) fn image_gpa(&self, len: u64) -> Result<u64, String> {
        let gpa = (CORE_VMM_RAM_BASE_GPA + self.memory_bytes).max(CORE_VMM_VIRTIO_MEM_BASE_GPA + self.hotplug_bytes);
        if address_bits(gpa + len) > self.ipa_bits {
            return Err(format!("{}-bit physical addresses do not reach the end of an image of {len} bytes at 0x{gpa:x}", self.ipa_bits));
        }
        Ok(gpa)
    }
}

/// Plan a VM that boots on `host`. It takes no more addresses, elastic vCPUs and hotplug memory than every host of its pool allows, so that each of them can take it later. What `spec` asks for at the boot it gets even so, if `host` has it.
pub(crate) fn plan_boot(spec: &CoreVmmBootSpec, host: &CoreVmmHostProfile) -> Result<VmPlan, String> {
    let cpu = host.host_cpu.as_ref().ok_or("the profile of this host has no processor")?;
    let boot_vcpus = spec.vcpus.max(1);
    if boot_vcpus > cpu.max_vcpus {
        return Err(format!("the VM wants {boot_vcpus} vCPUs and this host allows {}", cpu.max_vcpus));
    }
    let elastic_vcpus = spec.max_vcpus.unwrap_or(boot_vcpus).min(cpu.max_vcpus);
    let vcpus = match spec.pool_limits {
        Some(pool) => pool.cap_vcpus(boot_vcpus, elastic_vcpus),
        None => elastic_vcpus.max(boot_vcpus),
    };

    let memory_bytes = spec.memory_bytes.max(MIN_MEMORY_BYTES).next_multiple_of(CORE_VMM_VIRTIO_MEM_BLOCK_BYTES);
    let map = GuestMemoryMap {
        ram_end: CORE_VMM_RAM_BASE_GPA + memory_bytes,
        hotplug_base: CORE_VMM_VIRTIO_MEM_BASE_GPA,
        hotplug_len: spec.max_memory_bytes.unwrap_or(0).saturating_sub(memory_bytes),
        hotplug_step: CORE_VMM_VIRTIO_MEM_SECTION_BYTES,
        above_hotplug_len: if spec.dax_image_path.is_some() { spec.dax_window_max } else { 0 },
    };
    let pool_ipa_bits = spec.pool_limits.map_or(cpu.max_ipa_bits, |pool| pool.max_ipa_bits);
    let ipa_bits = pool_ipa_bits.max(address_bits(map.ram_end)).min(cpu.max_ipa_bits);
    let baseline = Arm64FeatureBaseline {
        id_aa64mmfr0_el1: cap_pa_range(host.id_aa64.id_aa64mmfr0_el1, ipa_bits),
        ..host.id_aa64
    };
    Ok(VmPlan {
        vcpus,
        ipa_bits,
        memory_bytes,
        hotplug_bytes: map.cap_hotplug(ipa_bits)?,
        baseline,
        hidden_coherence: spec.pool_limits.map_or(0, |pool| pool.hidden_coherence(cpu)),
    })
}

/// The command line of the kernel of a VM with `vcpus`, of which it uses those that `spec` asks for.
///
/// A VM that shares time has all of them online, and tells its agent how many to use. In any other the kernel leaves the rest offline.
pub(crate) fn boot_cmdline(spec: &CoreVmmBootSpec, vcpus: u32) -> Result<String, String> {
    let active = spec.vcpus.max(1);
    let capped = spec.cmdline.split_whitespace().any(|word| word.starts_with("maxcpus=") || word.starts_with("nr_cpus="));
    let given = if spec.shares_time() {
        if capped {
            return Err("the command line keeps vCPUs offline, and this VM needs all of them online".into());
        }
        format!("{ACTIVE_VCPUS_FLAG}{active} {}", spec.cmdline)
    } else if vcpus > active && !capped {
        format!("maxcpus={active} {}", spec.cmdline)
    } else {
        spec.cmdline.clone()
    };
    Ok(given.trim().to_owned())
}

/// Plan the VM of `snapshot` on `host`. It keeps the shape that it has, so this fails on a host that does not have all of it.
pub(crate) fn plan_restore(snapshot: &CoreVmmSnapshot, host: &CoreVmmHostProfile) -> Result<VmPlan, String> {
    // A snapshot can reach this host by a road on which no daemon checked the pair. No guest reports that its kernel has moved its time off the counter.
    validate_core_vmm_migration_pair(&snapshot.source_profile, host, GuestTimerSource::ArchitecturalCounter)
        .map_err(|e| format!("snapshot cannot be restored on this host: {e}"))?;
    let guest = snapshot.source_profile.guest_cpu.as_ref().ok_or("the snapshot has no guest processor")?;
    if guest.vcpus != snapshot.vcpus_count {
        return Err(format!("the snapshot has {} vCPUs and its guest {}", snapshot.vcpus_count, guest.vcpus));
    }
    let map = GuestMemoryMap {
        ram_end: CORE_VMM_RAM_BASE_GPA + snapshot.memory_bytes,
        hotplug_base: CORE_VMM_VIRTIO_MEM_BASE_GPA,
        hotplug_len: snapshot.devices.virtio_mem_region_bytes.unwrap_or(0),
        hotplug_step: CORE_VMM_VIRTIO_MEM_SECTION_BYTES,
        above_hotplug_len: 0,
    };
    let reachable = map.cap_hotplug(guest.ipa_bits)?;
    if reachable != map.hotplug_len {
        return Err(format!(
            "the snapshot has {} bytes of hotplug memory and its addresses reach {reachable}",
            map.hotplug_len
        ));
    }
    Ok(VmPlan {
        vcpus: guest.vcpus,
        ipa_bits: guest.ipa_bits,
        memory_bytes: snapshot.memory_bytes,
        hotplug_bytes: map.hotplug_len,
        baseline: Arm64FeatureBaseline::intersect(host.id_aa64, snapshot.effective_baseline),
        // The kernel has chosen its cache maintenance already, and more coherence than it counts on does no harm.
        hidden_coherence: 0,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use fabric_schema::arm64_state::{
        Arm64CacheGeometry, CORE_VMM_SNAPSHOT_MAGIC, GicV3Snapshot, MotherboardDeviceSnapshot,
    };
    use fabric_schema::cpu_abi::{Arm64HostCpu, LateIdRegs, PoolVmLimits, UntrappedFeatures};
    use fabric_schema::runtime::VcpuElasticityMode;

    const GIB: u64 = 1 << 30;

    /// A host with addresses of `max_ipa_bits` for a VM and `max_vcpus`.
    pub(crate) fn host(max_ipa_bits: u32, max_vcpus: u32) -> CoreVmmHostProfile {
        let features = UntrappedFeatures { ssbs: 0, late: Some(LateIdRegs::default()) };
        CoreVmmHostProfile {
            os: "linux".into(),
            arch: "aarch64".into(),
            host_page_size: 4096,
            ipa_granule_bytes: 4096,
            cntfrq_hz: 1_000_000_000,
            cache_geometry: Arm64CacheGeometry::from_ctr_and_dczid(0x8444_c004, 0x4),
            host_dax_enabled: false,
            supported: true,
            id_aa64: Arm64FeatureBaseline { id_aa64mmfr0_el1: 0x5, ..Arm64FeatureBaseline::default() },
            host_cpu: Some(Arm64HostCpu {
                silicon: "midr:410fd4f1".into(),
                os_version: "linux".into(),
                ctr_el0: 0x8444_c004,
                clidr_el1: 0,
                max_ipa_bits,
                max_vcpus,
                midr_writable: false,
                present: features,
                visible: features,
            }),
            guest_cpu: None,
        }
    }

    pub(crate) fn spec() -> CoreVmmBootSpec {
        CoreVmmBootSpec {
            kernel_path: String::new(),
            initrd_path: None,
            cmdline: String::new(),
            vcpus: 2,
            memory_bytes: GIB,
            disk_path: None,
            disk_readonly: false,
            workspace_dir: None,
            vsock_socket: None,
            net_socket: None,
            serial_log: None,
            guest_cid: 3,
            enable_vsock: true,
            use_mmio_timer_24mhz: true,
            max_vcpus: Some(100),
            max_memory_bytes: Some(200 * GIB),
            swap_bytes: None,
            dax_image_path: None,
            dax_window_max: 0,
            pool_limits: None,
            elasticity: None,
        }
    }

    /// What a VM of `plan` leaves in a snapshot on `host`.
    pub(crate) fn snapshot(plan: &VmPlan, host: &CoreVmmHostProfile) -> CoreVmmSnapshot {
        let cpu = host.host_cpu.as_ref().unwrap();
        CoreVmmSnapshot {
            magic: CORE_VMM_SNAPSHOT_MAGIC.to_vec(),
            version: 1,
            vcpus_count: plan.vcpus,
            memory_bytes: plan.memory_bytes,
            ram_base_gpa: CORE_VMM_RAM_BASE_GPA,
            source_profile: CoreVmmHostProfile {
                guest_cpu: Some(cpu.guest(plan.vcpus, plan.ipa_bits)),
                ..host.clone()
            },
            effective_baseline: plan.baseline,
            vcpus: Vec::new(),
            gic: GicV3Snapshot::default(),
            devices: MotherboardDeviceSnapshot {
                virtio_mem_region_bytes: Some(plan.hotplug_bytes),
                ..MotherboardDeviceSnapshot::default()
            },
            level0_unmodified: false,
            fdt_bytes: Vec::new(),
            fdt_gpa: 0,
        }
    }

    #[test]
    fn a_vm_does_not_see_the_coherence_that_a_host_of_its_pool_lacks() {
        use fabric_schema::cpu_abi::{CTR_IDC, clidr_without_idc};

        let mut lacking = host(48, 120);
        let cpu = lacking.host_cpu.as_mut().unwrap();
        cpu.clidr_el1 = clidr_without_idc(cpu.ctr_el0);
        let mut coherent = lacking.clone();
        coherent.host_cpu.as_mut().unwrap().ctr_el0 |= CTR_IDC;

        assert_eq!(plan_boot(&spec(), &coherent).unwrap().hidden_coherence, 0);
        let pool_limits = PoolVmLimits::of([coherent.host_cpu.as_ref().unwrap(), lacking.host_cpu.as_ref().unwrap()]);
        let plan = plan_boot(&CoreVmmBootSpec { pool_limits, ..spec() }, &coherent).unwrap();
        assert_eq!(plan.hidden_coherence, CTR_IDC);
    }

    #[test]
    fn a_vm_takes_what_every_host_of_the_pool_allows() {
        let big = host(48, 120);
        let alone = plan_boot(&spec(), &big).unwrap();
        assert_eq!((alone.vcpus, alone.ipa_bits, alone.hotplug_bytes), (100, 48, 199 * GIB));

        let small = host(36, 8);
        let pool = PoolVmLimits::of([big.host_cpu.as_ref().unwrap(), small.host_cpu.as_ref().unwrap()]);
        let plan = plan_boot(&CoreVmmBootSpec { pool_limits: pool, ..spec() }, &big).unwrap();
        assert_eq!((plan.vcpus, plan.ipa_bits, plan.hotplug_bytes), (8, 36, 48 * GIB));
        assert_eq!(plan.baseline.id_aa64mmfr0_el1, 1, "the guest sees the addresses it has");

        assert!(plan_restore(&snapshot(&alone, &big), &small).is_err());
        let restored = plan_restore(&snapshot(&plan, &big), &small).unwrap();
        assert_eq!(restored, plan);
    }

    #[test]
    fn an_image_follows_all_memory_within_the_addresses_of_the_guest() {
        let image = |spec: CoreVmmBootSpec| CoreVmmBootSpec { dax_image_path: Some(String::new()), dax_window_max: GIB, ..spec };
        let small = host(36, 8);
        let plan = plan_boot(&image(spec()), &small).unwrap();
        assert_eq!(plan.hotplug_bytes, 47 * GIB, "elastic memory leaves room for it");
        assert_eq!(plan.image_gpa(GIB), Ok(63 * GIB));
        assert_eq!(plan_restore(&snapshot(&plan, &small), &small).unwrap().image_gpa(GIB), Ok(63 * GIB));

        let full = plan_boot(&spec(), &small).unwrap();
        assert!(full.image_gpa(GIB).unwrap_err().contains("36-bit"), "a VM that booted without one has no room");

        let large = plan_boot(&image(CoreVmmBootSpec { memory_bytes: 20 * GIB, ..spec() }), &small).unwrap();
        assert_eq!(large.image_gpa(GIB), Ok(21 * GIB), "the base memory reaches past the place of the elastic memory");
    }

    #[test]
    fn a_vm_gets_what_it_boots_with_though_the_pool_has_less() {
        let pool_limits = Some(PoolVmLimits { max_ipa_bits: 32, max_vcpus: 1, coherence: 0 });
        let plan = plan_boot(&CoreVmmBootSpec { memory_bytes: 8 * GIB, pool_limits, ..spec() }, &host(48, 120)).unwrap();
        assert_eq!((plan.vcpus, plan.memory_bytes, plan.ipa_bits), (2, 8 * GIB, 34));
        assert_eq!(plan.hotplug_bytes, 0);
    }

    #[test]
    fn a_host_refuses_a_vm_that_it_has_too_little_for() {
        assert!(plan_boot(&spec(), &host(48, 1)).unwrap_err().contains("2 vCPUs"));
        let wide = CoreVmmBootSpec { memory_bytes: 8 * GIB, ..spec() };
        assert!(plan_boot(&wide, &host(32, 8)).unwrap_err().contains("32-bit"));
    }

    #[test]
    fn a_snapshot_is_restored_only_with_all_of_its_shape() {
        let host = host(40, 8);
        let plan = plan_boot(&spec(), &host).unwrap();
        let good = snapshot(&plan, &host);
        assert_eq!(plan_restore(&good, &host), Ok(plan));

        let other_counter = CoreVmmHostProfile { cntfrq_hz: 24_000_000, ..host.clone() };
        assert!(plan_restore(&good, &other_counter).unwrap_err().contains("counter frequencies"));

        let mut untold = good.clone();
        untold.source_profile.guest_cpu = None;
        assert!(plan_restore(&untold, &host).unwrap_err().contains("source"));

        let vcpus = CoreVmmSnapshot { vcpus_count: 9, ..good.clone() };
        assert!(plan_restore(&vcpus, &host).unwrap_err().contains("9 vCPUs"));

        let mut memory = good;
        memory.devices.virtio_mem_region_bytes = Some(1 << 41);
        assert!(plan_restore(&memory, &host).unwrap_err().contains("hotplug"));
    }

    #[test]
    fn a_vm_that_shares_time_boots_with_all_its_vcpus_online() {
        let with = |elasticity, cmdline: &str| CoreVmmBootSpec { cmdline: cmdline.into(), elasticity, ..spec() };
        let shares = Some(VcpuElasticityMode::OriginMaxVcpusCpuset);
        assert_eq!(boot_cmdline(&with(shares, "quiet"), 8).unwrap(), "fabric.vcpus=2 quiet");
        for capped in ["quiet maxcpus=2", "nr_cpus=2"] {
            boot_cmdline(&with(shares, capped), 8).unwrap_err();
            assert_eq!(boot_cmdline(&with(None, capped), 8).unwrap(), capped);
        }
        for mode in [None, Some(VcpuElasticityMode::PsciHotplug)] {
            assert_eq!(boot_cmdline(&with(mode, "quiet"), 8).unwrap(), "maxcpus=2 quiet");
            assert_eq!(boot_cmdline(&with(mode, "quiet"), 2).unwrap(), "quiet");
        }
    }
}
