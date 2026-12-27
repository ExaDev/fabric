//! Unit tests for `core.vmm` FDT, feature masking, cross-OS gates, GICv3 snapshots, and RAM paging.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use fabric_schema::arm64_state::{
    Arm64CacheGeometry, Arm64FeatureBaseline, CORE_VMM_RAM_BASE_GPA, CORE_VMM_SNAPSHOT_MAGIC,
    CoreVmmHostProfile, CoreVmmSnapshot, GicV3Snapshot, MotherboardDeviceSnapshot,
    GuestTimerSource, validate_core_vmm_migration_pair,
};
use fabric_schema::cpu_abi::{Arm64HostCpu, LateIdRegs, UntrappedFeatures};
use fabric_schema::identity::{FabricId, HostId, derive_entity_id};
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, CheckpointAbi, LivenessAndIdleSource, MediaType,
    MobilityMode, RuntimeId, StatePresenterKind,
};
use fabric_traits::{ExecutionRuntime, RuntimeClaimSpec};

use crate::core_vmm::devices::GicSpiShadow;
use crate::core_vmm::driver::CoreVmmRuntime;
use crate::core_vmm::fdt::{Arm64FdtSpec, build_arm64_fdt};
use crate::core_vmm::host_tree::HostTree;
use crate::core_vmm::memory::{CoreVmmMemory, InMemoryRamPager};

#[test]
fn fdt_emits_24mhz_mmio_timer_or_armv8_timer() {
    let fdt_mmio = build_arm64_fdt(&Arm64FdtSpec {
        vcpus: 2,
        memory_bytes: 512 * 1024 * 1024,
        cmdline: "console=ttyAMA0".into(),
        initrd_range: Some((0x4800_0000, 0x4860_0000)),
        virtio_mmio_slots: 5,
        use_mmio_timer_24mhz: true,
    })
    .unwrap();
    let s = String::from_utf8_lossy(&fdt_mmio);
    assert!(s.contains("arm,armv7-timer-mem"));
    assert!(s.contains("arm,armv8-timer"));
    assert!(s.contains("clocksource=arch_mmio_counter"));
    assert!(s.contains("arm,gic-v3"));
    assert!(s.contains("arm,pl011"));
    assert!(s.contains("arm,pl031"));
    assert!(s.contains("microsoft,vmgenid"));
    assert!(s.contains("virtio,mmio"));
    assert!(s.contains("arm64.nopauth"));
    assert!(s.contains("arm64.nobti"));
    assert!(s.contains("arm64.nomte"));

    let fdt_arch = build_arm64_fdt(&Arm64FdtSpec {
        vcpus: 1,
        memory_bytes: 256 * 1024 * 1024,
        cmdline: String::new(),
        initrd_range: None,
        virtio_mmio_slots: 2,
        use_mmio_timer_24mhz: false,
    })
    .unwrap();
    let s2 = String::from_utf8_lossy(&fdt_arch);
    assert!(s2.contains("arm,armv8-timer"));
    assert!(!s2.contains("arm,armv7-timer-mem"));
}

#[test]
fn fdt_supports_20_vcpus_and_7_virtio_slots() {
    let fdt = build_arm64_fdt(&Arm64FdtSpec {
        vcpus: 20,
        memory_bytes: 2 * 1024 * 1024 * 1024,
        cmdline: "maxcpus=4 console=ttyAMA0".into(),
        initrd_range: None,
        virtio_mmio_slots: 7,
        use_mmio_timer_24mhz: true,
    })
    .unwrap();
    let s = String::from_utf8_lossy(&fdt);
    assert!(s.contains("cpu@103"));
    assert!(fdt.windows(4).any(|w| w == 0x0000_0103u32.to_be_bytes()));
    assert!(s.contains("virtio_mmio@a006000"));
    assert!(s.contains("maxcpus=4"));
    // Confirm GICv3 redistributor length covers 20 * 128 KiB (0x0028_0000).
    let expected_gicr_len = (20u64 * 0x0002_0000).to_be_bytes();
    assert!(fdt.windows(8).any(|w| w == expected_gicr_len));
}

#[test]
fn arm64_feature_baseline_and_cross_os_gates() {
    let raw = Arm64FeatureBaseline {
        id_aa64pfr0_el1: 0x1101_0010_2111_1111, // SVE nibble = 1
        id_aa64pfr1_el1: 0x0000_0000_0100_0121, // BTI/SSBS/MTE/SME
        id_aa64isar0_el1: 0x1221_1111_1021_2120,
        id_aa64isar1_el1: 0x1111_1111_0021_1002,
        id_aa64mmfr0_el1: 0x1000_0f10_0002,
        id_aa64mmfr1_el1: 0x1000_1110_1031_2122, // HCX [43:40] = 1, ECBHB [63:60] = 1
        id_aa64mmfr2_el1: 0x1221_0111_1000_1011, // E0PD [63:60] = 1, EVT [51:48] = 1
        id_aa64dfr0_el1: 0x1030_50f9,
    };
    let san = Arm64FeatureBaseline::sanitize_host(raw);
    assert_eq!((san.id_aa64pfr0_el1 >> 32) & 0xf, 0); // SVE cleared
    assert_eq!(san.id_aa64pfr1_el1, 0); // BTI/SSBS/MTE/SME cleared
    assert_eq!((san.id_aa64isar1_el1 >> 4) & 0xff, 0); // PAC cleared
    assert_eq!((san.id_aa64isar1_el1 >> 24) & 0xff, 0); // GPA/GPI cleared
    assert_eq!((san.id_aa64mmfr1_el1 >> 40) & 0xf, 0); // HCX cleared
    assert_eq!((san.id_aa64mmfr1_el1 >> 60) & 0xf, 0); // ECBHB cleared
    assert_eq!((san.id_aa64mmfr2_el1 >> 60) & 0xf, 0); // E0PD cleared
    assert_eq!((san.id_aa64dfr0_el1 >> 4) & 0xff, 0); // Trace/PMU cleared

    // Apple Silicon reports GIC [27:24] = 0 in ID_AA64PFR0_EL1 even though HVF enables GICv3.
    let mut mac_raw = raw;
    mac_raw.id_aa64pfr0_el1 = 0x1101_0000_1011_0011; // GIC = 0
    let mac_san = Arm64FeatureBaseline::sanitize_host(mac_raw);
    assert_eq!((mac_san.id_aa64pfr0_el1 >> 24) & 0xf, 1);

    // Inverted TGran64 nibble (0xf = unsupported) must remain 0xf across intersect().
    let a = Arm64FeatureBaseline {
        id_aa64mmfr0_el1: 0x1000_0f10_0002,
        ..mac_san
    };
    let b = Arm64FeatureBaseline {
        id_aa64mmfr0_el1: 0x2100_0222_0010_1122,
        ..san
    };
    let inter = Arm64FeatureBaseline::intersect(a, b);
    assert_eq!((inter.id_aa64mmfr0_el1 >> 24) & 0xf, 0xf);
    assert_eq!((inter.id_aa64pfr0_el1 >> 24) & 0xf, 1);

    let geom = Arm64CacheGeometry::from_ctr_and_dczid(0x8444_c004, 0x4);
    assert_eq!(geom.icache_line_bytes, 64);
    assert_eq!(geom.dcache_line_bytes, 64);
    assert_eq!(geom.dczva_block_bytes, 64);
    assert!(!geom.dczva_prohibited);

    let features = UntrappedFeatures { ssbs: 0, late: Some(LateIdRegs::default()) };
    let cpu = Arm64HostCpu {
        silicon: "apple:1".into(),
        os_version: "macos 27.0".into(),
        ctr_el0: 0x8444_c004,
        clidr_el1: 0,
        max_ipa_bits: 36,
        max_vcpus: 64,
        midr_writable: false,
        present: features,
        visible: features,
    };
    let mac = CoreVmmHostProfile {
        os: "macos".into(),
        arch: "aarch64".into(),
        host_page_size: 16_384,
        ipa_granule_bytes: 4096,
        cntfrq_hz: 24_000_000,
        cache_geometry: geom.clone(),
        host_dax_enabled: false,
        supported: true,
        id_aa64: san,
        host_cpu: Some(cpu.clone()),
        guest_cpu: Some(cpu.guest(2, 36)),
    };
    let mut lin = mac.clone();
    lin.os = "linux".into();
    lin.host_page_size = 4096;
    lin.cntfrq_hz = 1_000_000_000;

    // Cross-OS Linux guest passes with DAX off.
    assert!(validate_core_vmm_migration_pair(&mac, &lin, GuestTimerSource::ParavirtualTimer).is_ok());
    // Non-Linux Level 0 guest rejects mismatched CNTFRQ_EL0.
    assert!(validate_core_vmm_migration_pair(&mac, &lin, GuestTimerSource::ArchitecturalCounter).is_err());
    // Cross-page-size with DAX enabled fails closed.
    let mut lin_dax = lin.clone();
    lin_dax.host_dax_enabled = true;
    assert!(validate_core_vmm_migration_pair(&mac, &lin_dax, GuestTimerSource::ParavirtualTimer).is_err());
    // 64 KiB Linux host fails closed.
    let mut lin_64k = lin.clone();
    lin_64k.host_page_size = 65_536;
    assert!(validate_core_vmm_migration_pair(&mac, &lin_64k, GuestTimerSource::ParavirtualTimer).is_err());
    // A pair that does not tell what the guest was given, or what the destination has, fails closed.
    let untold = CoreVmmHostProfile { guest_cpu: None, ..mac.clone() };
    assert!(validate_core_vmm_migration_pair(&untold, &lin, GuestTimerSource::ParavirtualTimer).unwrap_err().contains("source"));
    let untold = CoreVmmHostProfile { host_cpu: None, ..lin.clone() };
    assert!(validate_core_vmm_migration_pair(&mac, &untold, GuestTimerSource::ParavirtualTimer).unwrap_err().contains("destination"));
    // The guest of the source is what has to fit, not the processors of the source.
    let mut few_vcpus = lin.clone();
    few_vcpus.host_cpu = Some(Arm64HostCpu { max_vcpus: 1, ..cpu });
    assert!(validate_core_vmm_migration_pair(&mac, &few_vcpus, GuestTimerSource::ParavirtualTimer).unwrap_err().contains("2 vCPUs"));
    // Cache geometry mismatch fails closed.
    let mut lin_diff_cache = lin;
    lin_diff_cache.cache_geometry.dcache_line_bytes = 128;
    assert!(validate_core_vmm_migration_pair(&mac, &lin_diff_cache, GuestTimerSource::ParavirtualTimer).is_err());
}

#[test]
fn memory_pin_shadow_live_exclusion_and_remote_paging() {
    let mem = CoreVmmMemory::new_mock(64 * 1024);
    mem.attach_pager(Arc::new(InMemoryRamPager::default())).unwrap();
    let gpa = CORE_VMM_RAM_BASE_GPA + 8192;
    let payload = [0x5au8; 4096];
    mem.write_guest(gpa, &payload).unwrap();

    // Eviction denied when DMA-pinned.
    let guard = mem.pin_range(gpa, 128).unwrap();
    assert!(mem.evict_page(gpa).is_err());
    drop(guard);

    // Eviction denied when shadow_live is active.
    mem.set_shadow_live_active(true);
    assert!(mem.evict_page(gpa).is_err());
    mem.set_shadow_live_active(false);

    // Eviction denied on non-wired / WAN links.
    mem.set_wired_link_ok(false);
    assert!(mem.evict_page(gpa).is_err());
    mem.set_wired_link_ok(true);

    // Evict -> the backing is gone -> prefault restores the exact bytes.
    mem.evict_page(gpa).unwrap();
    assert!(mem.is_page_evicted(gpa));
    assert_eq!(mem.prefault_all_evicted().unwrap(), 1);
    assert!(!mem.is_page_evicted(gpa));
    let mut restored = [0u8; 4096];
    mem.read_guest(gpa, &mut restored).unwrap();
    assert_eq!(restored, payload);
    assert_eq!(mem.evicted_count(), 1);
    assert_eq!(mem.fault_in_count(), 1);
}

#[test]
fn gic_spi_shadow_and_snapshot_cbor_roundtrip() {
    let spi = GicSpiShadow::new(Arc::new(|_, _| Ok(())));
    spi.set_spi_level(1, true);
    spi.set_spi_level(4, true);
    let levels = spi.snapshot();
    assert_eq!(levels[0], (1 << 1) | (1 << 4));

    let gic = GicV3Snapshot {
        gicd_ctlr: 0x53,
        spi_line_levels: levels,
        ..Default::default()
    };
    let snap = CoreVmmSnapshot {
        magic: CORE_VMM_SNAPSHOT_MAGIC.to_vec(),
        version: 1,
        vcpus_count: 2,
        memory_bytes: 512 * 1024 * 1024,
        ram_base_gpa: CORE_VMM_RAM_BASE_GPA,
        source_profile: CoreVmmHostProfile {
            os: "macos".into(),
            arch: "aarch64".into(),
            host_page_size: 16_384,
            ipa_granule_bytes: 4096,
            cntfrq_hz: 24_000_000,
            cache_geometry: Arm64CacheGeometry::from_ctr_and_dczid(0x8444_c004, 0x4),
            host_dax_enabled: false,
            supported: true,
            id_aa64: Arm64FeatureBaseline::default(),
            host_cpu: None,
            guest_cpu: None,
        },
        effective_baseline: Arm64FeatureBaseline::default(),
        vcpus: Vec::new(),
        gic,
        devices: MotherboardDeviceSnapshot::default(),
        level0_unmodified: false,
        fdt_bytes: vec![0xd0, 0x0d, 0xfe, 0xed],
        fdt_gpa: CORE_VMM_RAM_BASE_GPA + 0x0800_0000,
    };
    let enc = minicbor::to_vec(&snap).unwrap();
    let dec: CoreVmmSnapshot = minicbor::decode(&enc).unwrap();
    assert_eq!(dec, snap);
}

#[tokio::test]
async fn core_vmm_runtime_advertises_unified_arm64_mobility() {
    let rt = CoreVmmRuntime::new(HostId([1; 32]), FabricId([1, 2, 3, 4, 5]));
    let caps = rt.capabilities();
    assert_eq!(caps.runtime_id.as_str(), RuntimeId::CORE_VMM);
    assert_eq!(caps.checkpoint_abi(), CheckpointAbi::UnifiedArm64Vmm);
    assert_eq!(
        caps.mobility_modes(),
        vec![
            MobilityMode::ColdCheckpoint,
            MobilityMode::LivePreCopy,
            MobilityMode::ShadowLiveRemus,
        ]
    );
    let ent = derive_entity_id(b"pk", b"vmm1").unwrap();
    let h = rt
        .claim(RuntimeClaimSpec {
            session_id: [0x33; 16],
            entity_id: ent,
            runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: [0x44; 32],
                media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
                size_bytes: 1024,
                manifest_cbor: vec![0xa0],
                boot_payload: None,
                extra: BTreeMap::new(),
            },
            presenter_kind: StatePresenterKind::VmAttach,
            liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            vcpus: 2,
            memory_bytes: 256 * 1024 * 1024,
            extra: BTreeMap::new(),
        })
        .await
        .unwrap();
    let ck = rt.checkpoint(&h).await.unwrap();
    assert_ne!(ck.cas_root.0, [0; 32]);
    rt.quiesce(&h).await.unwrap();
}

#[test]
fn fdt_prepends_guards_before_level0_init_args() {
    let fdt = build_arm64_fdt(&Arm64FdtSpec {
        vcpus: 2,
        memory_bytes: 512 * 1024 * 1024,
        cmdline: "root=/dev/vda rw init=/bin/sh -- -c \"echo ok\"".into(),
        initrd_range: None,
        virtio_mmio_slots: 3,
        use_mmio_timer_24mhz: true,
    })
    .unwrap();
    let s = String::from_utf8_lossy(&fdt);
    let idx_guard = s.find("arm64.nopauth").expect("nopauth guard present");
    let idx_clk = s
        .find("clocksource=arch_mmio_counter")
        .expect("clocksource present");
    let idx_dash = s.find("-- -c").expect("init args present");
    assert!(idx_guard < idx_dash);
    assert!(idx_clk < idx_dash);
}

fn tree(dir: &Path) -> HostTree {
    HostTree::open(dir, false).unwrap()
}

#[test]
fn virtiofs_resolves_deterministic_inode_on_fresh_instance() {
    let dir = std::env::temp_dir().join(format!("fabric-vfs-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = Path::new("marker.txt");
    std::fs::write(dir.join(marker), b"HELLO").unwrap();

    let fs1 = crate::core_vmm::virtio::VirtioFsDevice::new("workspace", tree(&dir));
    let ino1 = fs1.deterministic_inode_for(marker);
    assert!(ino1 >= 2);

    let mut fs2 = crate::core_vmm::virtio::VirtioFsDevice::new("workspace", tree(&dir));
    let resolved = fs2.resolve_inode(ino1);
    assert_eq!(resolved.as_deref(), Some(marker));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn virtio_net_replies_inline_to_gateway_arp() {
    let mut arp_req = vec![0u8; 42];
    arp_req[0..6].fill(0xff);
    arp_req[6..12].copy_from_slice(&[0x02, 0xfa, 0xb0, 0x00, 0x00, 0x01]);
    arp_req[12..14].copy_from_slice(&[0x08, 0x06]);
    arp_req[14..20].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04]);
    arp_req[20..22].copy_from_slice(&[0x00, 0x01]); // request
    arp_req[22..28].copy_from_slice(&[0x02, 0xfa, 0xb0, 0x00, 0x00, 0x01]);
    arp_req[28..32].copy_from_slice(&[10, 200, 0, 42]);
    arp_req[38..42].copy_from_slice(&[10, 200, 0, 1]);

    let reply = crate::core_vmm::virtio::VirtioNetDevice::maybe_build_arp_reply(&arp_req)
        .expect("ARP reply synthesized");
    assert_eq!(&reply[20..22], &[0x00, 0x02]);
    assert_eq!(&reply[22..28], &[0x02, 0xfa, 0xb0, 0x00, 0x00, 0xfe]);
    assert_eq!(&reply[28..32], &[10, 200, 0, 1]);
    assert_eq!(&reply[38..42], &[10, 200, 0, 42]);
}

#[test]
fn virtiofs_fuse_create_and_mkdir_use_linux_offsets() {
    let dir = std::env::temp_dir().join(format!("fabric-vfs-create-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut dev = crate::core_vmm::virtio::VirtioFsDevice::new("workspace", tree(&dir));

    let mut create_req = Vec::new();
    create_req.extend_from_slice(&0u32.to_le_bytes()); // len (unused by handle_fuse)
    create_req.extend_from_slice(&35u32.to_le_bytes()); // FUSE_CREATE
    create_req.extend_from_slice(&1u64.to_le_bytes()); // unique
    create_req.extend_from_slice(&1u64.to_le_bytes()); // nodeid (root)
    create_req.extend_from_slice(&0u64.to_le_bytes()); // uid, gid
    create_req.extend_from_slice(&0u64.to_le_bytes()); // pid, padding
    create_req.extend_from_slice(&0u32.to_le_bytes()); // flags
    create_req.extend_from_slice(&0o100644u32.to_le_bytes()); // mode
    create_req.extend_from_slice(&0o022u32.to_le_bytes()); // umask
    create_req.extend_from_slice(&0u32.to_le_bytes()); // open_flags
    create_req.extend_from_slice(b"hello.py\0");

    let create_resp = dev.handle_fuse(&create_req).expect("create reply");
    assert_eq!(i32::from_le_bytes(create_resp[4..8].try_into().unwrap()), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("hello.py"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);
    }

    let mut mkdir_req = Vec::new();
    mkdir_req.extend_from_slice(&0u32.to_le_bytes());
    mkdir_req.extend_from_slice(&9u32.to_le_bytes()); // FUSE_MKDIR
    mkdir_req.extend_from_slice(&2u64.to_le_bytes());
    mkdir_req.extend_from_slice(&1u64.to_le_bytes());
    mkdir_req.extend_from_slice(&0u64.to_le_bytes());
    mkdir_req.extend_from_slice(&0u64.to_le_bytes());
    mkdir_req.extend_from_slice(&0o755u32.to_le_bytes()); // mode
    mkdir_req.extend_from_slice(&0o022u32.to_le_bytes()); // umask
    mkdir_req.extend_from_slice(b"sub\0");

    let mkdir_resp = dev.handle_fuse(&mkdir_req).expect("mkdir reply");
    assert_eq!(i32::from_le_bytes(mkdir_resp[4..8].try_into().unwrap()), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("sub"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }

    let _ = std::fs::remove_dir_all(&dir);
}
