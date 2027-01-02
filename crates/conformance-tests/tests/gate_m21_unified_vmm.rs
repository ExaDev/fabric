//! Conformance gate for M21 unified pure-Rust ARM64 `core.vmm` (`kvm` + `hvf`),
//! cross-OS mobility baseline gates, Level 0 remote RAM paging guards, VirtIO fixes,
//! and reconnectable L2/TCP SSH bridge.

use std::collections::BTreeMap;

use fabric_node::l2_tcp_bridge::{
    L2_GUEST_IP, L2_GUEST_MAC, L2_GW_IP, build_eth_ipv4_tcp, internet_checksum, maybe_arp_reply,
    parse_eth_ipv4_tcp,
};
use fabric_schema::arm64_state::{
    Arm64CacheGeometry, Arm64FeatureBaseline, CORE_VMM_RAM_BASE_GPA, CoreVmmHostProfile,
    GuestTimerSource, validate_core_vmm_migration_pair,
};
use fabric_schema::cpu_abi::{Arm64HostCpu, LateIdRegs, UntrappedFeatures};
use fabric_schema::identity::{FabricId, HostId};
use fabric_schema::runtime::{CheckpointAbi, MobilityMode, RuntimeId};
use fabric_traits::ExecutionRuntime;
use fabric_vmm::core_vmm::driver::CoreVmmRuntime;
use fabric_vmm::core_vmm::fdt::{Arm64FdtSpec, build_arm64_fdt};
use fabric_vmm::core_vmm::host_tree::HostTree;
use fabric_vmm::core_vmm::memory::{CoreVmmMemory, InMemoryRamPager};
use fabric_vmm::core_vmm::virtio::{VirtioFsDevice, VirtioNetDevice};

#[test]
fn gate_m21_core_vmm_capabilities_and_cross_os_gates() {
    let rt = CoreVmmRuntime::new(HostId([0x11; 32]), FabricId([1, 2, 3, 4, 5]));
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

    let geom = Arm64CacheGeometry::from_ctr_and_dczid(0x8444_c004, 0x4);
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
        id_aa64: Arm64FeatureBaseline::sanitize_host(Arm64FeatureBaseline {
            id_aa64pfr0_el1: 0x1101_0000_1011_0011,
            id_aa64mmfr0_el1: 0x1000_0f10_0002,
            ..Default::default()
        }),
        guest_cpu: Some(cpu.guest(2, 36)),
        host_cpu: Some(cpu),
    };
    let mut lin = mac.clone();
    lin.os = "linux".into();
    lin.host_page_size = 4096;
    lin.cntfrq_hz = 1_000_000_000;
    assert!(validate_core_vmm_migration_pair(&mac, &lin, GuestTimerSource::ParavirtualTimer).is_ok());
    assert!(validate_core_vmm_migration_pair(&mac, &lin, GuestTimerSource::ArchitecturalCounter).is_err());

    let mut lin_64k = lin.clone();
    lin_64k.host_page_size = 65_536;
    assert!(validate_core_vmm_migration_pair(&mac, &lin_64k, GuestTimerSource::ParavirtualTimer).is_err());

    let mut lin_dax = lin.clone();
    lin_dax.host_dax_enabled = true;
    assert!(validate_core_vmm_migration_pair(&mac, &lin_dax, GuestTimerSource::ParavirtualTimer).is_err());
    let _ = BTreeMap::<String, String>::new();
}

#[test]
fn gate_m21_level0_paging_guards_and_fdt_virtio_invariants() {
    let mem = CoreVmmMemory::new_mock(64 * 1024);
    mem.attach_pager(std::sync::Arc::new(InMemoryRamPager::default())).unwrap();
    let gpa = CORE_VMM_RAM_BASE_GPA + 4096;
    mem.write_guest(gpa, &[0xab; 4096]).unwrap();

    let pin = mem.pin_range(gpa, 64).unwrap();
    assert!(mem.evict_page(gpa).is_err());
    drop(pin);

    mem.set_shadow_live_active(true);
    assert!(mem.evict_page(gpa).is_err());
    mem.set_shadow_live_active(false);

    mem.evict_page(gpa).unwrap();
    assert_eq!(mem.prefault_all_evicted().unwrap(), 1);
    let mut out = [0u8; 4096];
    mem.read_guest(gpa, &mut out).unwrap();
    assert!(out.iter().all(|&b| b == 0xab));

    let fdt = build_arm64_fdt(&Arm64FdtSpec {
        vcpus: 2,
        memory_bytes: 512 * 1024 * 1024,
        cmdline: "root=/dev/vda rw init=/bin/sh -- -c \"true\"".into(),
        initrd_range: None,
        virtio_mmio_slots: 3,
        use_mmio_timer_24mhz: true,
    })
    .unwrap();
    let fdt_s = String::from_utf8_lossy(&fdt);
    assert!(fdt_s.find("clocksource=arch_mmio_counter").unwrap() < fdt_s.find("-- -c").unwrap());

    let dir = std::env::temp_dir().join(format!("gate-m21-vfs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = std::path::Path::new("check.txt");
    std::fs::write(dir.join(file), b"ok").unwrap();
    let f1 = VirtioFsDevice::new("workspace", HostTree::open(&dir, false).unwrap());
    let ino = f1.deterministic_inode_for(file);
    let mut f2 = VirtioFsDevice::new("workspace", HostTree::open(&dir, false).unwrap());
    assert_eq!(f2.resolve_inode(ino).as_deref(), Some(file));
    let _ = std::fs::remove_dir_all(&dir);

    let mut arp_req = vec![0u8; 42];
    arp_req[12..14].copy_from_slice(&[0x08, 0x06]);
    arp_req[14..20].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04]);
    arp_req[20..22].copy_from_slice(&[0x00, 0x01]);
    arp_req[22..28].copy_from_slice(&L2_GUEST_MAC);
    arp_req[28..32].copy_from_slice(&L2_GUEST_IP);
    arp_req[38..42].copy_from_slice(&L2_GW_IP);
    assert!(VirtioNetDevice::maybe_build_arp_reply(&arp_req).is_some());
    assert!(maybe_arp_reply(&arp_req).is_some());

    let tcp = build_eth_ipv4_tcp(45000, 22, 10, 20, 0x18, 65535, b"hi");
    assert_eq!(internet_checksum(&tcp[14..34]), 0);
    assert_eq!(parse_eth_ipv4_tcp(&tcp).unwrap().payload, b"hi");
}

#[test]
fn gate_m21_zero_cutover_default_runtime_and_nat_isolation() {
    use fabric_node::daemon::FabricDaemon;
    use fabric_vmm::core_vmm::net_nat::{
        CoreVmmNatGateway, NET_GUEST_IP, NET_GW_IP, NET_GW_MAC, host_nameservers,
    };
    use std::collections::VecDeque;

    // ARM64 defaults to core.vmm automatically unless overridden, Rosetta, GPU, or unavailable.
    assert_eq!(
        FabricDaemon::select_default_runtime_pure(None, None, true, true, false, false, true),
        RuntimeId::CORE_VMM
    );
    assert_eq!(
        FabricDaemon::select_default_runtime_pure(None, None, false, true, false, false, true),
        RuntimeId::CORE_VMM
    );
    assert_eq!(
        FabricDaemon::select_default_runtime_pure(None, None, true, true, true, false, true),
        RuntimeId::CORE_VZ
    );
    assert_eq!(
        FabricDaemon::select_default_runtime_pure(None, None, true, true, false, true, true),
        RuntimeId::CORE_VZ
    );
    assert_eq!(
        FabricDaemon::select_default_runtime_pure(None, None, false, false, false, false, false),
        RuntimeId::CORE_KVM
    );
    assert_eq!(
        FabricDaemon::select_default_runtime_pure(
            Some("core.vz".into()),
            Some("core.kvm"),
            true,
            true,
            false,
            false,
            true
        ),
        RuntimeId::CORE_VZ
    );
    assert_eq!(
        FabricDaemon::select_default_runtime_pure(
            None,
            Some("core.kvm"),
            false,
            true,
            false,
            false,
            true
        ),
        RuntimeId::CORE_KVM
    );

    // Built-in NAT gateway leaves inbound/gateway TCP (guest -> 10.200.0.1) untouched for Level 0 SSH bridging.
    let mut gw = CoreVmmNatGateway::new(host_nameservers);
    let mut rx = VecDeque::new();
    let mut gw_tcp = build_eth_ipv4_tcp(22, 41234, 10, 0, 0x02, 65535, &[]);
    // Swap IPv4 src/dst so the frame is guest (10.200.0.42) -> gateway (10.200.0.1).
    gw_tcp[26..30].copy_from_slice(&NET_GUEST_IP);
    gw_tcp[30..34].copy_from_slice(&NET_GW_IP);
    let _ = NET_GW_MAC;
    assert!(!gw.handle_guest_tx(&gw_tcp, L2_GUEST_MAC, &mut rx));
    assert!(rx.is_empty());
}
