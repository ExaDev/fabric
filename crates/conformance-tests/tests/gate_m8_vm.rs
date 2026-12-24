#![cfg(unix)]
#![forbid(unsafe_code)]
//! Milestone M8 (B2) hardware microVM, Unikraft, Cloud Hypervisor, and macOS VZ/HVF gate.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use fabric_macos_ffi::vz_driver::VzVmConfig;
use fabric_node::daemon::{DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, send_daemon_request};
use fabric_schema::identity::{FabricId, HostId, derive_entity_id};
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, LivenessAndIdleSource, MediaType, RuntimeId,
    StatePresenterKind,
};
use fabric_traits::ExecutionRuntime;
use fabric_traits::kvm_internal::VmmDriver;
use fabric_vmm::cloud_hypervisor::{CloudHypervisorDriver, LiveKvmVmSpec, QemuKvmLauncher};
use fabric_vmm::initramfs::build_guest_initramfs;
use fabric_vmm::macos_runtimes::{CoreHvfRuntime, CoreVzRuntime};

#[tokio::test]
async fn gate_m8_contract_initramfs_vmm_macos_runtimes_and_daemon_vm_rpc() {
    let initrd = build_guest_initramfs(b"\x7fELF\x02\x01\x01\x00stub-init").unwrap();
    assert!(initrd.starts_with(b"070701"));
    assert!(initrd.windows(b"TRAILER!!!\0".len()).any(|w| w == b"TRAILER!!!\0"));

    let qemu = QemuKvmLauncher::host_default();
    let spec = LiveKvmVmSpec {
        kernel_path: PathBuf::from("/tmp/Image"),
        initrd_path: Some(PathBuf::from("/tmp/initrd.cpio")),
        cmdline: "console=hvc0 fabric.selftest=poweroff".into(),
        vcpus: 1,
        memory_bytes: 256 * 1024 * 1024,
        seccomp: true,
        enable_vsock: true,
        disks: Vec::new(),
        pmem_files: Vec::new(),
        virtiofs_sockets: Vec::new(),
        net_taps: Vec::new(),
    };
    let q_args = qemu.build_args(&spec);
    assert!(q_args.iter().any(|a| a.contains("accel=kvm")));

    let fid = FabricId([0xaa, 0xbb, 0x01, 0x02, 0x03]);
    let hid = HostId([0x55; 32]);
    let ent = derive_entity_id(b"pk-m8", b"sess-m8").unwrap();
    let vz = CoreVzRuntime::for_arch(hid, fid, "aarch64");
    let h_vz = vz
        .claim(fabric_traits::RuntimeClaimSpec {
            session_id: [0x33; 16],
            entity_id: ent,
            runtime_id: RuntimeId::new("core.vz").unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: [0x44; 32],
                media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
                size_bytes: 128,
                manifest_cbor: vec![0xa0],
                boot_payload: None,
                extra: BTreeMap::new(),
            },
            presenter_kind: StatePresenterKind::VmAttach,
            liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            vcpus: 1,
            memory_bytes: 128 * 1024 * 1024,
            extra: BTreeMap::new(),
        })
        .await
        .unwrap();
    assert_ne!(vz.checkpoint(&h_vz).await.unwrap().cas_root.0, [0u8; 32]);
    vz.quiesce(&h_vz).await.unwrap();

    let hvf = CoreHvfRuntime::new(hid, fid);
    assert_eq!(hvf.capabilities().runtime_id.as_str(), "core.hvf");

    // Daemon VM RPC contract test via fabricd.sock.
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("node");
    let sock = state.join("fabricd.sock");
    let daemon = FabricDaemon::start(DaemonConfig {
        state_dir: state,
        node_name: "m8-contract-node".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        socket_path: sock.clone(),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();

    let boot_resp = send_daemon_request(
        &sock,
        &DaemonControlReq::VmBoot {
            kernel_path: "sandbox".into(),
            initrd_path: None,
            cmdline: "quiet".into(),
            vcpus: 1,
            memory_bytes: 134_217_728,
            runtime_id: Some("core.kvm".into()),
        },
    )
    .await
    .unwrap();
    let vm_id_hex = match boot_resp {
        DaemonControlResp::VmInfo(info) => info.vm_id_hex,
        other => panic!("unexpected boot resp: {other:?}"),
    };

    match send_daemon_request(&sock, &DaemonControlReq::VmList).await.unwrap() {
        DaemonControlResp::VmList(list) => assert_eq!(list.len(), 1),
        other => panic!("unexpected vm list: {other:?}"),
    }

    match send_daemon_request(
        &sock,
        &DaemonControlReq::VmSnapshot {
            vm_id_hex: vm_id_hex.clone(),
            snap_name: "s1".into(),
        },
    )
    .await
    .unwrap()
    {
        DaemonControlResp::VmSnapshotted { snapshot_root, .. } => {
            assert_ne!(snapshot_root.0, [0u8; 32]);
        }
        other => panic!("unexpected vm snapshot: {other:?}"),
    }

    assert!(matches!(
        send_daemon_request(&sock, &DaemonControlReq::VmStop { vm_id_hex }).await.unwrap(),
        DaemonControlResp::Ack
    ));
    daemon.shutdown();
}

#[tokio::test]
#[ignore = "requires /dev/kvm, cloud-hypervisor, and FABRIC_LIVE_KVM=1"]
async fn gate_m8_live_kvm_linux() {
    assert_eq!(
        std::env::var("FABRIC_LIVE_KVM").ok().as_deref(),
        Some("1"),
        "set FABRIC_LIVE_KVM=1 to run hardware KVM test"
    );
    let kernel = PathBuf::from(std::env::var("FABRIC_TEST_KERNEL").expect("FABRIC_TEST_KERNEL"));
    let initrd = PathBuf::from(std::env::var("FABRIC_TEST_INITRD").expect("FABRIC_TEST_INITRD"));
    let ch_bin = std::env::var("FABRIC_CH_BIN").unwrap_or_else(|_| "/usr/local/bin/cloud-hypervisor".into());
    let default_cmd = if std::env::consts::ARCH == "x86_64" {
        "console=ttyS0 panic=-1 fabric.selftest=poweroff"
    } else {
        "console=ttyAMA0 panic=-1 fabric.selftest=poweroff"
    };
    let cmdline = std::env::var("FABRIC_KVM_CMDLINE").unwrap_or_else(|_| default_cmd.into());

    let dir = tempfile::tempdir().unwrap();
    let driver = CloudHypervisorDriver::open(dir.path(), ch_bin).unwrap();
    assert!(driver.is_binary_available(), "cloud-hypervisor binary missing");

    let vm_id = driver.claim_warm_vm(1, 256 * 1024 * 1024).await.unwrap();
    let client = driver
        .boot_live_vm(
            vm_id,
            &LiveKvmVmSpec {
                kernel_path: kernel,
                initrd_path: Some(initrd),
                cmdline,
                vcpus: 1,
                memory_bytes: 256 * 1024 * 1024,
                seccomp: true,
                enable_vsock: false,
                disks: Vec::new(),
                pmem_files: Vec::new(),
                virtiofs_sockets: Vec::new(),
                net_taps: Vec::new(),
            },
        )
        .await
        .unwrap();

    let info = client.vm_info().await.unwrap();
    assert_eq!(info["state"], "Running");

    // Pause, take a real 4 KB BLAKE3 CAS snapshot, and resume before clean poweroff.
    client.vm_pause().await.unwrap();
    let (snap_dir, manifest) = driver.snapshot_to_4kb_cas(vm_id, "m8-live").await.unwrap();
    assert!(!manifest.files.is_empty(), "empty snapshot manifest");
    assert!(snap_dir.join("cas-4kb").is_dir());
    client.vm_resume().await.unwrap();

    let exited = driver.wait_exit(vm_id, Duration::from_secs(30)).await.unwrap();
    let serial = driver.read_serial_log(vm_id).await.unwrap();
    let _ = driver.quiesce(vm_id).await;

    assert!(exited, "guest did not power off within 30s; serial:\n{serial}");
    assert!(
        serial.contains("FABRIC_GUEST_INIT_READY"),
        "missing FABRIC_GUEST_INIT_READY in KVM serial output:\n{serial}"
    );
    println!("LIVE KVM GATE PASSED; serial excerpt:\n{serial}");
}

#[tokio::test]
#[ignore = "requires signed macOS virtualization/hypervisor binary and FABRIC_LIVE_MACOS_VM=1"]
async fn gate_m8_live_macos_vz_and_hvf() {
    assert_eq!(
        std::env::var("FABRIC_LIVE_MACOS_VM").ok().as_deref(),
        Some("1"),
        "set FABRIC_LIVE_MACOS_VM=1 to run hardware macOS VZ/HVF test"
    );
    let kernel = PathBuf::from(std::env::var("FABRIC_TEST_KERNEL").expect("FABRIC_TEST_KERNEL"));
    let initrd = PathBuf::from(std::env::var("FABRIC_TEST_INITRD").expect("FABRIC_TEST_INITRD"));

    let fid = FabricId([0xfa, 0xb0, 0x01, 0x02, 0x03]);
    let hid = HostId([0x77; 32]);

    // 1. Live Apple Silicon Hypervisor.framework (core.hvf) execution + dirty RAM write-trap.
    let hvf = CoreHvfRuntime::new(hid, fid);
    let hvf_report = hvf.run_dirty_ram_smoke().unwrap();
    assert!(hvf_report.executed);
    assert_eq!(hvf_report.final_x0, 50);
    assert!(
        hvf_report.dirty_fault_count >= 1,
        "expected >=1 dirty-RAM fault trap"
    );
    assert_eq!(hvf_report.dirty_page_hashes_hex.len(), 4);
    println!("LIVE HVF GATE PASSED: {hvf_report:?}");

    // 2. Live Apple Virtualization.framework (core.vz) real Linux kernel + PID 1 initramfs boot.
    let vz = CoreVzRuntime::new(hid, fid);
    assert!(vz.is_supported(), "Virtualization.framework unsupported");
    let vz_report = vz
        .boot_live(
            &VzVmConfig {
                kernel_path: kernel,
                initrd_path: Some(initrd),
                cmdline: "console=hvc0 panic=-1 fabric.selftest=poweroff".into(),
                vcpus: 1,
                memory_bytes: 512 * 1024 * 1024,
                virtiofs_shares: Vec::new(),
                disk_images: Vec::new(),
                enable_rosetta: false,
                enable_vsock: true,
                enable_nested_virt: true,
                timeout_secs: 45,
                enable_net: false,
                enable_gpu: false,
                mac_address: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(vz_report.started);
    assert!(
        vz_report.serial_output.contains("FABRIC_GUEST_INIT_READY"),
        "missing FABRIC_GUEST_INIT_READY in VZ serial output:\n{}",
        vz_report.serial_output
    );
    println!(
        "LIVE VZ GATE PASSED in {} ms (nested_supported={}):\n{}",
        vz_report.boot_duration_ms,
        vz_report.nested_virtualization_supported,
        vz_report.serial_output
    );
}
