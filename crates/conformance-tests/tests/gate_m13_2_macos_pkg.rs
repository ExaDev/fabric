#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Gate M13-2 (`ExaDev/fabric#37`): pure-Rust macOS `.pkg` installer builder, virtualization &
//! FSKit entitlements plists, `launchd` service plist, Homebrew cask emitter, and optional Apple
//! M3+ nested-KVM Linux appliance bundle.

use std::path::Path;

use ed25519_dalek::SigningKey;
use fabric_macos_ffi::vz_driver::AppleVirtualizationDriver;
use fabric_node::macos_pkg::{
    MacosPkgBuildConfig, NotarizationStatus, build_m3_nested_kvm_appliance_bundle,
    build_macos_pkg_bundle, render_fskit_entitlements_plist, render_homebrew_cask_rb,
    render_macos_launchd_service_plist, render_virtualization_entitlements_plist, sha256_hex,
    verify_m3_nested_kvm_bundle,
};
use fabric_schema::identity::HostId;
use fabric_traits::FabricError;

#[test]
fn gate_m13_2_sha256_entitlements_launchd_and_homebrew_cask() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let vz = render_virtualization_entitlements_plist();
    assert!(vz.contains("com.apple.security.virtualization"));
    assert!(vz.contains("com.apple.security.hypervisor"));

    let fskit = render_fskit_entitlements_plist();
    assert!(fskit.contains("com.apple.developer.fskit.fsmodule"));
    assert!(fskit.contains("group.dev.exadev.fabric"));

    let launchd = render_macos_launchd_service_plist(
        Path::new("/usr/local/bin/fabricd"),
        Path::new("/var/lib/fabric"),
        "127.0.0.1:7443".parse().unwrap(),
        Path::new("/var/run/fabricd.sock"),
        Path::new("~/.fabric/docker.sock"),
    );
    assert!(launchd.contains("dev.exadev.fabricd"));
    assert!(launchd.contains("FABRIC_DOCKER_SOCK"));

    let cask = render_homebrew_cask_rb(
        "0.2.0",
        "fabric-0.2.0.pkg",
        "0123456789abcdef",
        "https://github.com/ExaDev/fabric/releases/download/v0.2.0/fabric-0.2.0.pkg",
    );
    assert!(cask.contains("cask \"fabric\" do"));
    assert!(cask.contains("depends_on macos: \">= :sonoma\""));
    assert!(cask.contains("pkg \"fabric-0.2.0.pkg\""));
}

#[test]
fn gate_m13_2_build_macos_pkg_and_m3_nested_kvm_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg_out = tmp.path().join("pkg-out");
    let cfg = MacosPkgBuildConfig {
        version: "0.2.0".into(),
        fabricd_binary: std::env::current_exe().unwrap(),
        out_dir: pkg_out,
        codesign_identity: None,
        installer_signing_identity: None,
        notary_keychain_profile: None,
        download_base_url: "https://github.com/ExaDev/fabric/releases/download/v0.2.0".into(),
    };
    let report = build_macos_pkg_bundle(&cfg).unwrap();
    assert!(report.entitlements_vz_path.exists());
    assert!(report.entitlements_fskit_path.exists());
    assert!(report.launchd_plist_path.exists());
    assert!(report.distribution_xml_path.exists());
    assert!(report.homebrew_cask_path.exists());

    #[cfg(target_os = "macos")]
    {
        assert!(report.plutil_lint_passed);
        assert!(report.entitlements_verified);
        assert!(report.pkgutil_expand_verified);
        assert_eq!(
            report.notarization_status,
            NotarizationStatus::AdHocSignedNoDeveloperId
        );
        let dist_pkg = report.distribution_pkg_path.as_ref().unwrap();
        assert!(dist_pkg.exists());
        let shasum_out = std::process::Command::new("/usr/bin/shasum")
            .args(["-a", "256", &dist_pkg.to_string_lossy()])
            .output()
            .unwrap();
        assert!(shasum_out.status.success());
        let expected_hex = String::from_utf8_lossy(&shasum_out.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();
        assert_eq!(report.pkg_sha256_hex, expected_hex);
        println!(
            "LIVE M13-2 MACOS PKG PASSED: dist_pkg={} sha256={} status={:?}",
            dist_pkg.display(),
            report.pkg_sha256_hex,
            report.notarization_status
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        assert_eq!(report.notarization_status, NotarizationStatus::HostNotMacOs);
        println!(
            "M13-2 NON-MACOS ARTIFACTS EMITTED: cask={} sha256={}",
            report.homebrew_cask_path.display(),
            report.pkg_sha256_hex
        );
    }

    let nested_supported = AppleVirtualizationDriver::is_nested_virtualization_supported();
    println!("LIVE M13-2 NESTED VIRT PROBE: supported={nested_supported}");
    let sk = SigningKey::from_bytes(&[0x61; 32]);
    let signer_id = HostId(sk.verifying_key().to_bytes());
    let strict_dir = tmp.path().join("m3-strict");
    if !nested_supported {
        assert!(matches!(
            build_m3_nested_kvm_appliance_bundle(
                &strict_dir,
                "0.2.0",
                b"dummy-kernel-image",
                b"dummy-initrd-cpio",
                &sk,
                signer_id,
                false
            ),
            Err(FabricError::Unsupported(_))
        ));
    }

    let bundle_dir = tmp.path().join("m3-bundle");
    let bundle = build_m3_nested_kvm_appliance_bundle(
        &bundle_dir,
        "0.2.0",
        b"dummy-kernel-image",
        b"dummy-initrd-cpio",
        &sk,
        signer_id,
        true,
    )
    .unwrap();
    assert!(bundle.manifest_path.exists());
    let verified = verify_m3_nested_kvm_bundle(&bundle_dir, &sk.verifying_key()).unwrap();
    assert!(verified.enable_nested_virt);
    assert_eq!(verified.min_macos_major, 15);

    std::fs::write(&bundle.kernel_path, b"tampered-kernel").unwrap();
    assert!(matches!(
        verify_m3_nested_kvm_bundle(&bundle_dir, &sk.verifying_key()),
        Err(FabricError::Denied(_))
    ));
}
