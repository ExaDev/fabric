#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Gate M13-1 (`ExaDev/fabric#36`): confidential hardware probes (`/dev/sev-guest`,
//! `/dev/tdx_guest`, `/dev/tpmrm0`, `/dev/ublk-control`), SEV-SNP/TDX/CCA/SPDM challenge-bound
//! quotes, disk-backed offline PCCS/CRL verification, file-backed `ublk` AEAD swap, `SW`/`VKMS`
//! DTLS/SRTP display transport, live TCP attested OTLP mTLS export, and real signed A/B SquashFS
//! appliance building with rollback.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use fabric_node::packaging::{
    AbSlot, ApplianceBuilder, ApplianceImageFormat, ImmutableAbSlotManager,
};
use fabric_otel::{
    AttestedOtlpExporter, AttestedOtlpMtlsClient, AttestedOtlpMtlsServer, OtelRingStore,
    OtlpIdentity,
};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::otel::OtelSignalKind;
use fabric_schema::runtime::MeteringSource;
use fabric_traits::FabricError;
use fabric_vmm::confidential::{
    CollateralRecord, ConfidentialHostProbe, HardwareTeeQuote, OfflinePccsCrlCache,
    PCCS_COLLATERAL_AAD, PCCS_CRL_AAD, SignedCrlPayload, TEE_QUOTE_AAD, TeeFeatures, TeeKind,
    UBLK_SWAP_SECTOR_BYTES, UblkAeadSwapDevice, VkmsDtlsSrtpSession,
};

fn sign_collateral(
    ca_sk: &SigningKey,
    ca_id: HostId,
    rec: &CollateralRecord,
) -> CoseSign1Envelope {
    CoseSign1Envelope::sign_ed25519(
        ca_sk,
        ca_id,
        Some("application/fabric-pccs-collateral+cbor"),
        minicbor::to_vec(rec).unwrap(),
        PCCS_COLLATERAL_AAD,
    )
    .unwrap()
}

fn sign_crl(ca_sk: &SigningKey, ca_id: HostId, crl: &SignedCrlPayload) -> CoseSign1Envelope {
    CoseSign1Envelope::sign_ed25519(
        ca_sk,
        ca_id,
        Some("application/fabric-pccs-crl+cbor"),
        minicbor::to_vec(crl).unwrap(),
        PCCS_CRL_AAD,
    )
    .unwrap()
}

#[test]
fn gate_m13_1_host_probe_tee_quotes_and_offline_pccs_crl() {
    let probe = ConfidentialHostProbe::probe_local();
    println!("LIVE M13-1 HOST PROBE: {probe:?}");
    if !probe.sev_guest_present {
        assert!(matches!(
            probe.probe_sev_guest_device(),
            Err(FabricError::Unsupported(_))
        ));
    }
    if !probe.tdx_guest_present {
        assert!(matches!(
            probe.probe_tdx_guest_device(),
            Err(FabricError::Unsupported(_))
        ));
    }
    if !probe.tpmrm0_present {
        assert!(matches!(
            probe.probe_tpmrm0_device(),
            Err(FabricError::Unsupported(_))
        ));
    }

    let ca_sk = SigningKey::from_bytes(&[0x10; 32]);
    let ca_id = HostId(ca_sk.verifying_key().to_bytes());
    let now = BootTime::from_millis(50_000);
    let expires = now.saturating_add_ms(600_000);

    let mut cache = OfflinePccsCrlCache::new(ca_sk.verifying_key());
    let cases = [
        (
            TeeKind::SevSnp,
            "sev-vcek-001",
            0x21u8,
            TeeFeatures {
                sev_secure_tsc: true,
                sev_pmc_virt: true,
                ..TeeFeatures::default()
            },
        ),
        (
            TeeKind::IntelTdx,
            "tdx-pck-001",
            0x22u8,
            TeeFeatures {
                tdx_perfmon: true,
                tdx_immutable_tsc_no_kvmclock: true,
                ..TeeFeatures::default()
            },
        ),
        (
            TeeKind::ArmCca,
            "cca-rak-001",
            0x23u8,
            TeeFeatures {
                cca_cntvct_el0: true,
                ..TeeFeatures::default()
            },
        ),
        (
            TeeKind::GpuSpdm,
            "gpu-spdm-001",
            0x24u8,
            TeeFeatures {
                spdm_tdisp_session_id: Some(7),
                ..TeeFeatures::default()
            },
        ),
    ];

    let mut leaf_keys = Vec::new();
    for (kind, serial, seed, _) in &cases {
        let sk = SigningKey::from_bytes(&[*seed; 32]);
        let col = CollateralRecord {
            tee_kind: *kind,
            cert_serial: (*serial).into(),
            vcek_or_cert_digest: Digest32([*seed; 32]),
            min_tcb_version: 5,
            verifying_key: sk.verifying_key().to_bytes(),
            expires_at_boot: expires,
        };
        cache
            .insert_signed_collateral(sign_collateral(&ca_sk, ca_id, &col))
            .unwrap();
        leaf_keys.push(sk);
    }

    let crl = SignedCrlPayload {
        revoked_serials: BTreeSet::from(["sev-revoked-999".to_string()]),
        issued_at_boot: now,
        expires_at_boot: expires,
    };
    cache
        .set_signed_crl(sign_crl(&ca_sk, ca_id, &crl))
        .unwrap();

    // Also cache a revoked leaf to prove offline CRL rejects it.
    let rev_sk = SigningKey::from_bytes(&[0x99; 32]);
    cache
        .insert_signed_collateral(sign_collateral(
            &ca_sk,
            ca_id,
            &CollateralRecord {
                tee_kind: TeeKind::SevSnp,
                cert_serial: "sev-revoked-999".into(),
                vcek_or_cert_digest: Digest32([0x99; 32]),
                min_tcb_version: 5,
                verifying_key: rev_sk.verifying_key().to_bytes(),
                expires_at_boot: expires,
            },
        ))
        .unwrap();

    // Save to disk and reload offline (zero network).
    let dir = tempfile::tempdir().unwrap();
    cache.save_to_dir(dir.path()).unwrap();
    let reloaded = OfflinePccsCrlCache::load_from_dir(dir.path(), ca_sk.verifying_key()).unwrap();

    let nonce = [0xab; 32];
    for ((kind, serial, seed, features), sk) in cases.iter().zip(leaf_keys.iter()) {
        let meas = Digest32([*seed; 32]);
        let quote = HardwareTeeQuote {
            tee_kind: *kind,
            nonce,
            measurement: meas,
            report_data: HardwareTeeQuote::compute_report_data(&nonce, &meas, 7),
            tcb_version: 7,
            cert_serial: (*serial).into(),
            features: features.clone(),
            issued_at_boot: now,
        };
        let env = quote.sign_quote(sk, HostId(sk.verifying_key().to_bytes())).unwrap();
        let verified = reloaded.verify_quote_offline(&env, &nonce, now).unwrap();
        assert_eq!(verified.tee_kind, *kind);
        assert_eq!(verified.attests_clock(), *kind != TeeKind::GpuSpdm);
        assert_eq!(verified.attests_cycles(), matches!(kind, TeeKind::SevSnp | TeeKind::IntelTdx));

        // Wrong nonce fails closed.
        assert!(matches!(
            reloaded.verify_quote_offline(&env, &[0xcd; 32], now),
            Err(FabricError::Denied(_))
        ));
    }

    // A revoked serial and a TCB downgrade fail closed. Without SecureTSC the quote is one of a confidential VM, whose clock is not trusted.
    let meas = Digest32([0x21; 32]);
    let rev_quote = HardwareTeeQuote {
        tee_kind: TeeKind::SevSnp,
        nonce,
        measurement: meas,
        report_data: HardwareTeeQuote::compute_report_data(&nonce, &meas, 7),
        tcb_version: 7,
        cert_serial: "sev-revoked-999".into(),
        features: cases[0].3.clone(),
        issued_at_boot: now,
    }
    .sign_quote(&rev_sk, HostId(rev_sk.verifying_key().to_bytes()))
    .unwrap();
    assert!(matches!(
        reloaded.verify_quote_offline(&rev_quote, &nonce, now),
        Err(FabricError::Denied(_))
    ));

    let low_tcb = HardwareTeeQuote {
        tee_kind: TeeKind::SevSnp,
        nonce,
        measurement: meas,
        report_data: HardwareTeeQuote::compute_report_data(&nonce, &meas, 3),
        tcb_version: 3,
        cert_serial: "sev-vcek-001".into(),
        features: cases[0].3.clone(),
        issued_at_boot: now,
    }
    .sign_quote(&leaf_keys[0], HostId(leaf_keys[0].verifying_key().to_bytes()))
    .unwrap();
    assert!(matches!(
        reloaded.verify_quote_offline(&low_tcb, &nonce, now),
        Err(FabricError::Denied(_))
    ));

    let no_tsc = HardwareTeeQuote {
        tee_kind: TeeKind::SevSnp,
        nonce,
        measurement: meas,
        report_data: HardwareTeeQuote::compute_report_data(&nonce, &meas, 7),
        tcb_version: 7,
        cert_serial: "sev-vcek-001".into(),
        features: TeeFeatures {
            sev_secure_tsc: false,
            sev_pmc_virt: true,
            ..TeeFeatures::default()
        },
        issued_at_boot: now,
    }
    .sign_quote(&leaf_keys[0], HostId(leaf_keys[0].verifying_key().to_bytes()))
    .unwrap();
    let no_tsc = reloaded.verify_quote_offline(&no_tsc, &nonce, now).unwrap();
    assert!(!no_tsc.attests_clock() && !no_tsc.attests_cycles());
    assert_eq!(no_tsc.metering_source(), MeteringSource::WallClockSlotCap);
    let _ = TEE_QUOTE_AAD;
}

#[test]
fn gate_m13_1_ublk_aead_swap_and_vkms_dtls_srtp() {
    // 1. File-backed ublk AEAD swap: ciphertext != plaintext, tamper/replay fail, shred denies.
    let dir = tempfile::tempdir().unwrap();
    let backing = dir.path().join("swap.ublk");
    let mut swap = UblkAeadSwapDevice::open(&backing, [0x77; 32]).unwrap();
    let mut pt0 = vec![0x41u8; UBLK_SWAP_SECTOR_BYTES];
    pt0[..12].copy_from_slice(b"SECRET-PAGE0");
    let pt1 = vec![0x52u8; UBLK_SWAP_SECTOR_BYTES];
    swap.write_sector(0, &pt0).unwrap();
    swap.write_sector(1, &pt1).unwrap();

    let raw_disk = std::fs::read(&backing).unwrap();
    assert!(!raw_disk.windows(12).any(|w| w == b"SECRET-PAGE0"));
    assert_eq!(&*swap.read_sector(0).unwrap(), &pt0);
    assert_eq!(&*swap.read_sector(1).unwrap(), &pt1);

    // Cross-sector swap replay attack (copy slot 1 over slot 0).
    let slot_len = UBLK_SWAP_SECTOR_BYTES + 32;
    let mut swapped = raw_disk.clone();
    let slot1 = raw_disk[slot_len..slot_len * 2].to_vec();
    swapped[..slot_len].copy_from_slice(&slot1);
    std::fs::write(&backing, &swapped).unwrap();
    assert!(matches!(swap.read_sector(0), Err(FabricError::Denied(_))));

    // 1-bit tamper detection on sector 1.
    let mut flipped = raw_disk;
    flipped[slot_len + 10] ^= 0x01;
    std::fs::write(&backing, &flipped).unwrap();
    assert!(matches!(swap.read_sector(1), Err(FabricError::Denied(_))));

    swap.rotate_epoch();
    assert!(matches!(swap.read_sector(1), Err(FabricError::Denied(_))));
    swap.shred();
    assert!(matches!(swap.write_sector(0, &pt0), Err(FabricError::Denied(_))));

    // 2. SW/VKMS DTLS/SRTP display session bound to verified TEE quote measurement.
    let nonce = [0xaa; 32];
    let meas = Digest32([0xbb; 32]);
    let quote = HardwareTeeQuote {
        tee_kind: TeeKind::SevSnp,
        nonce,
        measurement: meas,
        report_data: HardwareTeeQuote::compute_report_data(&nonce, &meas, 7),
        tcb_version: 7,
        cert_serial: "sev-vcek-001".into(),
        features: TeeFeatures {
            sev_secure_tsc: true,
            sev_pmc_virt: true,
            ..TeeFeatures::default()
        },
        issued_at_boot: BootTime::from_millis(100),
    };
    let dtls_nonce = [0x55; 32];
    let mut tx = VkmsDtlsSrtpSession::from_verified_quote(&quote, &dtls_nonce);
    let mut rx = VkmsDtlsSrtpSession::from_verified_quote(&quote, &dtls_nonce);
    assert!(tx.virgl_3d_disabled);
    assert_eq!(tx.driver, "vkms-sw");

    let frame = tx.seal_frame(1280, 720, b"rgba-framebuffer-pixels");
    assert_ne!(frame.ciphertext, b"rgba-framebuffer-pixels");
    assert_eq!(rx.unseal_frame(&frame).unwrap(), b"rgba-framebuffer-pixels");
    // Monotonic anti-replay rejects duplicate seq.
    assert!(matches!(rx.unseal_frame(&frame), Err(FabricError::Denied(_))));
}

#[tokio::test]
async fn gate_m13_1_live_tcp_attested_otlp_mtls_export() {
    let dir = tempfile::tempdir().unwrap();
    let store = OtelRingStore::open(dir.path(), 32).unwrap();
    store
        .record_structured(
            OtelSignalKind::Traces,
            Some([0x12; 16]),
            Some("cvm-sess-1"),
            "fabric-vmm",
            "tee_quote_verified",
            false,
            BTreeMap::from([("tee".into(), "sev-snp".into())]),
        )
        .await
        .unwrap();

    let collector_sk = SigningKey::from_bytes(&[0x31; 32]);
    let collector_id = HostId(collector_sk.verifying_key().to_bytes());
    let collector = OtlpIdentity::generate().unwrap();
    let att = CoseSign1Envelope::sign_ed25519(
        &collector_sk,
        collector_id,
        Some("application/fabric-collector-quote+cbor"),
        collector.fingerprint().to_vec(),
        AttestedOtlpExporter::AAD,
    )
    .unwrap();

    let client = AttestedOtlpMtlsClient {
        exporter: AttestedOtlpExporter {
            collector_vk: collector_sk.verifying_key(),
            expected_tee_fingerprint: collector.fingerprint(),
            strict_cvm_mode: true,
        },
        identity: Arc::new(OtlpIdentity::generate().unwrap()),
    };
    let clients = BTreeSet::from([client.identity.fingerprint()]);
    let srv = AttestedOtlpMtlsServer::start(&collector, Some(att), clients.clone()).await.unwrap();
    let sent = client.export_from_store(srv.local_addr(), &store, 10).await.unwrap();
    assert_eq!(sent, 1);
    let received = srv.received_entries().await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].event, "tee_quote_verified");

    // Another certificate than the expected one gets no telemetry.
    let mut elsewhere = client.clone();
    elsewhere.exporter.expected_tee_fingerprint = [0x99; 32];
    assert!(matches!(
        elsewhere.export_from_store(srv.local_addr(), &store, 10).await,
        Err(FabricError::Denied(_))
    ));

    // Neither does a collector without an attestation in `strict_cvm_mode`.
    let unattested = AttestedOtlpMtlsServer::start(&collector, None, clients).await.unwrap();
    assert!(matches!(
        client.export_from_store(unattested.local_addr(), &store, 10).await,
        Err(FabricError::Denied(_))
    ));
}

#[test]
fn gate_m13_1_signed_ab_squashfs_appliance_builder_and_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("rootfs-stage");
    let out = tmp.path().join("out");
    std::fs::create_dir_all(stage.join("etc")).unwrap();
    std::fs::write(stage.join("etc/fabric-release"), b"fabric-os 0.2.0\n").unwrap();

    let sk = SigningKey::from_bytes(&[0x51; 32]);
    let signer_id = HostId(sk.verifying_key().to_bytes());
    let art = ApplianceBuilder::build_signed_ab_image(
        &stage,
        &out,
        AbSlot::SlotB,
        "0.2.0",
        &sk,
        signer_id,
    )
    .unwrap();
    println!(
        "LIVE M13-1 APPLIANCE BUILD: format={:?} native_tool={} tpm_present={} path={}",
        art.format,
        art.used_native_tool,
        art.tpm_probe.tpm_device_present,
        art.image_path.display()
    );

    if cfg!(target_os = "linux") {
        assert_eq!(art.format, ApplianceImageFormat::SquashFs);
        assert!(art.used_native_tool);
        let raw = std::fs::read(&art.image_path).unwrap();
        assert_eq!(&raw[..4], b"hsqs", "expected SquashFS little-endian magic");
    }

    let (verified_img, verified_env) = ApplianceBuilder::verify_signed_ab_image_on_disk(
        &art.image_path,
        &art.manifest_path,
        &sk.verifying_key(),
    )
    .unwrap();
    assert_eq!(verified_img.version, "0.2.0");

    // Atomic A/B boot health rollback then commit.
    let mut mgr = ImmutableAbSlotManager::new(AbSlot::SlotA, "0.1.0");
    mgr.stage_verified_update(&verified_env, &sk.verifying_key())
        .unwrap();
    assert_eq!(mgr.switch_and_boot().unwrap(), AbSlot::SlotB);
    assert_eq!(mgr.report_boot_health(false).unwrap(), AbSlot::SlotA);
    assert_eq!(mgr.active_version(), Some("0.1.0"));

    mgr.stage_verified_update(&verified_env, &sk.verifying_key())
        .unwrap();
    assert_eq!(mgr.switch_and_boot().unwrap(), AbSlot::SlotB);
    assert_eq!(mgr.report_boot_health(true).unwrap(), AbSlot::SlotB);
    assert_eq!(mgr.active_version(), Some("0.2.0"));

    // 1-byte rootfs tampering must be rejected.
    let mut tampered = std::fs::read(&art.image_path).unwrap();
    tampered[0] ^= 0xff;
    std::fs::write(&art.image_path, tampered).unwrap();
    assert!(matches!(
        ApplianceBuilder::verify_signed_ab_image_on_disk(
            &art.image_path,
            &art.manifest_path,
            &sk.verifying_key()
        ),
        Err(FabricError::Denied(_))
    ));
}
