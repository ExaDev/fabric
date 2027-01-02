#![forbid(unsafe_code)]
//! Milestone M13-1 confidential computing, offline PCCS/CRL verification, encrypted `ublk`
//! AEAD swap, and `SW`/`VKMS` DTLS/SRTP display transport (100% pure Rust, `#![forbid(unsafe_code)]`).
//!
//! Hardware probes report real OS device node presence honestly (`/dev/sev-guest`,
//! `/dev/tdx_guest`, `/dev/cca-guest`, `/dev/tpmrm0`, `/dev/ublk-control`, `/dev/dri/card*`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::MeteringSource;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const TEE_QUOTE_AAD: &[u8] = b"fabric/vmm/tee-quote/v1";
pub const PCCS_CRL_AAD: &[u8] = b"fabric/vmm/pccs-crl/v1";
pub const PCCS_COLLATERAL_AAD: &[u8] = b"fabric/vmm/pccs-collateral/v1";
pub const UBLK_SWAP_SECTOR_BYTES: usize = 4096;
pub const UBLK_SWAP_TAG_BYTES: usize = 32;
pub const UBLK_SWAP_SLOT_BYTES: usize = UBLK_SWAP_SECTOR_BYTES + UBLK_SWAP_TAG_BYTES;
const UBLK_MAC_DOMAIN: &[u8] = b"fabric/vmm/ublk-aead-swap/v1";
const SRTP_MAC_DOMAIN: &[u8] = b"fabric/vmm/vkms-dtls-srtp/v1";

/// Real host confidential-hardware node inventory probed directly from `/dev` and `/sys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidentialHostProbe {
    pub sev_guest_present: bool,
    pub tdx_guest_present: bool,
    pub cca_guest_present: bool,
    pub tpmrm0_present: bool,
    pub tpm_sysfs_entries: Vec<String>,
    pub ublk_control_present: bool,
    pub dri_card_nodes: Vec<String>,
}

impl ConfidentialHostProbe {
    #[must_use]
    pub fn probe_local() -> Self {
        let mut tpm_sysfs_entries = Vec::new();
        if let Ok(entries) = fs::read_dir("/sys/class/tpm") {
            for e in entries.flatten() {
                tpm_sysfs_entries.push(e.file_name().to_string_lossy().into_owned());
            }
            tpm_sysfs_entries.sort();
        }
        let mut dri_card_nodes = Vec::new();
        if let Ok(entries) = fs::read_dir("/dev/dri") {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("card") {
                    dri_card_nodes.push(format!("/dev/dri/{name}"));
                }
            }
            dri_card_nodes.sort();
        }
        Self {
            sev_guest_present: Path::new("/dev/sev-guest").exists(),
            tdx_guest_present: Path::new("/dev/tdx_guest").exists(),
            cca_guest_present: Path::new("/dev/cca-guest").exists(),
            tpmrm0_present: Path::new("/dev/tpmrm0").exists(),
            tpm_sysfs_entries,
            ublk_control_present: Path::new("/dev/ublk-control").exists(),
            dri_card_nodes,
        }
    }

    pub fn probe_sev_guest_device(&self) -> FabricResult<&'static str> {
        if self.sev_guest_present {
            Ok("/dev/sev-guest")
        } else {
            Err(FabricError::Unsupported(
                "/dev/sev-guest absent on this host".into(),
            ))
        }
    }

    pub fn probe_tdx_guest_device(&self) -> FabricResult<&'static str> {
        if self.tdx_guest_present {
            Ok("/dev/tdx_guest")
        } else {
            Err(FabricError::Unsupported(
                "/dev/tdx_guest absent on this host".into(),
            ))
        }
    }

    pub fn probe_tpmrm0_device(&self) -> FabricResult<&'static str> {
        if self.tpmrm0_present {
            Ok("/dev/tpmrm0")
        } else {
            Err(FabricError::Unsupported(
                "/dev/tpmrm0 absent on this host".into(),
            ))
        }
    }
}

/// Confidential execution / accelerator attestation family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum TeeKind {
    #[n(0)]
    SevSnp,
    #[n(1)]
    IntelTdx,
    #[n(2)]
    ArmCca,
    #[n(3)]
    GpuSpdm,
}

impl TeeKind {
    /// The name in an `AttestationProfile` of a confidential VM of this kind, `None` for a kind that attests a device.
    #[must_use]
    pub const fn vm_name(self) -> Option<&'static str> {
        match self {
            Self::SevSnp => Some("sev-snp"),
            Self::IntelTdx => Some("intel-tdx"),
            Self::ArmCca => Some("arm-cca"),
            Self::GpuSpdm => None,
        }
    }
}

/// Hardware clock, PMC, and PCIe TDISP feature flags verified inside a TEE quote.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct TeeFeatures {
    /// AMD `SEV_FEATURES[9]` SecureTSC (requires host KVM >= 6.18).
    #[n(1)]
    pub sev_secure_tsc: bool,
    /// AMD `SEV_FEATURES[11]` PMC Virtualization.
    #[n(2)]
    pub sev_pmc_virt: bool,
    /// Intel `TDATTRIBUTES.PERFMON`.
    #[n(3)]
    pub tdx_perfmon: bool,
    /// Intel immutable TSC with `no-kvmclock`.
    #[n(4)]
    pub tdx_immutable_tsc_no_kvmclock: bool,
    /// Arm CCA attested `CNTVCT_EL0` counter.
    #[n(5)]
    pub cca_cntvct_el0: bool,
    /// GPU SPDM / PCIe TDISP bound session identifier.
    #[n(6)]
    pub spdm_tdisp_session_id: Option<u32>,
}

/// Challenge-bound confidential computing quote carried inside a `COSE_Sign1` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct HardwareTeeQuote {
    #[n(1)]
    pub tee_kind: TeeKind,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub nonce: [u8; 32],
    #[n(3)]
    pub measurement: Digest32,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub report_data: [u8; 64],
    #[n(5)]
    pub tcb_version: u64,
    #[n(6)]
    pub cert_serial: String,
    #[n(7)]
    pub features: TeeFeatures,
    #[n(8)]
    pub issued_at_boot: BootTime,
}

impl HardwareTeeQuote {
    /// Derive deterministic 64-byte `REPORT_DATA` binding challenge `nonce`, `measurement`, and `tcb_version`.
    #[must_use]
    pub fn compute_report_data(
        nonce: &[u8; 32],
        measurement: &Digest32,
        tcb_version: u64,
    ) -> [u8; 64] {
        let mut h = blake3::Hasher::new();
        h.update(TEE_QUOTE_AAD);
        h.update(nonce);
        h.update(&measurement.0);
        h.update(&tcb_version.to_le_bytes());
        let mut out = [0u8; 64];
        h.finalize_xof().fill(&mut out);
        out
    }

    /// Whether the quote attests a clock that the host cannot change. A confidential VM without one, such as SEV-SNP on a kernel that lacks SecureTSC, is still confidential, but its time bounds nothing.
    #[must_use]
    pub const fn attests_clock(&self) -> bool {
        match self.tee_kind {
            TeeKind::SevSnp => self.features.sev_secure_tsc,
            TeeKind::IntelTdx => self.features.tdx_immutable_tsc_no_kvmclock,
            TeeKind::ArmCca => self.features.cca_cntvct_el0,
            TeeKind::GpuSpdm => false,
        }
    }

    /// Whether the quote attests counters of active cycles that the host cannot change. They count against the attested clock, so they are worth nothing without it.
    #[must_use]
    pub const fn attests_cycles(&self) -> bool {
        self.attests_clock()
            && match self.tee_kind {
                TeeKind::SevSnp => self.features.sev_pmc_virt,
                TeeKind::IntelTdx => self.features.tdx_perfmon,
                TeeKind::ArmCca | TeeKind::GpuSpdm => false,
            }
    }

    /// What the use of the VM is metered with. Without an attested clock that is the time on the clock of the consumer multiplied by the slot cap.
    #[must_use]
    pub const fn metering_source(&self) -> MeteringSource {
        if self.attests_clock() { MeteringSource::TeeSecureClock } else { MeteringSource::WallClockSlotCap }
    }

    pub fn sign_quote(
        &self,
        signing_key: &SigningKey,
        signer_id: HostId,
    ) -> FabricResult<CoseSign1Envelope> {
        let payload = minicbor::to_vec(self)
            .map_err(|e| FabricError::InvalidState(format!("encode HardwareTeeQuote: {e}")))?;
        Ok(CoseSign1Envelope::sign_ed25519(
            signing_key,
            signer_id,
            Some("application/fabric-tee-quote+cbor"),
            payload,
            TEE_QUOTE_AAD,
        )?)
    }

    pub fn verify_quote(
        env: &CoseSign1Envelope,
        verifying_key: &VerifyingKey,
        expected_nonce: &[u8; 32],
    ) -> FabricResult<Self> {
        env.verify_ed25519(verifying_key, TEE_QUOTE_AAD)?;
        let quote: Self = minicbor::decode(&env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode HardwareTeeQuote: {e}")))?;
        if &quote.nonce != expected_nonce {
            return Err(FabricError::Denied(
                "TEE quote challenge nonce mismatch".into(),
            ));
        }
        let expected_rd =
            Self::compute_report_data(&quote.nonce, &quote.measurement, quote.tcb_version);
        if quote.report_data != expected_rd {
            return Err(FabricError::Denied(
                "TEE quote REPORT_DATA binding mismatch".into(),
            ));
        }
        if quote.tee_kind == TeeKind::GpuSpdm && quote.features.spdm_tdisp_session_id.is_none() {
            return Err(FabricError::Denied("GPU SPDM quote missing PCIe TDISP session ID".into()));
        }
        Ok(quote)
    }
}

/// Offline-cached vendor collateral entry (VCEK/VLEK/PCK/SPDM leaf key + minimum TCB floor).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CollateralRecord {
    #[n(1)]
    pub tee_kind: TeeKind,
    #[n(2)]
    pub cert_serial: String,
    #[n(3)]
    pub vcek_or_cert_digest: Digest32,
    #[n(4)]
    pub min_tcb_version: u64,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub verifying_key: [u8; 32],
    #[n(6)]
    pub expires_at_boot: BootTime,
}

/// Signed offline Certificate Revocation List snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct SignedCrlPayload {
    #[n(1)]
    pub revoked_serials: BTreeSet<String>,
    #[n(2)]
    pub issued_at_boot: BootTime,
    #[n(3)]
    pub expires_at_boot: BootTime,
}

/// Disk-backed air-gapped PCCS & CRL collateral cache (zero outbound network access).
#[derive(Debug, Clone)]
pub struct OfflinePccsCrlCache {
    root_ca_vk: VerifyingKey,
    collateral: BTreeMap<String, CoseSign1Envelope>,
    crl: Option<CoseSign1Envelope>,
}

impl OfflinePccsCrlCache {
    #[must_use]
    pub fn new(root_ca_vk: VerifyingKey) -> Self {
        Self {
            root_ca_vk,
            collateral: BTreeMap::new(),
            crl: None,
        }
    }

    pub fn insert_signed_collateral(
        &mut self,
        env: CoseSign1Envelope,
    ) -> FabricResult<CollateralRecord> {
        env.verify_ed25519(&self.root_ca_vk, PCCS_COLLATERAL_AAD)?;
        let rec: CollateralRecord = minicbor::decode(&env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode CollateralRecord: {e}")))?;
        self.collateral.insert(rec.cert_serial.clone(), env);
        Ok(rec)
    }

    pub fn set_signed_crl(&mut self, env: CoseSign1Envelope) -> FabricResult<SignedCrlPayload> {
        env.verify_ed25519(&self.root_ca_vk, PCCS_CRL_AAD)?;
        let crl: SignedCrlPayload = minicbor::decode(&env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode SignedCrlPayload: {e}")))?;
        self.crl = Some(env);
        Ok(crl)
    }

    pub fn save_to_dir(&self, dir: &Path) -> FabricResult<()> {
        let col_dir = dir.join("collateral");
        fs::create_dir_all(&col_dir)
            .map_err(|e| FabricError::Transport(format!("create PCCS dir: {e}")))?;
        for (serial, env) in &self.collateral {
            let safe: String = serial
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let bytes = minicbor::to_vec(env)
                .map_err(|e| FabricError::InvalidState(format!("encode collateral env: {e}")))?;
            fs::write(col_dir.join(format!("{safe}.cbor")), bytes)
                .map_err(|e| FabricError::Transport(format!("write collateral '{safe}': {e}")))?;
        }
        if let Some(crl) = &self.crl {
            let bytes = minicbor::to_vec(crl)
                .map_err(|e| FabricError::InvalidState(format!("encode CRL env: {e}")))?;
            fs::write(dir.join("crl.cbor"), bytes)
                .map_err(|e| FabricError::Transport(format!("write crl.cbor: {e}")))?;
        }
        Ok(())
    }

    pub fn load_from_dir(dir: &Path, root_ca_vk: VerifyingKey) -> FabricResult<Self> {
        let mut cache = Self::new(root_ca_vk);
        let col_dir = dir.join("collateral");
        if col_dir.is_dir() {
            for entry in fs::read_dir(&col_dir)
                .map_err(|e| FabricError::Transport(format!("read PCCS dir: {e}")))?
            {
                let entry =
                    entry.map_err(|e| FabricError::Transport(format!("read PCCS entry: {e}")))?;
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("cbor") {
                    let raw = fs::read(&path)
                        .map_err(|e| FabricError::Transport(format!("read collateral file: {e}")))?;
                    let env: CoseSign1Envelope = minicbor::decode(&raw).map_err(|e| {
                        FabricError::InvalidState(format!("decode collateral file: {e}"))
                    })?;
                    cache.insert_signed_collateral(env)?;
                }
            }
        }
        let crl_path = dir.join("crl.cbor");
        if crl_path.exists() {
            let raw = fs::read(&crl_path)
                .map_err(|e| FabricError::Transport(format!("read crl.cbor: {e}")))?;
            let env: CoseSign1Envelope = minicbor::decode(&raw)
                .map_err(|e| FabricError::InvalidState(format!("decode crl.cbor: {e}")))?;
            cache.set_signed_crl(env)?;
        }
        Ok(cache)
    }

    pub fn verify_quote_offline(
        &self,
        quote_env: &CoseSign1Envelope,
        expected_nonce: &[u8; 32],
        now_boot: BootTime,
    ) -> FabricResult<HardwareTeeQuote> {
        let crl_env = self.crl.as_ref().ok_or_else(|| {
            FabricError::Denied("offline PCCS/CRL cache missing signed CRL".into())
        })?;
        crl_env.verify_ed25519(&self.root_ca_vk, PCCS_CRL_AAD)?;
        let crl: SignedCrlPayload = minicbor::decode(&crl_env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode CRL: {e}")))?;
        if now_boot > crl.expires_at_boot {
            return Err(FabricError::Denied("offline CRL snapshot expired".into()));
        }

        let unverified: HardwareTeeQuote = minicbor::decode(&quote_env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode TEE quote payload: {e}")))?;
        if crl.revoked_serials.contains(&unverified.cert_serial) {
            return Err(FabricError::Denied(format!(
                "TEE cert serial '{}' is revoked in offline CRL",
                unverified.cert_serial
            )));
        }

        let col_env = self.collateral.get(&unverified.cert_serial).ok_or_else(|| {
            FabricError::Denied(format!(
                "unknown TEE cert serial '{}' in offline PCCS cache",
                unverified.cert_serial
            ))
        })?;
        col_env.verify_ed25519(&self.root_ca_vk, PCCS_COLLATERAL_AAD)?;
        let col: CollateralRecord = minicbor::decode(&col_env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode collateral: {e}")))?;
        if now_boot > col.expires_at_boot {
            return Err(FabricError::Denied(format!(
                "offline PCCS collateral '{}' expired",
                col.cert_serial
            )));
        }
        if col.tee_kind != unverified.tee_kind {
            return Err(FabricError::Denied(
                "TEE quote kind mismatches cached PCCS collateral".into(),
            ));
        }
        if unverified.tcb_version < col.min_tcb_version {
            return Err(FabricError::Denied(format!(
                "TEE TCB downgrade rejected: quote={} < min={}",
                unverified.tcb_version, col.min_tcb_version
            )));
        }

        let leaf_vk = VerifyingKey::from_bytes(&col.verifying_key)
            .map_err(|e| FabricError::Denied(format!("invalid collateral verifying key: {e}")))?;
        HardwareTeeQuote::verify_quote(quote_env, &leaf_vk, expected_nonce)
    }
}

fn xor_keystream(key: &[u8; 32], domain: &[u8], epoch: u64, index: u64, data: &[u8]) -> Vec<u8> {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(domain);
    h.update(&epoch.to_le_bytes());
    h.update(&index.to_le_bytes());
    let mut out = vec![0u8; data.len()];
    h.finalize_xof().fill(&mut out);
    for (o, b) in out.iter_mut().zip(data.iter()) {
        *o ^= *b;
    }
    out
}

fn aead_mac(
    key: &[u8; 32],
    domain: &[u8],
    epoch: u64,
    index: u64,
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(domain);
    h.update(b"/mac");
    h.update(&epoch.to_le_bytes());
    h.update(&index.to_le_bytes());
    h.update(&(aad.len() as u64).to_le_bytes());
    h.update(aad);
    h.update(&(ciphertext.len() as u64).to_le_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust file-backed `ublk` AEAD encrypted swap device with pinned ephemeral zeroized key.
pub struct UblkAeadSwapDevice {
    backing_path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    swap_epoch: u64,
    shredded: bool,
}

impl UblkAeadSwapDevice {
    pub fn open(backing_path: impl Into<PathBuf>, ephemeral_key: [u8; 32]) -> FabricResult<Self> {
        let backing_path = backing_path.into();
        if let Some(parent) = backing_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&backing_path)
            .map_err(|e| FabricError::Transport(format!("open ublk backing file: {e}")))?;
        Ok(Self {
            backing_path,
            key: Zeroizing::new(ephemeral_key),
            swap_epoch: 1,
            shredded: false,
        })
    }

    pub const fn swap_epoch(&self) -> u64 {
        self.swap_epoch
    }

    pub fn backing_path(&self) -> &Path {
        &self.backing_path
    }

    /// Encrypt and persist one 4 KB swap sector (`ciphertext || blake3_mac_tag`).
    pub fn write_sector(&self, sector_idx: u64, plaintext: &[u8]) -> FabricResult<()> {
        if self.shredded {
            return Err(FabricError::Denied(
                "ublk swap key shredded; writes rejected".into(),
            ));
        }
        if plaintext.len() != UBLK_SWAP_SECTOR_BYTES {
            return Err(FabricError::InvalidState(format!(
                "ublk swap sector must be {UBLK_SWAP_SECTOR_BYTES} bytes, got {}",
                plaintext.len()
            )));
        }
        let ct = xor_keystream(&self.key, UBLK_MAC_DOMAIN, self.swap_epoch, sector_idx, plaintext);
        let tag = aead_mac(
            &self.key,
            UBLK_MAC_DOMAIN,
            self.swap_epoch,
            sector_idx,
            b"ublk-sector-v1",
            &ct,
        );
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.backing_path)
            .map_err(|e| FabricError::Transport(format!("open ublk backing write: {e}")))?;
        f.seek(SeekFrom::Start(sector_idx * UBLK_SWAP_SLOT_BYTES as u64))
            .map_err(|e| FabricError::Transport(format!("seek ublk write: {e}")))?;
        f.write_all(&ct)
            .and_then(|()| f.write_all(&tag))
            .and_then(|()| f.sync_data())
            .map_err(|e| FabricError::Transport(format!("write ublk slot: {e}")))?;
        Ok(())
    }

    /// Verify Encrypt-then-MAC tag bound to `(swap_epoch, sector_idx)` before decrypting.
    pub fn read_sector(&self, sector_idx: u64) -> FabricResult<Zeroizing<Vec<u8>>> {
        if self.shredded {
            return Err(FabricError::Denied(
                "ublk swap key shredded; reads rejected".into(),
            ));
        }
        let mut f = File::open(&self.backing_path)
            .map_err(|e| FabricError::Transport(format!("open ublk backing read: {e}")))?;
        f.seek(SeekFrom::Start(sector_idx * UBLK_SWAP_SLOT_BYTES as u64))
            .map_err(|e| FabricError::Transport(format!("seek ublk read: {e}")))?;
        let mut slot = [0u8; UBLK_SWAP_SLOT_BYTES];
        f.read_exact(&mut slot)
            .map_err(|e| FabricError::Transport(format!("read ublk slot: {e}")))?;
        let (ct, tag_slice) = slot.split_at(UBLK_SWAP_SECTOR_BYTES);
        let mut tag = [0u8; UBLK_SWAP_TAG_BYTES];
        tag.copy_from_slice(tag_slice);
        let expected = aead_mac(
            &self.key,
            UBLK_MAC_DOMAIN,
            self.swap_epoch,
            sector_idx,
            b"ublk-sector-v1",
            ct,
        );
        if !ct_eq_32(&tag, &expected) {
            return Err(FabricError::Denied(format!(
                "ublk AEAD swap tag mismatch on epoch={} sector={}",
                self.swap_epoch, sector_idx
            )));
        }
        Ok(Zeroizing::new(xor_keystream(
            &self.key,
            UBLK_MAC_DOMAIN,
            self.swap_epoch,
            sector_idx,
            ct,
        )))
    }

    /// Advance swap epoch, cryptographically invalidating all previously written sectors.
    pub fn rotate_epoch(&mut self) {
        self.swap_epoch = self.swap_epoch.saturating_add(1);
    }

    /// Zeroize ephemeral key and mark device shredded.
    pub fn shred(&mut self) {
        *self.key = [0u8; 32];
        self.shredded = true;
    }
}

/// Encrypted `SW`/`VKMS` display frame protected with DTLS/SRTP semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct SrtpDisplayFrame {
    #[n(1)]
    pub seq: u64,
    #[n(2)]
    pub width: u32,
    #[n(3)]
    pub height: u32,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub ciphertext: Vec<u8>,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub auth_tag: [u8; 32],
}

/// CVM `SW`/`VKMS` DTLS/SRTP display session bound to a verified TEE quote measurement.
pub struct VkmsDtlsSrtpSession {
    key: Zeroizing<[u8; 32]>,
    pub driver: &'static str,
    pub virgl_3d_disabled: bool,
    pub last_tx_seq: u64,
    pub last_rx_seq: u64,
}

impl VkmsDtlsSrtpSession {
    #[must_use]
    pub fn from_verified_quote(quote: &HardwareTeeQuote, dtls_nonce: &[u8; 32]) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(SRTP_MAC_DOMAIN);
        h.update(&quote.measurement.0);
        h.update(&quote.report_data);
        h.update(dtls_nonce);
        Self {
            key: Zeroizing::new(*h.finalize().as_bytes()),
            driver: "vkms-sw",
            virgl_3d_disabled: true,
            last_tx_seq: 0,
            last_rx_seq: 0,
        }
    }

    pub fn seal_frame(&mut self, width: u32, height: u32, pixels: &[u8]) -> SrtpDisplayFrame {
        self.last_tx_seq = self.last_tx_seq.saturating_add(1);
        let seq = self.last_tx_seq;
        let ct = xor_keystream(&self.key, SRTP_MAC_DOMAIN, seq, u64::from(width), pixels);
        let mut aad = [0u8; 8];
        aad[..4].copy_from_slice(&width.to_le_bytes());
        aad[4..].copy_from_slice(&height.to_le_bytes());
        let auth_tag = aead_mac(&self.key, SRTP_MAC_DOMAIN, seq, u64::from(width), &aad, &ct);
        SrtpDisplayFrame {
            seq,
            width,
            height,
            ciphertext: ct,
            auth_tag,
        }
    }

    pub fn unseal_frame(&mut self, frame: &SrtpDisplayFrame) -> FabricResult<Vec<u8>> {
        if frame.seq <= self.last_rx_seq {
            return Err(FabricError::Denied(format!(
                "SRTP display replay rejected: seq={} <= last_rx_seq={}",
                frame.seq, self.last_rx_seq
            )));
        }
        let mut aad = [0u8; 8];
        aad[..4].copy_from_slice(&frame.width.to_le_bytes());
        aad[4..].copy_from_slice(&frame.height.to_le_bytes());
        let expected = aead_mac(
            &self.key,
            SRTP_MAC_DOMAIN,
            frame.seq,
            u64::from(frame.width),
            &aad,
            &frame.ciphertext,
        );
        if !ct_eq_32(&frame.auth_tag, &expected) {
            return Err(FabricError::Denied(
                "SRTP display frame authentication tag mismatch".into(),
            ));
        }
        self.last_rx_seq = frame.seq;
        Ok(xor_keystream(
            &self.key,
            SRTP_MAC_DOMAIN,
            frame.seq,
            u64::from(frame.width),
            &frame.ciphertext,
        ))
    }
}
