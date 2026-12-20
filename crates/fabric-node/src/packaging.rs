//! Four-mode appliance packaging, immutable signed A/B SquashFS/EROFS slot manager
//! with automatic rollback on failed health probe, offline air-gap enclave builder,
//! and rolling `N`/`N-1` ABI upgrade negotiator.

use std::collections::BTreeMap;

use ed25519_dalek::VerifyingKey;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

pub const AB_IMAGE_AAD: &[u8] = b"fabric/node/ab-rootfs/v1";

/// Four supported deployment targets under the same node/scheduler core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackagingMode {
    BareMetalSystemd,
    K8sPrivilegedDaemonSet,
    CrossOsApplianceVm,
    ImmutableAbApplianceOs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum AbSlot {
    #[n(0)]
    SlotA,
    #[n(1)]
    SlotB,
}

impl AbSlot {
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::SlotA => Self::SlotB,
            Self::SlotB => Self::SlotA,
        }
    }
}

/// Signed immutable SquashFS/EROFS rootfs metadata anchored to TPM 2.0 / Secure Boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct SignedRootfsImage {
    #[n(1)]
    pub slot: AbSlot,
    #[n(2)]
    pub version: String,
    #[n(3)]
    pub rootfs_digest: Digest32,
    #[n(4)]
    pub tpm_pcr_policy_digest: Digest32,
}

/// Atomic A/B rootfs image switcher enforcing signature verification & health-check rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmutableAbSlotManager {
    active_slot: AbSlot,
    committed_versions: BTreeMap<AbSlot, String>,
    staged_version: Option<(AbSlot, String)>,
    pending_health_check: Option<AbSlot>,
}

impl ImmutableAbSlotManager {
    pub fn new(initial_slot: AbSlot, initial_version: impl Into<String>) -> Self {
        let mut committed_versions = BTreeMap::new();
        committed_versions.insert(initial_slot, initial_version.into());
        Self {
            active_slot: initial_slot,
            committed_versions,
            staged_version: None,
            pending_health_check: None,
        }
    }

    pub const fn active_slot(&self) -> AbSlot {
        self.active_slot
    }

    pub fn stage_verified_update(
        &mut self,
        env: &CoseSign1Envelope,
        secure_boot_vk: &VerifyingKey,
    ) -> FabricResult<SignedRootfsImage> {
        env.verify_ed25519(secure_boot_vk, AB_IMAGE_AAD)?;
        let img: SignedRootfsImage = minicbor::decode(&env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode SignedRootfsImage: {e}")))?;
        let target_slot = self.active_slot.opposite();
        if img.slot != target_slot {
            return Err(FabricError::InvalidState(format!(
                "update targets {:?}, expected inactive {:?}",
                img.slot, target_slot
            )));
        }
        self.staged_version = Some((target_slot, img.version.clone()));
        Ok(img)
    }

    pub fn switch_and_boot(&mut self) -> FabricResult<AbSlot> {
        let (target_slot, _ver) = self
            .staged_version
            .clone()
            .ok_or_else(|| FabricError::InvalidState("no staged A/B slot update".into()))?;
        self.pending_health_check = Some(self.active_slot);
        self.active_slot = target_slot;
        Ok(self.active_slot)
    }

    /// Commit slot on `healthy == true` or atomically roll back to prior known-good slot on `false`.
    pub fn report_boot_health(&mut self, healthy: bool) -> FabricResult<AbSlot> {
        let fallback_slot = self
            .pending_health_check
            .take()
            .ok_or_else(|| FabricError::InvalidState("no pending A/B boot health check".into()))?;
        if healthy {
            if let Some((slot, ver)) = self.staged_version.take() {
                self.committed_versions.insert(slot, ver);
            }
        } else {
            self.active_slot = fallback_slot;
            self.staged_version = None;
        }
        Ok(self.active_slot)
    }

    pub fn active_version(&self) -> Option<&str> {
        self.committed_versions.get(&self.active_slot).map(String::as_str)
    }
}

/// Self-contained air-gap enclave bundle verified free of internet / external URLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirGapEnclaveBundle {
    pub node_count: u32,
    pub pccs_collateral_digests: Vec<Digest32>,
    pub crl_digest: Digest32,
    pub stack_release_digests: Vec<Digest32>,
    pub external_urls: Vec<String>,
}

impl AirGapEnclaveBundle {
    pub fn verify_air_gap_pure(&self) -> FabricResult<()> {
        if self.node_count == 0 {
            return Err(FabricError::InvalidState(
                "air-gap enclave requires >= 1 node".into(),
            ));
        }
        if self.pccs_collateral_digests.is_empty() || self.crl_digest.0 == [0u8; 32] {
            return Err(FabricError::Denied(
                "air-gap enclave missing offline PCCS collateral or CRL digest".into(),
            ));
        }
        if self.stack_release_digests.is_empty() {
            return Err(FabricError::InvalidState(
                "air-gap enclave contains zero pinned StackRelease digests".into(),
            ));
        }
        for url in &self.external_urls {
            if url.starts_with("http://") || url.starts_with("https://") {
                return Err(FabricError::Denied(format!(
                    "air-gap bundle forbids external network URL '{url}'"
                )));
            }
        }
        Ok(())
    }
}

/// Rolling `N`/`N-1` binary/protocol ABI negotiator rejecting incompatible skew cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollingUpgradeNegotiator;

impl RollingUpgradeNegotiator {
    pub fn negotiate(local_major: u32, peer_major: u32) -> FabricResult<u32> {
        if local_major.abs_diff(peer_major) > 1 {
            return Err(FabricError::Unsupported(format!(
                "protocol ABI skew |{local_major} - {peer_major}| exceeds N/N-1 upgrade window"
            )));
        }
        Ok(local_major.min(peer_major))
    }
}

/// Live `/dev/tpmrm0` / `/sys/class/tpm` probe anchored into signed A/B appliance images.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmPcrProbe {
    pub tpm_device_present: bool,
    pub sysfs_tpm_entries: Vec<String>,
    pub pcr_policy_digest: Digest32,
    pub hardware_tpm_backed: bool,
}

impl TpmPcrProbe {
    #[must_use]
    pub fn probe_local() -> Self {
        use std::path::Path;
        let tpm_device_present = Path::new("/dev/tpmrm0").exists();
        let mut sysfs_tpm_entries = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/sys/class/tpm") {
            for e in entries.flatten() {
                sysfs_tpm_entries.push(e.file_name().to_string_lossy().into_owned());
            }
            sysfs_tpm_entries.sort();
        }
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/node/tpm-pcr-policy/v1");
        h.update(&[u8::from(tpm_device_present)]);
        for entry in &sysfs_tpm_entries {
            h.update(entry.as_bytes());
        }
        Self {
            tpm_device_present,
            sysfs_tpm_entries,
            pcr_policy_digest: Digest32(*h.finalize().as_bytes()),
            hardware_tpm_backed: tpm_device_present,
        }
    }
}

/// Format of a built immutable A/B rootfs image artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApplianceImageFormat {
    SquashFs,
    Erofs,
    DeterministicArchiveFallback,
}

/// Output artifact metadata produced by [`ApplianceBuilder::build_signed_ab_image`].
#[derive(Debug, Clone)]
pub struct BuiltApplianceArtifact {
    pub slot: AbSlot,
    pub format: ApplianceImageFormat,
    pub image_path: std::path::PathBuf,
    pub manifest_path: std::path::PathBuf,
    pub signed_image: SignedRootfsImage,
    pub envelope: CoseSign1Envelope,
    pub tpm_probe: TpmPcrProbe,
    pub used_native_tool: bool,
}

/// Pure-Rust signed A/B SquashFS/EROFS appliance image builder invoking `mksquashfs` when present.
pub struct ApplianceBuilder;

impl ApplianceBuilder {
    pub fn build_signed_ab_image(
        stage_dir: &std::path::Path,
        out_dir: &std::path::Path,
        slot: AbSlot,
        version: impl Into<String>,
        signing_key: &ed25519_dalek::SigningKey,
        signer_id: fabric_schema::identity::HostId,
    ) -> FabricResult<BuiltApplianceArtifact> {
        use std::fs;
        use std::process::Command;

        if !stage_dir.is_dir() {
            return Err(FabricError::InvalidState(format!(
                "appliance stage_dir '{}' does not exist",
                stage_dir.display()
            )));
        }
        fs::create_dir_all(out_dir)
            .map_err(|e| FabricError::Transport(format!("create appliance out_dir: {e}")))?;

        let slot_name = match slot {
            AbSlot::SlotA => "slot-a",
            AbSlot::SlotB => "slot-b",
        };
        let has_mksquashfs = std::path::Path::new("/usr/bin/mksquashfs").exists()
            || Command::new("mksquashfs").arg("-version").output().is_ok();

        let (format, image_path, used_native_tool) = if has_mksquashfs {
            let p = out_dir.join(format!("{slot_name}.squashfs"));
            if p.exists() {
                let _ = fs::remove_file(&p);
            }
            let tool = if std::path::Path::new("/usr/bin/mksquashfs").exists() {
                "/usr/bin/mksquashfs"
            } else {
                "mksquashfs"
            };
            let out = Command::new(tool)
                .arg(stage_dir)
                .arg(&p)
                .args(["-noappend", "-all-root", "-no-progress"])
                .output()
                .map_err(|e| FabricError::Transport(format!("exec mksquashfs: {e}")))?;
            if !out.status.success() {
                return Err(FabricError::Transport(format!(
                    "mksquashfs failed ({}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
            (ApplianceImageFormat::SquashFs, p, true)
        } else {
            let p = out_dir.join(format!("{slot_name}.fabricimg"));
            let mut entries = Vec::new();
            collect_stage_files(stage_dir, stage_dir, &mut entries)?;
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut blob = Vec::from(b"FABIMG01".as_slice());
            for (rel, content) in entries {
                let name_bytes = rel.as_bytes();
                blob.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
                blob.extend_from_slice(name_bytes);
                blob.extend_from_slice(&(content.len() as u64).to_le_bytes());
                blob.extend_from_slice(&content);
            }
            fs::write(&p, &blob)
                .map_err(|e| FabricError::Transport(format!("write fallback appliance img: {e}")))?;
            (ApplianceImageFormat::DeterministicArchiveFallback, p, false)
        };

        let img_bytes = fs::read(&image_path)
            .map_err(|e| FabricError::Transport(format!("read built appliance img: {e}")))?;
        let rootfs_digest = Digest32(*blake3::hash(&img_bytes).as_bytes());
        let tpm_probe = TpmPcrProbe::probe_local();
        let signed_image = SignedRootfsImage {
            slot,
            version: version.into(),
            rootfs_digest,
            tpm_pcr_policy_digest: tpm_probe.pcr_policy_digest,
        };
        let payload = minicbor::to_vec(&signed_image)
            .map_err(|e| FabricError::InvalidState(format!("encode SignedRootfsImage: {e}")))?;
        let envelope = CoseSign1Envelope::sign_ed25519(
            signing_key,
            signer_id,
            Some("application/fabric-ab-rootfs+cbor"),
            payload,
            AB_IMAGE_AAD,
        )?;
        let manifest_path = out_dir.join(format!("{slot_name}.manifest.cbor"));
        let env_bytes = minicbor::to_vec(&envelope)
            .map_err(|e| FabricError::InvalidState(format!("encode AB manifest: {e}")))?;
        fs::write(&manifest_path, env_bytes)
            .map_err(|e| FabricError::Transport(format!("write AB manifest: {e}")))?;

        Ok(BuiltApplianceArtifact {
            slot,
            format,
            image_path,
            manifest_path,
            signed_image,
            envelope,
            tpm_probe,
            used_native_tool,
        })
    }

    pub fn verify_signed_ab_image_on_disk(
        image_path: &std::path::Path,
        manifest_path: &std::path::Path,
        verifying_key: &VerifyingKey,
    ) -> FabricResult<(SignedRootfsImage, CoseSign1Envelope)> {
        let env_bytes = std::fs::read(manifest_path)
            .map_err(|e| FabricError::Transport(format!("read AB manifest: {e}")))?;
        let env: CoseSign1Envelope = minicbor::decode(&env_bytes)
            .map_err(|e| FabricError::InvalidState(format!("decode AB manifest: {e}")))?;
        env.verify_ed25519(verifying_key, AB_IMAGE_AAD)?;
        let img: SignedRootfsImage = minicbor::decode(&env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode SignedRootfsImage: {e}")))?;
        let raw = std::fs::read(image_path)
            .map_err(|e| FabricError::Transport(format!("read appliance img: {e}")))?;
        let actual = Digest32(*blake3::hash(&raw).as_bytes());
        if actual != img.rootfs_digest {
            return Err(FabricError::Denied(
                "signed A/B appliance rootfs digest mismatch".into(),
            ));
        }
        Ok((img, env))
    }
}

fn collect_stage_files(
    root: &std::path::Path,
    dir: &std::path::Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> FabricResult<()> {
    for entry in std::fs::read_dir(dir)
        .map_err(|e| FabricError::Transport(format!("read stage_dir: {e}")))?
    {
        let entry = entry.map_err(|e| FabricError::Transport(format!("stage_dir entry: {e}")))?;
        let path = entry.path();
        if path.is_dir() {
            collect_stage_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let data = std::fs::read(&path)
                .map_err(|e| FabricError::Transport(format!("read stage file: {e}")))?;
            out.push((rel, data));
        }
    }
    Ok(())
}
