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
