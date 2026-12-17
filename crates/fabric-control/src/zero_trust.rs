//! Tier A zero-trust peering, 2-stage `fabric shred`, air-gap PCCS/CRL CVM attestation,
//! and split-brain quorum recovery (`SplitRecoveryCoordinator`) using `BootTime` strictly.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use ed25519_dalek::VerifyingKey;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{CoseSign1Envelope, CoseSignEnvelope, PeeringGrant};
use fabric_schema::identity::{FabricId, HostId};
use fabric_schema::lease::{Digest32, FencingToken};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

pub const PEERING_GRANT_AAD: &[u8] = b"fabric/control/peering-grant/v1";
pub const OFFLINE_QUOTE_AAD: &[u8] = b"fabric/control/offline-quote/v1";

/// Enforces non-transitive cross-fabric peering (`peering_hop = 0`), region residency, and
/// fails closed when `(k + m)` eligible residency hosts cannot be satisfied.
#[derive(Debug, Default)]
pub struct PeeringGrantRegistry {
    grants: Mutex<BTreeMap<[u8; 16], PeeringGrant>>,
}

impl PeeringGrantRegistry {
    pub fn register_grant(
        &self,
        env: &CoseSignEnvelope,
        issuer_signer: (HostId, VerifyingKey),
        peer_signer: (HostId, VerifyingKey),
        now_ms: u64,
    ) -> FabricResult<PeeringGrant> {
        let mut keys = BTreeMap::new();
        keys.insert(issuer_signer.0, issuer_signer.1);
        keys.insert(peer_signer.0, peer_signer.1);
        env.verify_ed25519_all(&keys, &[issuer_signer.0, peer_signer.0], PEERING_GRANT_AAD)?;

        let grant: PeeringGrant = minicbor::decode(&env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode PeeringGrant: {e}")))?;
        grant.validate(now_ms)?;

        if grant.issuer_fabric_id == grant.peer_fabric_id {
            return Err(FabricError::Denied(
                "PeeringGrant cannot target same fabric_id (spoof rejected)".into(),
            ));
        }

        let mut guard = self
            .grants
            .lock()
            .map_err(|_| FabricError::Transport("peering registry lock poisoned".into()))?;
        guard.insert(grant.grant_id, grant.clone());
        Ok(grant)
    }

    pub fn authorize_cross_fabric_route(
        &self,
        src_fabric: FabricId,
        dst_fabric: FabricId,
        target_region: &str,
        hop: u8,
        now_ms: u64,
    ) -> FabricResult<PeeringGrant> {
        if hop != 0 {
            return Err(FabricError::Denied(format!(
                "transitive peering rejected (peering_hop={hop} != 0)"
            )));
        }
        let guard = self
            .grants
            .lock()
            .map_err(|_| FabricError::Transport("peering registry lock poisoned".into()))?;
        for g in guard.values() {
            let pair_match = (g.issuer_fabric_id == src_fabric && g.peer_fabric_id == dst_fabric)
                || (g.issuer_fabric_id == dst_fabric && g.peer_fabric_id == src_fabric);
            if !pair_match {
                continue;
            }
            g.validate(now_ms)?;
            if !g.residency_allow.is_empty()
                && !g.residency_allow.iter().any(|r| r == target_region)
            {
                return Err(FabricError::Denied(format!(
                    "cross-fabric route to region '{target_region}' violates grant residency_allow"
                )));
            }
            return Ok(g.clone());
        }
        Err(FabricError::Denied(format!(
            "no active PeeringGrant between {} and {}",
            src_fabric.to_hex(),
            dst_fabric.to_hex()
        )))
    }

    pub fn validate_residency_placement(eligible_hosts: usize, k: usize, m: usize) -> FabricResult<()> {
        let required = k.saturating_add(m);
        if eligible_hosts < required {
            return Err(FabricError::Denied(format!(
                "residency_allow fail-closed: eligible hosts {eligible_hosts} < k+m ({required})"
            )));
        }
        Ok(())
    }
}

/// Persisted `fabric shred` tombstone tracking 2-stage KEK reshare + share purge barriers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShredTombstone {
    pub target_id: [u8; 16],
    pub committed_at_boot: BootTime,
    pub t_vault: usize,
    pub n_vault: usize,
    pub reshare_acks: BTreeSet<HostId>,
    pub purge_acks: BTreeSet<HostId>,
    pub blkdiscard_verified: bool,
    pub key_zeroized: bool,
    pub finalized: bool,
}

/// Enforces `fabric shred` quorum barrier: `>= max(t_vault, n - t_vault + 1)`, with KEK
/// reshare (`>= t_vault`) completing BEFORE share purge (`>= n - t_vault + 1`) + `BLKDISCARD`/zeroize.
#[derive(Debug, Default)]
pub struct ShredCoordinator {
    tombstones: Mutex<BTreeMap<[u8; 16], ShredTombstone>>,
}

impl ShredCoordinator {
    pub fn commit_tombstone(
        &self,
        target_id: [u8; 16],
        t_vault: usize,
        n_vault: usize,
        now_boot: BootTime,
    ) -> FabricResult<ShredTombstone> {
        if t_vault == 0 || t_vault > n_vault {
            return Err(FabricError::InvalidState(format!(
                "invalid vault threshold t={t_vault} / n={n_vault}"
            )));
        }
        let tomb = ShredTombstone {
            target_id,
            committed_at_boot: now_boot,
            t_vault,
            n_vault,
            reshare_acks: BTreeSet::new(),
            purge_acks: BTreeSet::new(),
            blkdiscard_verified: false,
            key_zeroized: false,
            finalized: false,
        };
        let mut guard = self
            .tombstones
            .lock()
            .map_err(|_| FabricError::Transport("shred lock poisoned".into()))?;
        guard.insert(target_id, tomb.clone());
        Ok(tomb)
    }

    pub fn ack_kek_reshare(&self, target_id: [u8; 16], member: HostId) -> FabricResult<usize> {
        let mut guard = self
            .tombstones
            .lock()
            .map_err(|_| FabricError::Transport("shred lock poisoned".into()))?;
        let tomb = guard
            .get_mut(&target_id)
            .ok_or_else(|| FabricError::NotFound("ShredTombstone missing".into()))?;
        tomb.reshare_acks.insert(member);
        Ok(tomb.reshare_acks.len())
    }

    pub fn ack_share_purge(&self, target_id: [u8; 16], member: HostId) -> FabricResult<usize> {
        let mut guard = self
            .tombstones
            .lock()
            .map_err(|_| FabricError::Transport("shred lock poisoned".into()))?;
        let tomb = guard
            .get_mut(&target_id)
            .ok_or_else(|| FabricError::NotFound("ShredTombstone missing".into()))?;
        if tomb.reshare_acks.len() < tomb.t_vault {
            return Err(FabricError::InvalidState(format!(
                "KEK reshare incomplete ({} < t_vault={}); share purge blocked",
                tomb.reshare_acks.len(),
                tomb.t_vault
            )));
        }
        tomb.purge_acks.insert(member);
        Ok(tomb.purge_acks.len())
    }

    pub fn finalize_shred(
        &self,
        target_id: [u8; 16],
        blkdiscard_verified: bool,
        key_zeroized: bool,
    ) -> FabricResult<ShredTombstone> {
        let mut guard = self
            .tombstones
            .lock()
            .map_err(|_| FabricError::Transport("shred lock poisoned".into()))?;
        let tomb = guard
            .get_mut(&target_id)
            .ok_or_else(|| FabricError::NotFound("ShredTombstone missing".into()))?;
        let purge_required = tomb.n_vault.saturating_sub(tomb.t_vault).saturating_add(1);
        let max_quorum = tomb.t_vault.max(purge_required);

        if tomb.reshare_acks.len() < tomb.t_vault {
            return Err(FabricError::InvalidState("KEK reshare quorum unmet".into()));
        }
        if tomb.purge_acks.len() < purge_required {
            return Err(FabricError::InvalidState(format!(
                "share purge quorum unmet ({} < {purge_required})",
                tomb.purge_acks.len()
            )));
        }
        let mut union = tomb.reshare_acks.clone();
        union.extend(tomb.purge_acks.iter().copied());
        if union.len() < max_quorum {
            return Err(FabricError::InvalidState(format!(
                "total shred witness participation {} < max(t, n-t+1)={max_quorum}",
                union.len()
            )));
        }
        if !blkdiscard_verified || !key_zeroized {
            return Err(FabricError::InvalidState(
                "BLKDISCARD and cryptographic key zeroization required before finalize".into(),
            ));
        }

        tomb.blkdiscard_verified = true;
        tomb.key_zeroized = true;
        tomb.finalized = true;
        Ok(tomb.clone())
    }
}

/// Offline Attestation Collateral entry (`VCEK`/`VLEK`, `PCS`, root CAs, optional GPU SPDM).
#[derive(Debug, Clone)]
pub struct ChipCollateralEntry {
    pub chip_id: String,
    pub tee_kind: String,
    pub vcek_or_vlek_digest: Digest32,
    pub pcs_digest: Digest32,
    pub root_ca_digest: Digest32,
    pub pubkey: VerifyingKey,
    pub spdm_gpu_digest: Option<[u8; 32]>,
}

/// Signed offline CVM hardware quote payload (`attestation_nonce` + chip + SPDM digest).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct OfflineQuotePayload {
    #[n(1)]
    pub chip_id: String,
    #[n(2)]
    pub tee_kind: String,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub nonce: [u8; 32],
    #[n(4)]
    pub spdm_gpu_digest: Option<[u8; 32]>,
    #[n(5)]
    pub measurement: Digest32,
}

/// Air-gap Attestation Collateral Cache (`VCEK`/`VLEK`, CRL, `PCS`, root CAs) + nonce replay guard.
#[derive(Debug, Default)]
pub struct AttestationCollateralCache {
    chips: BTreeMap<String, ChipCollateralEntry>,
    revoked_chips: BTreeSet<String>,
    used_nonces: BTreeSet<[u8; 32]>,
}

impl AttestationCollateralCache {
    pub fn register_collateral(&mut self, entry: ChipCollateralEntry) {
        self.chips.insert(entry.chip_id.clone(), entry);
    }

    pub fn revoke_chip(&mut self, chip_id: impl Into<String>) {
        self.revoked_chips.insert(chip_id.into());
    }

    pub fn verify_offline_cvm_quote(
        &mut self,
        chip_id: &str,
        tee_kind: &str,
        quote_env: &CoseSign1Envelope,
        expected_nonce: [u8; 32],
        expected_spdm: Option<[u8; 32]>,
    ) -> FabricResult<OfflineQuotePayload> {
        if self.revoked_chips.contains(chip_id) {
            return Err(FabricError::Denied(format!(
                "offline CRL blocks revoked TEE chip '{chip_id}'"
            )));
        }
        let entry = self.chips.get(chip_id).ok_or_else(|| {
            FabricError::Denied(format!(
                "missing offline PCCS/VCEK/VLEK collateral for chip '{chip_id}'"
            ))
        })?;
        if entry.tee_kind != tee_kind {
            return Err(FabricError::Denied(format!(
                "TEE kind mismatch: collateral '{}', quote '{tee_kind}'",
                entry.tee_kind
            )));
        }
        if self.used_nonces.contains(&expected_nonce) {
            return Err(FabricError::Denied(
                "replayed CVM attestation_nonce rejected".into(),
            ));
        }

        quote_env.verify_ed25519(&entry.pubkey, OFFLINE_QUOTE_AAD)?;
        let payload: OfflineQuotePayload = minicbor::decode(&quote_env.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode OfflineQuotePayload: {e}")))?;
        if payload.chip_id != chip_id
            || payload.tee_kind != tee_kind
            || payload.nonce != expected_nonce
        {
            return Err(FabricError::Denied(
                "offline CVM quote fields mismatch expected chip/tee/nonce".into(),
            ));
        }
        if let Some(exp_spdm) = expected_spdm {
            if payload.spdm_gpu_digest != Some(exp_spdm)
                || entry.spdm_gpu_digest != Some(exp_spdm)
            {
                return Err(FabricError::Denied(
                    "GPU SPDM transcript digest mismatch on confidential node".into(),
                ));
            }
        }
        self.used_nonces.insert(expected_nonce);
        Ok(payload)
    }
}

/// Split-recovery coordinator requiring `t_recovery > n_offline / 2` and monotonically
/// bumping `recovery_generation` to demote stale offline voters.
#[derive(Debug, Default)]
pub struct SplitRecoveryCoordinator {
    recovery_generation: u64,
}

impl SplitRecoveryCoordinator {
    pub const fn new(initial_generation: u64) -> Self {
        Self {
            recovery_generation: initial_generation,
        }
    }

    pub const fn recovery_generation(&self) -> u64 {
        self.recovery_generation
    }

    pub fn execute_recovery(
        &mut self,
        t_recovery: u32,
        n_offline: u32,
        recovered_shares: u32,
    ) -> FabricResult<u64> {
        if t_recovery <= n_offline / 2 {
            return Err(FabricError::Denied(format!(
                "split-recovery denied: t_recovery={t_recovery} <= n_offline/2 ({})",
                n_offline / 2
            )));
        }
        if recovered_shares < t_recovery {
            return Err(FabricError::Denied(format!(
                "split-recovery minority shares {recovered_shares} < t_recovery={t_recovery}"
            )));
        }
        self.recovery_generation = self.recovery_generation.saturating_add(1);
        Ok(self.recovery_generation)
    }

    pub fn verify_voter_generation(&self, voter_generation: u64) -> FabricResult<()> {
        if voter_generation < self.recovery_generation {
            return Err(FabricError::StaleFence {
                have: FencingToken {
                    persisted_gen: self.recovery_generation,
                    seq: 0,
                },
                incoming: FencingToken {
                    persisted_gen: voter_generation,
                    seq: 0,
                },
            });
        }
        Ok(())
    }
}
