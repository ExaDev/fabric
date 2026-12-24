//! Algorithm-agile integer-keyed `minicbor` `COSE_Sign1` and `COSE_Sign` envelopes
//! (RFC 9052) plus all 8 security verifier obligations and mutual-credit receipts.

use crate::SchemaError;
use crate::clock::{BootTime, ClockSourceKind};
use crate::identity::{EntityId, FabricId, HostId};
use crate::lease::{Digest32, TargetKind};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// COSE signature algorithm identifier (RFC 9053 / Post-Quantum IANA drafts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum CoseAlgorithm {
    #[n(0)]
    None,
    #[n(-7)]
    Es256,
    #[n(-8)]
    EdDsa,
    #[n(-49)]
    MlDsa65,
}

impl CoseAlgorithm {
    pub const fn cose_id(self) -> i64 {
        match self {
            Self::None => 0,
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::MlDsa65 => -49,
        }
    }
}

/// Protected header encoded inside `COSE_Sign1` / `COSE_Sign` (`bstr` of canonical CBOR).
///
/// Labels are the RFC 9052 common header parameters: `1` alg, `2` crit, `3` content type, `4` kid (the bare 32-byte signer identity as a `bstr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CoseProtectedHeader {
    #[n(1)]
    pub alg: CoseAlgorithm,
    /// Critical header IDs that verifiers must understand (Obligation #1). Omitted from the wire when empty, because RFC 9052 Section 3.1 requires at least one label in a `crit` that is present.
    #[cbor(n(2), skip_if = "Vec::is_empty")]
    pub crit: Vec<i64>,
    #[n(3)]
    pub content_type: Option<String>,
    #[n(4)]
    pub kid: Option<HostId>,
}

/// Single-signer RFC 9052 `COSE_Sign1` envelope (`[protected, unprotected, payload, signature]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(array)]
pub struct CoseSign1Envelope {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub protected_bytes: Vec<u8>,
    #[cbor(n(1), with = "crate::extension_bag")]
    pub unprotected: BTreeMap<i64, Vec<u8>>,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub payload: Vec<u8>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub signature: Vec<u8>,
}

/// Individual signer block within an RFC 9052 `COSE_Sign` multi-signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(array)]
pub struct CoseSignatureEntry {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub protected_bytes: Vec<u8>,
    #[cbor(n(1), with = "crate::extension_bag")]
    pub unprotected: BTreeMap<i64, Vec<u8>>,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub signature: Vec<u8>,
}

/// Multi-signer RFC 9052 `COSE_Sign` envelope (`[protected, unprotected, payload, signatures]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(array)]
pub struct CoseSignEnvelope {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub protected_bytes: Vec<u8>,
    #[cbor(n(1), with = "crate::extension_bag")]
    pub unprotected: BTreeMap<i64, Vec<u8>>,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub payload: Vec<u8>,
    #[n(3)]
    pub signatures: Vec<CoseSignatureEntry>,
}

/// Canonical RFC 9052 `Sig_structure` input for `COSE_Sign1`.
fn sig_structure_sign1(protected_bytes: &[u8], external_aad: &[u8], payload: &[u8]) -> Result<Vec<u8>, SchemaError> {
    #[derive(Encode)]
    struct SigStruct<'a>(
        #[n(0)] &'a str,
        #[cbor(n(1), with = "minicbor::bytes")] &'a [u8],
        #[cbor(n(2), with = "minicbor::bytes")] &'a [u8],
        #[cbor(n(3), with = "minicbor::bytes")] &'a [u8],
    );
    minicbor::to_vec(SigStruct("Signature1", protected_bytes, external_aad, payload))
        .map_err(|e| SchemaError::CborEncode(e.to_string()))
}

/// Canonical RFC 9052 `Sig_structure` input for `COSE_Sign`.
fn sig_structure_multisign(
    body_protected: &[u8],
    sign_protected: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, SchemaError> {
    #[derive(Encode)]
    struct SigStruct<'a>(
        #[n(0)] &'a str,
        #[cbor(n(1), with = "minicbor::bytes")] &'a [u8],
        #[cbor(n(2), with = "minicbor::bytes")] &'a [u8],
        #[cbor(n(3), with = "minicbor::bytes")] &'a [u8],
        #[cbor(n(4), with = "minicbor::bytes")] &'a [u8],
    );
    minicbor::to_vec(SigStruct(
        "Signature",
        body_protected,
        sign_protected,
        external_aad,
        payload,
    ))
    .map_err(|e| SchemaError::CborEncode(e.to_string()))
}

impl CoseSign1Envelope {
    /// Sign `payload` with Ed25519 under canonical RFC 9052 `COSE_Sign1`.
    pub fn sign_ed25519(
        signing_key: &SigningKey,
        kid: HostId,
        content_type: Option<&str>,
        payload: Vec<u8>,
        external_aad: &[u8],
    ) -> Result<Self, SchemaError> {
        let header = CoseProtectedHeader {
            alg: CoseAlgorithm::EdDsa,
            kid: Some(kid),
            content_type: content_type.map(ToOwned::to_owned),
            crit: Vec::new(),
        };
        let protected_bytes =
            minicbor::to_vec(&header).map_err(|e| SchemaError::CborEncode(e.to_string()))?;
        let to_be_signed = sig_structure_sign1(&protected_bytes, external_aad, &payload)?;
        let signature = signing_key.sign(&to_be_signed).to_bytes().to_vec();
        Ok(Self {
            protected_bytes,
            unprotected: BTreeMap::new(),
            payload,
            signature,
        })
    }

    /// Decode protected header and enforce Obligation #1 header checks + Ed25519 signature verification.
    pub fn verify_ed25519(
        &self,
        verifying_key: &VerifyingKey,
        external_aad: &[u8],
    ) -> Result<CoseProtectedHeader, SchemaError> {
        let header: CoseProtectedHeader = minicbor::decode(&self.protected_bytes)
            .map_err(|e| SchemaError::CborDecode(e.to_string()))?;
        validate_protected_header(&header)?;
        if header.alg != CoseAlgorithm::EdDsa {
            return Err(SchemaError::ObligationFailed {
                obligation: 1,
                reason: format!("expected EdDSA (-8), found {:?}", header.alg),
            });
        }
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| SchemaError::ObligationFailed {
                obligation: 1,
                reason: "invalid Ed25519 signature length".into(),
            })?;
        let signature = Signature::from_bytes(&sig_bytes);
        let to_be_signed = sig_structure_sign1(&self.protected_bytes, external_aad, &self.payload)?;
        verifying_key
            .verify(&to_be_signed, &signature)
            .map_err(|_| SchemaError::ObligationFailed {
                obligation: 1,
                reason: "Ed25519 signature verification failed".into(),
            })?;
        Ok(header)
    }
}

impl CoseSignEnvelope {
    /// Sign `payload` jointly by multiple Ed25519 signers (e.g. bilateral `UsageReceipt` / `PeeringGrant`).
    pub fn sign_ed25519_multi(
        signers: &[(HostId, &SigningKey)],
        content_type: Option<&str>,
        payload: Vec<u8>,
        external_aad: &[u8],
    ) -> Result<Self, SchemaError> {
        if signers.is_empty() {
            return Err(SchemaError::ObligationFailed {
                obligation: 1,
                reason: "COSE_Sign requires at least one signer".into(),
            });
        }
        let body_header = CoseProtectedHeader {
            alg: CoseAlgorithm::EdDsa,
            kid: None,
            content_type: content_type.map(ToOwned::to_owned),
            crit: Vec::new(),
        };
        let protected_bytes =
            minicbor::to_vec(&body_header).map_err(|e| SchemaError::CborEncode(e.to_string()))?;

        let mut signatures = Vec::with_capacity(signers.len());
        for (kid, sk) in signers {
            let sign_header = CoseProtectedHeader {
                alg: CoseAlgorithm::EdDsa,
                kid: Some(*kid),
                content_type: None,
                crit: Vec::new(),
            };
            let sign_protected =
                minicbor::to_vec(&sign_header).map_err(|e| SchemaError::CborEncode(e.to_string()))?;
            let tbs = sig_structure_multisign(&protected_bytes, &sign_protected, external_aad, &payload)?;
            let sig = sk.sign(&tbs).to_bytes().to_vec();
            signatures.push(CoseSignatureEntry {
                protected_bytes: sign_protected,
                unprotected: BTreeMap::new(),
                signature: sig,
            });
        }

        Ok(Self {
            protected_bytes,
            unprotected: BTreeMap::new(),
            payload,
            signatures,
        })
    }

    /// Verify every signature entry against `key_lookup(kid)` and require all listed `required_signers`.
    pub fn verify_ed25519_all(
        &self,
        keys: &BTreeMap<HostId, VerifyingKey>,
        required_signers: &[HostId],
        external_aad: &[u8],
    ) -> Result<Vec<HostId>, SchemaError> {
        let body_header: CoseProtectedHeader = minicbor::decode(&self.protected_bytes)
            .map_err(|e| SchemaError::CborDecode(e.to_string()))?;
        validate_protected_header(&body_header)?;

        let mut verified_kids = Vec::with_capacity(self.signatures.len());
        for entry in &self.signatures {
            let sh: CoseProtectedHeader = minicbor::decode(&entry.protected_bytes)
                .map_err(|e| SchemaError::CborDecode(e.to_string()))?;
            validate_protected_header(&sh)?;
            if sh.alg != CoseAlgorithm::EdDsa {
                return Err(SchemaError::ObligationFailed {
                    obligation: 1,
                    reason: format!("unsupported signature algorithm {:?}", sh.alg),
                });
            }
            let kid = sh.kid.ok_or_else(|| SchemaError::ObligationFailed {
                obligation: 3,
                reason: "COSE_Sign entry missing kid".into(),
            })?;
            let vk = keys.get(&kid).ok_or_else(|| SchemaError::ObligationFailed {
                obligation: 3,
                reason: "unknown signer kid".into(),
            })?;
            let sig_bytes: [u8; 64] = entry.signature.as_slice().try_into().map_err(|_| {
                SchemaError::ObligationFailed {
                    obligation: 1,
                    reason: "invalid signature length".into(),
                }
            })?;
            let sig = Signature::from_bytes(&sig_bytes);
            let tbs = sig_structure_multisign(
                &self.protected_bytes,
                &entry.protected_bytes,
                external_aad,
                &self.payload,
            )?;
            vk.verify(&tbs, &sig)
                .map_err(|_| SchemaError::ObligationFailed {
                    obligation: 1,
                    reason: "signer verification failed".into(),
                })?;
            verified_kids.push(kid);
        }

        for req in required_signers {
            if !verified_kids.contains(req) {
                return Err(SchemaError::ObligationFailed {
                    obligation: 3,
                    reason: "missing required co-signer".into(),
                });
            }
        }
        Ok(verified_kids)
    }
}

fn validate_protected_header(header: &CoseProtectedHeader) -> Result<(), SchemaError> {
    if header.alg == CoseAlgorithm::None {
        return Err(SchemaError::ObligationFailed {
            obligation: 1,
            reason: "alg=none is forbidden".into(),
        });
    }
    for &crit_id in &header.crit {
        if !matches!(crit_id, 1..=4) {
            return Err(SchemaError::ObligationFailed {
                obligation: 1,
                reason: format!("unknown critical COSE header parameter {crit_id}"),
            });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Core & Fabric Canonical Security Envelope Payloads (Integer Keys 1..N)
//
// The `n(..)` indices below are the canonical key map every implementation of these envelopes shares. An index is never renumbered or reused; `tests/wire_encoding.rs` pins them.
// ---------------------------------------------------------------------------

/// Envelope #1: Attenuatable capability token (`wire-mesh-kernel` + Fabric).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CapabilityToken {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub token_id: [u8; 16],
    #[n(2)]
    pub issuer_id: HostId,
    #[n(3)]
    pub subject_id: HostId,
    #[n(4)]
    pub capabilities: Vec<String>,
    #[n(5)]
    pub issued_at_ms: u64,
    #[n(6)]
    pub not_before_ms: u64,
    #[n(7)]
    pub expires_at_ms: u64,
    #[n(8)]
    pub hop_count: u16,
    #[n(9)]
    pub max_hops: u16,
    #[n(10)]
    pub audience: String,
    #[n(11)]
    pub residency_allow: Vec<String>,
    #[n(12)]
    pub parent_token_digest: Option<Digest32>,
    #[n(13)]
    pub charging_chain: Vec<HostId>,
    #[n(14)]
    pub memoize_scope: Option<String>,
    #[cbor(n(15), with = "minicbor::bytes")]
    pub nonce: [u8; 16],
    #[cbor(n(16), with = "crate::extension_bag")]
    pub extra: BTreeMap<String, Vec<u8>>,
}

impl CapabilityToken {
    /// Deterministic BLAKE3 digest over canonical `minicbor` representation for parent linkage.
    pub fn canonical_digest(&self) -> Result<Digest32, SchemaError> {
        let bytes = minicbor::to_vec(self).map_err(|e| SchemaError::CborEncode(e.to_string()))?;
        Ok(Digest32(*blake3::hash(&bytes).as_bytes()))
    }
}

/// Envelope #2: Signed token/member revocation notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct RevocationEntry {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub token_id: [u8; 16],
    #[n(2)]
    pub revoked_by: HostId,
    #[n(3)]
    pub revoked_at_ms: u64,
    #[n(4)]
    pub epoch: u64,
    #[n(5)]
    pub reason: String,
}

/// Envelope #3: Signed peer gossip advertisement (`wire-mesh-kernel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PeerAdvert {
    #[n(1)]
    pub host_id: HostId,
    #[n(2)]
    pub epoch: u64,
    #[n(3)]
    pub underlays: Vec<String>,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub wg_vip: [u8; 16],
    #[n(5)]
    pub capabilities_digest: Digest32,
    #[n(6)]
    pub published_at_ms: u64,
    #[n(7)]
    pub ttl_ms: u64,
}

/// Envelope #4: Signed CAS handle / stream binding record (`wire-mesh-kernel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct HandleRecord {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub handle_id: [u8; 16],
    #[n(2)]
    pub target_kind: TargetKind,
    #[n(3)]
    pub cas_root: Digest32,
    #[n(4)]
    pub owner_host_id: HostId,
    #[n(5)]
    pub epoch: u64,
    #[n(6)]
    pub expires_at_ms: u64,
}

/// Cross-tenant / bilateral peering grant (`peering_hop = 0` forbids transitive forwarding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PeeringGrant {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub grant_id: [u8; 16],
    #[n(2)]
    pub peering_hop: u8,
    #[n(3)]
    pub issuer_fabric_id: FabricId,
    #[n(4)]
    pub peer_fabric_id: FabricId,
    #[n(5)]
    pub residency_allow: Vec<String>,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub bilateral_wg_vip: [u8; 16],
    #[n(7)]
    pub expires_at_ms: u64,
}

impl PeeringGrant {
    pub fn validate(&self, now_ms: u64) -> Result<(), SchemaError> {
        if self.peering_hop != 0 {
            return Err(SchemaError::ObligationFailed {
                obligation: 7,
                reason: format!("transitive peering forbidden: peering_hop={} != 0", self.peering_hop),
            });
        }
        if now_ms >= self.expires_at_ms {
            return Err(SchemaError::ObligationFailed {
                obligation: 2,
                reason: "PeeringGrant expired".into(),
            });
        }
        Ok(())
    }
}

/// Bilateral & TEE/proxy co-signed compute/network usage receipt (`COSE_Sign`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct UsageReceipt {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub receipt_id: [u8; 16],
    #[n(2)]
    pub provider_host_id: HostId,
    #[n(3)]
    pub consumer_host_id: HostId,
    #[n(4)]
    pub owner_entity_id: EntityId,
    #[n(5)]
    pub clock_source: ClockSourceKind,
    #[n(6)]
    pub window_start_boot: BootTime,
    #[n(7)]
    pub window_end_boot: BootTime,
    #[n(8)]
    pub wall_clock_ms: u64,
    #[n(9)]
    pub cpu_core_ms: u64,
    #[n(10)]
    pub mem_kib_ms: u64,
    #[n(11)]
    pub gpu_ms: u64,
    #[n(12)]
    pub storage_kib_ms: u64,
    #[n(13)]
    pub net_bytes: u64,
    #[n(14)]
    pub charging_chain: Vec<HostId>,
    #[n(15)]
    pub pmc_cycles: Option<u64>,
}

impl UsageReceipt {
    /// Enforce anti-self-dealing (`provider_host_id != consumer_host_id`) and monotonic window checks.
    pub fn validate_invariants(&self) -> Result<(), SchemaError> {
        if self.provider_host_id == self.consumer_host_id {
            return Err(SchemaError::AntiSelfDealingViolation);
        }
        if self.window_end_boot <= self.window_start_boot || self.wall_clock_ms == 0 {
            return Err(SchemaError::InvalidUsageWindow);
        }
        Ok(())
    }
}

/// Mutual-credit bilateral balance checkpoint with anti-hoarding credit/debit limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct BalanceCheckpoint {
    #[n(1)]
    pub checkpoint_epoch: u64,
    #[n(2)]
    pub creditor_host: HostId,
    #[n(3)]
    pub debtor_host: HostId,
    #[n(4)]
    pub net_balance_units: i64,
    #[n(5)]
    pub max_bilateral_credit: u64,
    #[n(6)]
    pub max_debit: u64,
    #[n(7)]
    pub k_factor: u32,
}

/// Proof-of-storage settlement receipt for hosted CAS replication byte-hours.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct StorageSettlementReceipt {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub settlement_id: [u8; 16],
    #[n(2)]
    pub storer_host_id: HostId,
    #[n(3)]
    pub owner_host_id: HostId,
    #[n(4)]
    pub byte_hours: u64,
    #[n(5)]
    pub pos_challenge_epoch: u64,
}

/// Canonical persisted `minicbor` log record for ledger / control-plane WAL append.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct LedgerLogRecord {
    #[n(1)]
    pub seq: u64,
    #[n(2)]
    pub recorded_at_boot: BootTime,
    #[n(3)]
    pub prev_record_digest: Digest32,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub signed_envelope_cbor: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Verifier Enforcing All 8 Remaining Security Verifier Obligations
// ---------------------------------------------------------------------------

/// Context supplied when verifying a `CapabilityToken` delegation chain against Obligations 1–8.
pub struct VerificationContext<'a> {
    pub now_ms: u64,
    pub max_clock_skew_ms: u64,
    pub expected_audience: &'a str,
    pub presenter_id: HostId,
    pub target_region: Option<&'a str>,
    pub trusted_keys: &'a BTreeMap<HostId, VerifyingKey>,
    pub revoked_token_ids: &'a BTreeSet<[u8; 16]>,
    pub external_aad: &'a [u8],
}

/// Stateful verifier tracking nonces (Obligation 8) and evaluating Obligations 1–8 across chains.
#[derive(Debug, Default)]
pub struct CapabilityVerifier {
    seen_nonces: BTreeSet<(HostId, [u8; 16])>,
}

impl CapabilityVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify an ordered chain `[root_envelope, ..., leaf_envelope]` enforcing all 8 obligations.
    pub fn verify_chain(
        &mut self,
        chain: &[&CoseSign1Envelope],
        ctx: &VerificationContext<'_>,
    ) -> Result<CapabilityToken, SchemaError> {
        if chain.is_empty() {
            return Err(SchemaError::ObligationFailed {
                obligation: 7,
                reason: "empty capability chain".into(),
            });
        }

        let mut decoded_tokens: Vec<CapabilityToken> = Vec::with_capacity(chain.len());

        for (idx, env) in chain.iter().enumerate() {
            // Decode untrusted payload first only to inspect claimed issuer/kid,
            // then immediately enforce Obligations 1 & 3 before trusting fields.
            let token: CapabilityToken = minicbor::decode(&env.payload)
                .map_err(|e| SchemaError::CborDecode(e.to_string()))?;

            // Obligation 3: Trusted key binding (`issuer_id` present in trust store & matches header `kid`).
            let vk = ctx
                .trusted_keys
                .get(&token.issuer_id)
                .ok_or_else(|| SchemaError::ObligationFailed {
                    obligation: 3,
                    reason: "untrusted issuer_id".into(),
                })?;

            // Obligation 1: Valid signature, no `alg=none`, no unknown critical header.
            let header = env.verify_ed25519(vk, ctx.external_aad)?;
            if let Some(kid) = header.kid {
                if kid != token.issuer_id {
                    return Err(SchemaError::ObligationFailed {
                        obligation: 3,
                        reason: "header kid does not match token issuer_id".into(),
                    });
                }
            }

            // Obligation 2: Temporal bounds (`not_before <= now + skew` and `now < expires_at`).
            if token.not_before_ms > ctx.now_ms.saturating_add(ctx.max_clock_skew_ms) {
                return Err(SchemaError::ObligationFailed {
                    obligation: 2,
                    reason: "token not yet valid".into(),
                });
            }
            if ctx.now_ms >= token.expires_at_ms {
                return Err(SchemaError::ObligationFailed {
                    obligation: 2,
                    reason: "token expired".into(),
                });
            }

            // Obligation 4: Revocation check on every link in the delegation chain.
            if ctx.revoked_token_ids.contains(&token.token_id) {
                return Err(SchemaError::ObligationFailed {
                    obligation: 4,
                    reason: "token revoked".into(),
                });
            }

            // Obligation 7: Hop bounds + continuity check.
            if token.hop_count > token.max_hops {
                return Err(SchemaError::ObligationFailed {
                    obligation: 7,
                    reason: format!("hop_count {} exceeds max_hops {}", token.hop_count, token.max_hops),
                });
            }

            if idx > 0 {
                let parent = &decoded_tokens[idx - 1];
                // Chain continuity: parent.subject == child.issuer, hop_count increments by 1, digest matches.
                if parent.subject_id != token.issuer_id {
                    return Err(SchemaError::ObligationFailed {
                        obligation: 7,
                        reason: "delegation signer mismatch between parent subject and child issuer".into(),
                    });
                }
                if token.hop_count != parent.hop_count.saturating_add(1) {
                    return Err(SchemaError::ObligationFailed {
                        obligation: 7,
                        reason: "non-monotonic delegation hop_count".into(),
                    });
                }
                let expected_parent_digest = parent.canonical_digest()?;
                if token.parent_token_digest != Some(expected_parent_digest) {
                    return Err(SchemaError::ObligationFailed {
                        obligation: 7,
                        reason: "parent_token_digest mismatch".into(),
                    });
                }

                // Obligation 5: Strict capability, expiry, residency, and charging_chain attenuation.
                for cap in &token.capabilities {
                    if !parent.capabilities.contains(cap) {
                        return Err(SchemaError::ObligationFailed {
                            obligation: 5,
                            reason: format!("privilege escalation attempted for capability '{cap}'"),
                        });
                    }
                }
                if token.expires_at_ms > parent.expires_at_ms {
                    return Err(SchemaError::ObligationFailed {
                        obligation: 5,
                        reason: "child token expiry exceeds parent expiry".into(),
                    });
                }
                if !parent.residency_allow.is_empty() {
                    if token.residency_allow.is_empty() {
                        return Err(SchemaError::ObligationFailed {
                            obligation: 5,
                            reason: "child dropped parent residency_allow restriction".into(),
                        });
                    }
                    for r in &token.residency_allow {
                        if !parent.residency_allow.contains(r) {
                            return Err(SchemaError::ObligationFailed {
                                obligation: 5,
                                reason: format!("residency escalation '{r}'"),
                            });
                        }
                    }
                }
                if !token.charging_chain.starts_with(&parent.charging_chain) {
                    return Err(SchemaError::ObligationFailed {
                        obligation: 5,
                        reason: "child charging_chain diverges from walked parent path".into(),
                    });
                }
            } else if token.parent_token_digest.is_some() || token.hop_count != 0 {
                return Err(SchemaError::ObligationFailed {
                    obligation: 7,
                    reason: "root token must have hop_count=0 and parent_token_digest=None".into(),
                });
            }

            decoded_tokens.push(token);
        }

        let leaf = decoded_tokens.pop().expect("non-empty chain");

        // Obligation 6: Audience, presenter binding, & residency constraint on the leaf token.
        if leaf.subject_id != ctx.presenter_id {
            return Err(SchemaError::ObligationFailed {
                obligation: 6,
                reason: "presenter_id does not match leaf subject_id".into(),
            });
        }
        if leaf.audience != ctx.expected_audience {
            return Err(SchemaError::ObligationFailed {
                obligation: 6,
                reason: format!("audience mismatch: got '{}', expected '{}'", leaf.audience, ctx.expected_audience),
            });
        }
        if let Some(region) = ctx.target_region {
            if !leaf.residency_allow.is_empty() && !leaf.residency_allow.iter().any(|r| r == region)
            {
                return Err(SchemaError::ObligationFailed {
                    obligation: 6,
                    reason: format!("region '{region}' disallowed by residency_allow"),
                });
            }
        }

        // Obligation 8: Single-use / replay prevention on leaf `(issuer_id, nonce)`.
        if !self.seen_nonces.insert((leaf.issuer_id, leaf.nonce)) {
            return Err(SchemaError::ObligationFailed {
                obligation: 8,
                reason: "replayed capability nonce".into(),
            });
        }

        Ok(leaf)
    }
}
