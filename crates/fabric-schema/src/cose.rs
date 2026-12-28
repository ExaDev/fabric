//! Algorithm-agile integer-keyed `minicbor` `COSE_Sign1` and `COSE_Sign` envelopes
//! (RFC 9052) plus all 8 security verifier obligations and mutual-credit receipts.

use crate::SchemaError;
use crate::clock::BootTime;
use crate::identity::{FabricId, HostId, PrincipalId};
use crate::lease::{Digest32, TargetKind};
use crate::runtime::RuntimeId;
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

        let mut envelope = Self {
            protected_bytes,
            unprotected: BTreeMap::new(),
            payload,
            signatures: Vec::with_capacity(signers.len()),
        };
        for signer in signers {
            envelope.add_ed25519_signature(*signer, external_aad)?;
        }
        Ok(envelope)
    }

    /// Add the signature of one more signer over the same payload. The signatures that are there stay valid, because none covers another.
    pub fn add_ed25519_signature(
        &mut self,
        (kid, signing_key): (HostId, &SigningKey),
        external_aad: &[u8],
    ) -> Result<(), SchemaError> {
        let header = CoseProtectedHeader {
            alg: CoseAlgorithm::EdDsa,
            kid: Some(kid),
            content_type: None,
            crit: Vec::new(),
        };
        let protected_bytes =
            minicbor::to_vec(&header).map_err(|e| SchemaError::CborEncode(e.to_string()))?;
        let to_be_signed = sig_structure_multisign(
            &self.protected_bytes,
            &protected_bytes,
            external_aad,
            &self.payload,
        )?;
        let signature = signing_key.sign(&to_be_signed).to_bytes().to_vec();
        self.signatures.push(CoseSignatureEntry {
            protected_bytes,
            unprotected: BTreeMap::new(),
            signature,
        });
        Ok(())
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

/// External AAD that both signatures of a `PeeringGrant` cover.
pub const PEERING_GRANT_AAD: &[u8] = b"fabric/control/peering-grant/v1";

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
    /// The grant in `envelope`, once a signer of each of its two fabrics has been shown to have signed it and [`Self::validate`] accepts it at `now_ms`.
    ///
    /// The caller has established that each signer speaks for its fabric.
    pub fn verify(
        envelope: &CoseSignEnvelope,
        issuer_signer: (HostId, VerifyingKey),
        peer_signer: (HostId, VerifyingKey),
        now_ms: u64,
    ) -> Result<Self, SchemaError> {
        let refused = |reason: &str| SchemaError::ObligationFailed { obligation: 7, reason: reason.into() };
        if issuer_signer.0 == peer_signer.0 {
            return Err(refused("one signer cannot speak for both sides of a PeeringGrant"));
        }
        let keys = BTreeMap::from([issuer_signer, peer_signer]);
        envelope.verify_ed25519_all(&keys, &[issuer_signer.0, peer_signer.0], PEERING_GRANT_AAD)?;
        let grant: Self = minicbor::decode(&envelope.payload)
            .map_err(|e| SchemaError::CborDecode(e.to_string()))?;
        if grant.issuer_fabric_id == grant.peer_fabric_id {
            return Err(refused("a PeeringGrant names one fabric as both sides"));
        }
        grant.validate(now_ms)?;
        Ok(grant)
    }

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

/// External AAD every `UsageReceipt` signature covers.
pub const USAGE_RECEIPT_AAD: &[u8] = b"fabric/ledger/usage-receipt/v1";

/// Content type of a `COSE_Sign` envelope whose payload is a `UsageReceipt`.
pub const USAGE_RECEIPT_CONTENT_TYPE: &str = "application/fabric-usage-receipt+cbor";

/// Performance weight of a resource tier, in thousandths (`1000` is `1.0x`), so signed receipts carry no floating point value.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct TierPerfWeight(pub u32);

impl TierPerfWeight {
    /// `1.0x`.
    pub const ONE: Self = Self(1_000);
    /// Recorded without contributing any unit, for evidence such as performance-counter readings.
    pub const ZERO: Self = Self(0);

    /// `raw_quantity x weight`, rounded down; fails when the product exceeds `u64`.
    pub fn effective_unit(self, raw_quantity: u64) -> Result<u64, SchemaError> {
        u64::try_from(u128::from(raw_quantity) * u128::from(self.0) / u128::from(Self::ONE.0))
            .map_err(|_| SchemaError::InvalidUsageResource("effective_unit overflow".into()))
    }
}

/// One metered dimension of a `UsageReceipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct ResourceUsage {
    /// Open Section 6.1 dimension (`core.*` or `ext.<org>/*`).
    #[n(1)]
    pub dimension_id: String,
    #[n(2)]
    pub raw_quantity: u64,
    #[n(3)]
    pub tier_perf_weight: TierPerfWeight,
    #[n(4)]
    pub effective_unit: u64,
}

impl ResourceUsage {
    /// Processor time in core-milliseconds, bounded by the wall clock and the allocated slot cap.
    pub const CPU_CORE_MS: &'static str = "core.compute/cpu_core_ms";
    /// Hardware-attested active cycles, bounded by the physical frequency ceiling. Evidence only, so its weight is `TierPerfWeight::ZERO`.
    pub const PMC_CYCLES: &'static str = "core.compute/pmc_cycles";

    /// Weigh `raw_quantity` of `dimension_id`.
    pub fn weighted(
        dimension_id: impl Into<String>,
        raw_quantity: u64,
        tier_perf_weight: TierPerfWeight,
    ) -> Result<Self, SchemaError> {
        Ok(Self {
            dimension_id: dimension_id.into(),
            raw_quantity,
            tier_perf_weight,
            effective_unit: tier_perf_weight.effective_unit(raw_quantity)?,
        })
    }
}

/// Co-signed usage of one workload on one provider over one metering window, exchanged as a `COSE_Sign` envelope.
///
/// Receipts form a hash chain per `(provider_host_id, workload_id)`, so concurrent workloads never serialise on one writer. The consumer side is the envelope's other signer: the consumer host, its `ledger.meter` proxy, or the attested guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct UsageReceipt {
    #[n(1)]
    pub provider_host_id: HostId,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub workload_id: [u8; 16],
    /// Position in the chain, starting at `FIRST_SEQ`.
    #[n(3)]
    pub receipt_seq: u64,
    /// `chain_hash` of the receipt before this one, or `CHAIN_START` for the first.
    #[n(4)]
    pub prev_receipt_hash: Digest32,
    /// Window bounds on the provider's suspend-aware clock.
    #[n(5)]
    pub window_start_boot: BootTime,
    #[n(6)]
    pub window_end_boot: BootTime,
    #[n(7)]
    pub runtime_id: RuntimeId,
    /// `ArtifactRoot::root_hash` of the artefact that ran.
    #[n(8)]
    pub artifact_root: Digest32,
    /// `oci.manifest.digest`, absent for an artefact that is not an OCI image.
    #[n(9)]
    pub oci_manifest_digest: Option<String>,
    /// `fabric.kernel.digest`, absent for a runtime that boots no kernel.
    #[n(10)]
    pub fabric_kernel_digest: Option<Digest32>,
    /// Owner of the provider host, absent when the provider does not know it.
    #[n(11)]
    pub provider_owner_principal: Option<PrincipalId>,
    /// Principals charged for the usage, root owner first; empty when the root owner is not known.
    #[n(12)]
    pub consumer_charging_chain: Vec<PrincipalId>,
    #[n(13)]
    pub pool_scope: Option<String>,
    #[cbor(n(14), with = "minicbor::bytes")]
    pub trace_id: Option<[u8; 16]>,
    /// Non-zero dimensions in strictly ascending `dimension_id` order.
    #[n(15)]
    pub resource_vector: Vec<ResourceUsage>,
}

impl UsageReceipt {
    pub const FIRST_SEQ: u64 = 1;
    pub const CHAIN_START: Digest32 = Digest32([0; 32]);

    /// Digest that the next receipt of the same chain carries as `prev_receipt_hash`.
    pub fn chain_hash(&self) -> Result<Digest32, SchemaError> {
        let bytes = minicbor::to_vec(self).map_err(|e| SchemaError::CborEncode(e.to_string()))?;
        Ok(Digest32(*blake3::hash(&bytes).as_bytes()))
    }

    /// Length of the metering window in milliseconds.
    pub fn window_ms(&self) -> u64 {
        self.window_end_boot.saturating_sub_ms(self.window_start_boot)
    }

    /// Root owner charged for the usage, when known.
    pub fn consumer_root_owner_principal(&self) -> Option<&PrincipalId> {
        self.consumer_charging_chain.first()
    }

    /// Metered quantity of `dimension_id`, or zero for a dimension the sparse vector leaves out.
    pub fn raw_quantity(&self, dimension_id: &str) -> u64 {
        self.resource_vector
            .iter()
            .find(|usage| usage.dimension_id == dimension_id)
            .map_or(0, |usage| usage.raw_quantity)
    }

    /// Check the properties a receipt has on its own: a non-empty window, a well-formed chain position, and a canonical resource vector whose effective units follow from their weights.
    ///
    /// Same-owner usage is valid: it is recorded for showback and `mintable_units` grants it no credit. Linkage to the previous receipt needs that receipt, so the ledger checks it.
    pub fn validate_invariants(&self) -> Result<(), SchemaError> {
        if self.window_end_boot <= self.window_start_boot {
            return Err(SchemaError::InvalidUsageWindow);
        }
        let is_first = self.receipt_seq == Self::FIRST_SEQ;
        if self.receipt_seq < Self::FIRST_SEQ
            || is_first != (self.prev_receipt_hash == Self::CHAIN_START)
        {
            return Err(SchemaError::InvalidReceiptChain { seq: self.receipt_seq });
        }
        if !self.resource_vector.is_sorted_by(|a, b| a.dimension_id < b.dimension_id) {
            return Err(SchemaError::InvalidUsageResource(
                "dimensions repeated or out of order".into(),
            ));
        }
        for usage in &self.resource_vector {
            if usage.raw_quantity == 0 {
                return Err(SchemaError::InvalidUsageResource(format!(
                    "dimension '{}' is zero in a sparse vector",
                    usage.dimension_id
                )));
            }
            if usage.effective_unit != usage.tier_perf_weight.effective_unit(usage.raw_quantity)? {
                return Err(SchemaError::InvalidUsageResource(format!(
                    "effective_unit of '{}' does not follow from its weight",
                    usage.dimension_id
                )));
            }
        }
        Ok(())
    }

    /// Total effective units metered, whoever owns the two sides.
    pub fn total_units(&self) -> Result<u64, SchemaError> {
        self.resource_vector
            .iter()
            .try_fold(0_u64, |sum, usage| sum.checked_add(usage.effective_unit))
            .ok_or_else(|| SchemaError::InvalidUsageResource("total units overflow".into()))
    }

    /// Units the provider earns as mutual credit, given the owners the caller has established for each side.
    ///
    /// Credit is minted only between two known, different owners ([`mints_credit`]): the same owner on both sides, or an unknown owner on either, earns zero.
    pub fn mintable_units(
        &self,
        provider_owner: Option<&PrincipalId>,
        consumer_root_owner: Option<&PrincipalId>,
    ) -> Result<u64, SchemaError> {
        if mints_credit(provider_owner, consumer_root_owner) {
            self.total_units()
        } else {
            Ok(0)
        }
    }
}

/// The anti-wash-trading rule every mutual-credit accrual follows: credit is minted only between two known, different owners.
///
/// The same owner on both sides is admitted for showback and earns zero, and an owner that is unknown on either side earns zero (fail closed), because credit between parties that may be one owner could be wash-traded.
pub fn mints_credit(provider_owner: Option<&PrincipalId>, consumer_owner: Option<&PrincipalId>) -> bool {
    matches!((provider_owner, consumer_owner), (Some(provider), Some(consumer)) if provider != consumer)
}

/// Domain separation of `BalanceCheckpoint` signatures (the `COSE_Sign` external AAD).
pub const BALANCE_CHECKPOINT_AAD: &[u8] = b"fabric/ledger/balance-checkpoint/v1";

/// Content type of a signed `BalanceCheckpoint` payload.
pub const BALANCE_CHECKPOINT_CONTENT_TYPE: &str = "application/fabric-balance-checkpoint+cbor";

/// The newest receipt of one chain that a [`BalanceCheckpoint`] covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CoveredChain {
    #[n(1)]
    pub provider_host_id: HostId,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub workload_id: [u8; 16],
    #[n(3)]
    pub receipt_seq: u64,
    /// [`UsageReceipt::chain_hash`] of that receipt.
    #[n(4)]
    pub receipt_hash: Digest32,
}

/// The newest storage settlement of one storer that a [`BalanceCheckpoint`] covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CoveredSettlement {
    #[n(1)]
    pub storer_host_id: HostId,
    #[n(2)]
    pub pos_challenge_epoch: u64,
}

/// What two hosts owe each other after the receipts and settlements that it covers, exchanged as a `COSE_Sign` envelope that both hosts or a quorum sign.
///
/// Once a ledger has committed it, the balance follows from it and from later records alone, so what it covers can be reclaimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct BalanceCheckpoint {
    /// Position in the chain of checkpoints of the two hosts, starting at `FIRST_EPOCH`.
    #[n(1)]
    pub checkpoint_epoch: u64,
    #[n(2)]
    pub creditor_host: HostId,
    #[n(3)]
    pub debtor_host: HostId,
    /// What the debtor owes, never negative.
    #[n(4)]
    pub net_balance_units: i64,
    #[n(5)]
    pub max_bilateral_credit: u64,
    #[n(6)]
    pub max_debit: u64,
    #[n(7)]
    pub k_factor: u32,
    /// [`Self::chain_hash`] of the checkpoint before this one, or `CHAIN_START` for the first.
    #[n(8)]
    pub prev_checkpoint_hash: Digest32,
    /// Every chain between the two hosts, in strictly ascending order of provider and workload.
    #[n(9)]
    pub covered_chains: Vec<CoveredChain>,
    /// By each of the two hosts that stored for the other, in strictly ascending order.
    #[n(10)]
    pub covered_settlements: Vec<CoveredSettlement>,
}

impl BalanceCheckpoint {
    pub const FIRST_EPOCH: u64 = 1;
    pub const CHAIN_START: Digest32 = Digest32([0; 32]);

    /// Digest that the next checkpoint of the same two hosts carries as `prev_checkpoint_hash`.
    pub fn chain_hash(&self) -> Result<Digest32, SchemaError> {
        let bytes = minicbor::to_vec(self).map_err(|e| SchemaError::CborEncode(e.to_string()))?;
        Ok(Digest32(*blake3::hash(&bytes).as_bytes()))
    }
}

/// One lender's share of a borrow-drain plan.
///
/// Wire form: a CBOR map with integer keys; new fields take the next unused key, so a reader that predates one skips it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct BorrowAllocation {
    #[n(1)]
    pub lender_host_id: HostId,
    #[n(2)]
    pub borrow_units: i64,
}

/// The lenders a host that is draining can borrow from, within the bilateral and aggregate-debit caps.
///
/// Every allocation names a lender whose lending would mint credit under [`mints_credit`], and the allocations sum to `total_borrowed`. Wire form: a CBOR map with integer keys, additive as for [`BorrowAllocation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct BorrowDrainPlan {
    #[n(1)]
    pub draining_host: HostId,
    #[n(2)]
    pub total_borrowed: i64,
    #[n(3)]
    pub allocations: Vec<BorrowAllocation>,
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

impl StorageSettlementReceipt {
    /// Units the storer earns as mutual credit, given the owners the caller has established for the storer and for the host whose data it holds.
    ///
    /// The receipt names hosts, not owners, so the caller supplies the owners it has on record. The rule is [`mints_credit`], the same as for a `UsageReceipt`.
    pub fn mintable_units(
        &self,
        storer_owner: Option<&PrincipalId>,
        data_owner: Option<&PrincipalId>,
    ) -> u64 {
        if mints_credit(storer_owner, data_owner) {
            self.byte_hours
        } else {
            0
        }
    }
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

                // Obligation 5: a child allows no more than its parent in any field. A child that starts earlier does not, because every token of the chain has to be valid now.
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
                if token.max_hops > parent.max_hops {
                    return Err(SchemaError::ObligationFailed {
                        obligation: 5,
                        reason: format!("child max_hops {} exceeds parent max_hops {}", token.max_hops, parent.max_hops),
                    });
                }
                if token.audience != parent.audience {
                    return Err(SchemaError::ObligationFailed {
                        obligation: 5,
                        reason: format!("child audience '{}' is not that of its parent, '{}'", token.audience, parent.audience),
                    });
                }
                if token.memoize_scope.is_some() && token.memoize_scope != parent.memoize_scope {
                    return Err(SchemaError::ObligationFailed {
                        obligation: 5,
                        reason: "child memoize_scope is not that of its parent".into(),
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
