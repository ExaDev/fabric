#![forbid(unsafe_code)]
//! Tier A single-source compiled schema, monotonic `CLOCK_BOOTTIME` leases,
//! self-certifying IPv6 ULA/VIP identity, RFC 9052 `minicbor` `COSE` security
//! envelopes, and 1:1 OpenTelemetry metric/trace descriptors for Fabric.

extern crate self as fabric_schema;

pub mod arm64_state;
pub mod clock;
pub mod cose;
pub mod cpu_abi;
pub mod exec;
pub mod extension_bag;
pub mod gpu;
pub mod guest_rpc;
pub mod identity;
pub mod lease;
pub mod otel;
pub mod ownership;
pub mod resources;
pub mod route;
pub mod runtime;
pub mod shadow_timing;
pub mod tree;

pub use fabric_schema_macros::FabricMetricRecord;

use thiserror::Error;

/// Canonical schema validation, serialization, and security verification errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SchemaError {
    #[error("timestamp arithmetic overflow")]
    TimestampOverflow,
    #[error("the clock source of this process is already fixed")]
    ClockSourceFixed,
    #[error("sequence arithmetic overflow")]
    SequenceOverflow,
    #[error("input too large for length-prefixed hashing")]
    InputTooLarge,
    #[error("invalid lease TTL {requested_ms} ms (allowed 1..={max_ms} ms)")]
    InvalidLeaseTtl { requested_ms: u64, max_ms: u64 },
    #[error("shadow_live timing breaks the rule {rule}")]
    ShadowTiming { rule: &'static str },
    #[error("invalid hex length: expected {expected} chars, got {actual}")]
    InvalidHexLength { expected: usize, actual: usize },
    #[error("invalid hex character '{0}'")]
    InvalidHexCharacter(char),
    #[error("invalid open runtime identifier '{0}' (must start with 'core.' or 'ext.<org>/')")]
    InvalidRuntimeId(String),
    #[error("duplicate stack DAG node '{0}'")]
    DuplicateStackNode(String),
    #[error("unknown stack DAG node '{0}'")]
    UnknownStackNode(String),
    #[error("cycle detected in StackRelease DAG at node '{node}'")]
    StackCycleDetected { node: String },
    #[error("invalid owner principal '{0}' (one or more segments of a-z, 0-9, '.', '_', '-', '@', ':' joined by '/')")]
    InvalidPrincipal(String),
    #[error("invalid machine group: {0:?}")]
    InvalidPool(String),
    #[error("invalid machine ownership: {0}")]
    InvalidOwnership(String),
    #[error("invalid usage accounting window")]
    InvalidUsageWindow,
    #[error("usage receipt {seq} has a previous hash that does not fit its chain position")]
    InvalidReceiptChain { seq: u64 },
    #[error("invalid usage resource vector: {0}")]
    InvalidUsageResource(String),
    #[error("invalid process attributes: {0}")]
    InvalidProcessAttributes(String),
    #[error("a listener is described with port 0 instead of the port it was given")]
    UnresolvedListenerPort,
    #[error("invalid W3C traceparent header")]
    InvalidTraceparent,
    #[error("CBOR encode failure: {0}")]
    CborEncode(String),
    #[error("CBOR decode failure: {0}")]
    CborDecode(String),
    #[error("verifier obligation #{obligation} failed: {reason}")]
    ObligationFailed { obligation: u8, reason: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{BootTime, LeaseTimingPolicy};
    use crate::cose::{
        CapabilityToken, CapabilityVerifier, CoseAlgorithm, CoseProtectedHeader, CoseSign1Envelope,
        CoseSignEnvelope, PeeringGrant, ResourceUsage, TierPerfWeight, UsageReceipt,
        VerificationContext,
    };
    use crate::identity::{
        EndpointRecord, EndpointState, FabricId, FaultDomainTuple, HostId, MemberId,
        PrincipalId, derive_entity_id, derive_nat64_cgnat_v4, derive_underlay_ula, derive_wg_vip,
        ipv4_to_nat64_v6,
    };
    use crate::lease::{
        Digest32, FencingToken, LeaseRecord, RootRefRecord, SecretHandlingPolicy, StackEdgeSpec,
        StackNodeSpec, StackReleaseSpec, TargetKind, VolumeRollbackPolicy,
    };
    use crate::otel::W3cTraceContext;
    use crate::resources::{
        DeadbandFilter, HostComputeMetrics, all_core_metric_descriptors,
    };
    use crate::runtime::{
        ArtifactRoot, AttestationProfile, BootPayloadSpec, LivenessAndIdleSource, MediaType,
        RuntimeCapabilities, RuntimeId, StatePresenterKind,
    };
    use ed25519_dalek::SigningKey;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::Ipv6Addr;

    fn sample_signing_key(seed: u8) -> (HostId, SigningKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        (HostId(pk_bytes), sk)
    }

    #[test]
    fn clock_boottime_and_lease_policy_enforced() {
        let now = BootTime::now();
        let later = BootTime::now();
        assert!(later >= now);

        let policy = LeaseTimingPolicy::default();
        let deadline = policy.client_deadline(BootTime::from_millis(1_000), 10_000).unwrap();
        assert_eq!(deadline.as_millis(), 11_000);
        assert!(policy.client_deadline(BootTime::from_millis(1_000), 0).is_err());
        assert!(policy.client_deadline(BootTime::from_millis(1_000), policy.t_max_ms + 1).is_err());

        let amnesia = policy.amnesia_until(BootTime::from_millis(1_000)).unwrap();
        assert_eq!(amnesia.as_millis(), 1_000 + policy.t_max_ms + policy.epsilon_ms);
    }

    #[test]
    fn deterministic_ula_entity_and_nat64_derivation() {
        let fabric_id = FabricId([0x12, 0x34, 0x56, 0x78, 0x9a]);
        let host_id = HostId([0xaa; 32]);
        let ula1 = derive_underlay_ula(fabric_id, &host_id, "eth0");
        let ula2 = derive_underlay_ula(fabric_id, &host_id, "wlan0");
        assert_ne!(ula1, ula2);
        assert_eq!(ula1.octets()[0], 0xfd);
        assert_eq!(&ula1.octets()[1..6], &fabric_id.0);

        let ent_a = derive_entity_id(b"hw_pk_1", b"sess_1").unwrap();
        let ent_b = derive_entity_id(b"hw_pk_1", b"sess_2").unwrap();
        assert_ne!(ent_a, ent_b);
        let vip_a = derive_wg_vip(fabric_id, &ent_a);
        assert_eq!(&vip_a.octets()[0..6], &[0xfd, 0x12, 0x34, 0x56, 0x78, 0x9a]);

        let cgnat_v4 = derive_nat64_cgnat_v4(vip_a);
        assert_eq!(cgnat_v4.octets()[0], 100);
        assert!((64..=127).contains(&cgnat_v4.octets()[1]));
        let nat64 = ipv4_to_nat64_v6(cgnat_v4);
        assert_eq!(nat64.segments()[0], 0x0064);
        assert_eq!(nat64.segments()[1], 0xff9b);

        let ep = EndpointRecord {
            wg_vip: vip_a.octets(),
            host_id,
            member_id: MemberId([0x01; 32]),
            state: EndpointState::Active,
            epoch: 3,
            weight: 100,
            fault_domain: FaultDomainTuple {
                site: "lon-1".into(),
                host: "node-a".into(),
                rack_or_switch: Some("tor-01".into()),
                shared_domain_id: None,
                asn: Some(65001),
            },
        };
        let encoded = minicbor::to_vec(&ep).unwrap();
        let decoded: EndpointRecord = minicbor::decode(&encoded).unwrap();
        assert_eq!(ep, decoded);
        assert_eq!(Ipv6Addr::from(decoded.wg_vip), vip_a);
    }

    #[test]
    fn compiled_schema_descriptors_and_deadband_work() {
        let descs = all_core_metric_descriptors();
        assert!(descs.len() >= 14);
        assert_eq!(HostComputeMetrics::otel_descriptors().len(), 2);
        let filter = DeadbandFilter::new(0.05);
        assert!(!filter.should_publish(0.50, 0.52));
        assert!(filter.should_publish(0.50, 0.56));
    }

    #[test]
    fn open_runtime_id_and_stack_dag_validation() {
        assert!(RuntimeId::new("core.kvm").is_ok());
        assert!(RuntimeId::new("ext.acme/pytorch").is_ok());
        assert!(RuntimeId::new("docker").is_err());

        let mut extra = BTreeMap::new();
        extra.insert("vault_secret_ref/db_pass".into(), b"secret://prod/db".to_vec());

        let db_node = StackNodeSpec {
            node_id: "db".into(),
            runtime_id: RuntimeId::new("core.kvm").unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: [1u8; 32],
                media_type: MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
                size_bytes: 1024,
                manifest_cbor: vec![1, 2, 3],
                boot_payload: Some(BootPayloadSpec {
                    payload_kind: "unikraft".into(),
                    kernel_digest: [2u8; 32],
                    initrd_digest: None,
                    cmdline: vec!["console=ttyS0".into()],
                    extra: BTreeMap::new(),
                }),
                extra: BTreeMap::new(),
            },
            replicas: 1,
            volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
            secret_policy: SecretHandlingPolicy::ForkStrip,
            extra,
        };
        let mut api_node = db_node.clone();
        api_node.node_id = "api".into();
        api_node.runtime_id = RuntimeId::new("ext.acme/pytorch").unwrap();

        let stack = StackReleaseSpec {
            stack_id: "chat-stack".into(),
            release_epoch: 1,
            membership_epoch: 4,
            nodes: vec![api_node.clone(), db_node.clone()],
            edges: vec![StackEdgeSpec {
                from_node: "db".into(),
                to_node: "api".into(),
                ready_condition: "healthy".into(),
            }],
        };

        assert_eq!(stack.validate_acyclic().unwrap(), vec!["db", "api"]);
        let stripped = stack.cloned_with_fork_strip();
        assert!(!stripped.nodes[0].extra.contains_key("vault_secret_ref/db_pass"));

        let owner = stack.hrw_owner(&[HostId([1; 32]), HostId([2; 32]), HostId([3; 32])]);
        assert!(owner.is_some());

        let cyclic = StackReleaseSpec {
            edges: vec![
                StackEdgeSpec {
                    from_node: "db".into(),
                    to_node: "api".into(),
                    ready_condition: "healthy".into(),
                },
                StackEdgeSpec {
                    from_node: "api".into(),
                    to_node: "db".into(),
                    ready_condition: "healthy".into(),
                },
            ],
            ..stack
        };
        assert!(matches!(
            cyclic.validate_acyclic(),
            Err(SchemaError::StackCycleDetected { .. })
        ));
    }

    #[test]
    fn root_ref_gc_epoch_and_fencing_ordering() {
        let f1 = FencingToken::new(1, 5);
        let f2 = FencingToken::new(2, 1);
        assert!(f2 > f1);
        assert!(f1.next_seq().unwrap() > f1);

        let lease = LeaseRecord {
            lease_id: [7u8; 16],
            target_kind: TargetKind::Volume,
            owner_host_id: HostId([9u8; 32]),
            membership_epoch: 2,
            lease_ttl_ms: 5_000,
            fencing_token: f1,
            issued_at_boot: BootTime::from_millis(100),
            deadline_boot: BootTime::from_millis(5_100),
            local_epoch_e_expiry_ms: 5_100,
            extra: BTreeMap::new(),
        };
        assert!(lease.validate(&LeaseTimingPolicy::default()).is_ok());
        assert!(lease.is_active_at(BootTime::from_millis(5_099)));
        assert!(!lease.is_active_at(BootTime::from_millis(5_100)));
        let lease_cbor = minicbor::to_vec(&lease).unwrap();
        assert_eq!(lease_cbor[0] >> 5, 5, "LeaseRecord must encode as CBOR map");

        let root_ref = RootRefRecord {
            root_id: [3u8; 16],
            cas_root: Digest32([4u8; 32]),
            gc_epoch: 10,
            g_commit: 9,
            g_cleared: 8,
            write_epoch: 11,
            folded_roots: vec![Digest32([5u8; 32])],
            storage_roll_epoch: 1,
            active_rolled_c1_signed: true,
            barrier_cleared: true,
            amnesia_until_boot: BootTime::from_millis(1_000),
        };
        assert!(!root_ref.can_reclaim_unreferenced_chunks(BootTime::from_millis(999)));
        assert!(root_ref.can_reclaim_unreferenced_chunks(BootTime::from_millis(1_000)));
    }

    #[test]
    fn cose_sign1_all_8_verifier_obligations_enforced() {
        let (root_id, root_sk) = sample_signing_key(1);
        let (mid_id, mid_sk) = sample_signing_key(2);
        let (leaf_id, _) = sample_signing_key(3);

        let mut trusted = BTreeMap::new();
        trusted.insert(root_id, root_sk.verifying_key());
        trusted.insert(mid_id, mid_sk.verifying_key());

        let root_tok = CapabilityToken {
            token_id: [10u8; 16],
            issuer_id: root_id,
            subject_id: mid_id,
            capabilities: vec!["cas.read".into(), "cas.write".into()],
            issued_at_ms: 1_000,
            not_before_ms: 1_000,
            expires_at_ms: 10_000,
            hop_count: 0,
            max_hops: 2,
            audience: "fabric/lease-fs".into(),
            residency_allow: vec!["eu-west".into(), "us-east".into()],
            parent_token_digest: None,
            charging_chain: vec![root_id],
            memoize_scope: Some("hermetic".into()),
            nonce: [11u8; 16],
            extra: BTreeMap::new(),
        };
        let root_tok_cbor = minicbor::to_vec(&root_tok).unwrap();
        assert_eq!(root_tok_cbor[0] >> 5, 5, "CapabilityToken must encode as CBOR map");
        let root_env = CoseSign1Envelope::sign_ed25519(
            &root_sk,
            root_id,
            Some("application/fabric-cap+cbor"),
            root_tok_cbor,
            b"aad",
        )
        .unwrap();
        let root_env_cbor = minicbor::to_vec(&root_env).unwrap();
        assert_eq!(root_env_cbor[0], 0x84, "COSE_Sign1 must encode as 4-element CBOR array (0x84)");

        let child_tok = CapabilityToken {
            token_id: [12u8; 16],
            issuer_id: mid_id,
            subject_id: leaf_id,
            capabilities: vec!["cas.read".into()],
            issued_at_ms: 1_200,
            not_before_ms: 1_200,
            expires_at_ms: 8_000,
            hop_count: 1,
            max_hops: 2,
            audience: "fabric/lease-fs".into(),
            residency_allow: vec!["eu-west".into()],
            parent_token_digest: Some(root_tok.canonical_digest().unwrap()),
            charging_chain: vec![root_id, mid_id],
            memoize_scope: Some("hermetic".into()),
            nonce: [13u8; 16],
            extra: BTreeMap::new(),
        };
        let child_env = CoseSign1Envelope::sign_ed25519(
            &mid_sk,
            mid_id,
            Some("application/fabric-cap+cbor"),
            minicbor::to_vec(&child_tok).unwrap(),
            b"aad",
        )
        .unwrap();

        let revoked = BTreeSet::new();
        let ctx = VerificationContext {
            now_ms: 2_000,
            max_clock_skew_ms: 500,
            expected_audience: "fabric/lease-fs",
            presenter_id: leaf_id,
            target_region: Some("eu-west"),
            trusted_keys: &trusted,
            revoked_token_ids: &revoked,
            external_aad: b"aad",
        };

        let mut verifier = CapabilityVerifier::new();
        let verified = verifier.verify_chain(&[&root_env, &child_env], &ctx).unwrap();
        assert_eq!(verified.subject_id, leaf_id);

        // Obligation 8: Replay fails.
        assert!(matches!(
            verifier.verify_chain(&[&root_env, &child_env], &ctx),
            Err(SchemaError::ObligationFailed { obligation: 8, .. })
        ));

        // Obligation 5: Escalated capability rejected.
        let mut escalated = child_tok.clone();
        escalated.capabilities.push("admin.shred".into());
        escalated.nonce = [14u8; 16];
        let esc_env = CoseSign1Envelope::sign_ed25519(
            &mid_sk,
            mid_id,
            None,
            minicbor::to_vec(&escalated).unwrap(),
            b"aad",
        )
        .unwrap();
        assert!(matches!(
            verifier.verify_chain(&[&root_env, &esc_env], &ctx),
            Err(SchemaError::ObligationFailed { obligation: 5, .. })
        ));

        // Obligation 4: Revoked parent rejected.
        let mut revoked2 = BTreeSet::new();
        revoked2.insert(root_tok.token_id);
        let ctx_rev = VerificationContext {
            revoked_token_ids: &revoked2,
            ..ctx
        };
        let mut verifier2 = CapabilityVerifier::new();
        assert!(matches!(
            verifier2.verify_chain(&[&root_env, &child_env], &ctx_rev),
            Err(SchemaError::ObligationFailed { obligation: 4, .. })
        ));

        // Obligation 1: alg=None rejected.
        let alg_none_header = minicbor::to_vec(CoseProtectedHeader {
            alg: CoseAlgorithm::None,
            kid: Some(mid_id),
            content_type: None,
            crit: vec![],
        })
        .unwrap();
        let bad_env = CoseSign1Envelope {
            protected_bytes: alg_none_header,
            unprotected: BTreeMap::new(),
            payload: minicbor::to_vec(&child_tok).unwrap(),
            signature: vec![0u8; 64],
        };
        let mut verifier3 = CapabilityVerifier::new();
        assert!(matches!(
            verifier3.verify_chain(&[&root_env, &bad_env], &ctx),
            Err(SchemaError::ObligationFailed { obligation: 1, .. })
        ));
    }

    /// A token of `parent` for its subject, and one that the subject passes on after `change`, verified as a chain.
    fn delegate(
        parent: impl FnOnce(&mut CapabilityToken),
        change: impl FnOnce(&mut CapabilityToken),
    ) -> Result<CapabilityToken, SchemaError> {
        let [(root_id, root_sk), (mid_id, mid_sk), (leaf_id, _)] = [1, 2, 3].map(sample_signing_key);
        let mut root = CapabilityToken {
            token_id: [10; 16],
            issuer_id: root_id,
            subject_id: mid_id,
            capabilities: vec!["cas.read".into()],
            issued_at_ms: 1_000,
            not_before_ms: 1_000,
            expires_at_ms: 10_000,
            hop_count: 0,
            max_hops: 2,
            audience: "fabric/lease-fs".into(),
            residency_allow: vec!["eu-west".into()],
            parent_token_digest: None,
            charging_chain: vec![root_id],
            memoize_scope: Some("hermetic".into()),
            nonce: [11; 16],
            extra: BTreeMap::new(),
        };
        parent(&mut root);
        let mut child = CapabilityToken {
            token_id: [12; 16],
            issuer_id: mid_id,
            subject_id: leaf_id,
            hop_count: 1,
            parent_token_digest: Some(root.canonical_digest()?),
            charging_chain: vec![root_id, mid_id],
            nonce: [13; 16],
            ..root.clone()
        };
        change(&mut child);
        let sign = |token: &CapabilityToken, key| {
            CoseSign1Envelope::sign_ed25519(key, token.issuer_id, None, minicbor::to_vec(token).unwrap(), b"aad")
        };
        let trusted = BTreeMap::from([(root_id, root_sk.verifying_key()), (mid_id, mid_sk.verifying_key())]);
        let ctx = VerificationContext {
            now_ms: 2_000,
            max_clock_skew_ms: 500,
            expected_audience: "fabric/lease-fs",
            presenter_id: leaf_id,
            target_region: Some("eu-west"),
            trusted_keys: &trusted,
            revoked_token_ids: &BTreeSet::new(),
            external_aad: b"aad",
        };
        CapabilityVerifier::new().verify_chain(&[&sign(&root, &root_sk)?, &sign(&child, &mid_sk)?], &ctx)
    }

    #[test]
    fn a_delegated_token_allows_no_more_than_its_parent() {
        type Change = fn(&mut CapabilityToken);
        let nothing: Change = |_| {};
        let narrower: [(&str, Change); 5] = [
            ("the same", nothing),
            ("max_hops", |child| child.max_hops = 1),
            ("expires_at_ms", |child| child.expires_at_ms = 9_000),
            ("capabilities", |child| child.capabilities.clear()),
            ("memoize_scope", |child| child.memoize_scope = None),
        ];
        for (field, change) in narrower {
            let verified = delegate(nothing, change);
            assert!(verified.is_ok(), "{field}: {verified:?}");
        }

        // What the parent has where it is not as above, and what the child makes of it.
        let wider: [(&str, Change, Change); 8] = [
            ("max_hops", nothing, |child| child.max_hops = 3),
            ("expires_at_ms", nothing, |child| child.expires_at_ms = 10_001),
            ("capabilities", nothing, |child| child.capabilities.push("cas.write".into())),
            ("residency_allow", nothing, |child| child.residency_allow.push("us-east".into())),
            ("residency_allow, dropped", nothing, |child| child.residency_allow.clear()),
            ("audience", |parent| parent.audience = "fabric/other".into(), |child| child.audience = "fabric/lease-fs".into()),
            ("memoize_scope", nothing, |child| child.memoize_scope = Some("fleet".into())),
            ("memoize_scope, added", |parent| parent.memoize_scope = None, |child| child.memoize_scope = Some("hermetic".into())),
        ];
        let allowed: Vec<&str> = wider
            .into_iter()
            .filter(|(_, parent, change)| {
                !matches!(delegate(parent, change), Err(SchemaError::ObligationFailed { obligation: 5, .. }))
            })
            .map(|(field, ..)| field)
            .collect();
        assert!(allowed.is_empty(), "a child may exceed its parent in {allowed:?}");
    }

    #[test]
    fn cose_multisign_usage_receipt_and_peering_grant() {
        let (provider_id, provider_sk) = sample_signing_key(21);
        let (consumer_id, consumer_sk) = sample_signing_key(22);

        let receipt = UsageReceipt {
            provider_host_id: provider_id,
            workload_id: [31u8; 16],
            receipt_seq: UsageReceipt::FIRST_SEQ,
            prev_receipt_hash: UsageReceipt::CHAIN_START,
            window_start_boot: BootTime::from_millis(1_000),
            window_end_boot: BootTime::from_millis(61_000),
            runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
            artifact_root: Digest32([9u8; 32]),
            oci_manifest_digest: None,
            fabric_kernel_digest: Some(Digest32([8u8; 32])),
            provider_owner_principal: Some(PrincipalId("org/provider".into())),
            consumer_charging_chain: vec![PrincipalId("org/consumer".into())],
            pool_scope: None,
            trace_id: Some([7u8; 16]),
            resource_vector: vec![
                ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, 240_000, TierPerfWeight::ONE)
                    .unwrap(),
            ],
        };
        receipt.validate_invariants().unwrap();

        let env = CoseSignEnvelope::sign_ed25519_multi(
            &[(provider_id, &provider_sk), (consumer_id, &consumer_sk)],
            Some("application/fabric-receipt+cbor"),
            minicbor::to_vec(&receipt).unwrap(),
            b"ledger",
        )
        .unwrap();
        let mut keys = BTreeMap::new();
        keys.insert(provider_id, provider_sk.verifying_key());
        keys.insert(consumer_id, consumer_sk.verifying_key());
        let verified = env
            .verify_ed25519_all(&keys, &[provider_id, consumer_id], b"ledger")
            .unwrap();
        assert_eq!(verified.len(), 2);

        // Peering hop != 0 must fail.
        let grant = PeeringGrant {
            grant_id: [1u8; 16],
            peering_hop: 1,
            issuer_fabric_id: FabricId([1; 5]),
            peer_fabric_id: FabricId([2; 5]),
            residency_allow: vec!["eu-west".into()],
            bilateral_wg_vip: [0xfd; 16],
            expires_at_ms: 10_000,
        };
        assert!(grant.validate(1_000).is_err());
    }

    #[test]
    fn traceparent_roundtrip_and_runtime_caps() {
        let ctx = W3cTraceContext {
            trace_id: [0x11; 16],
            span_id: [0x22; 8],
            trace_flags: 0x01,
            tracestate: Some("fabric=ok".into()),
            baggage: vec![("tenant".into(), "acme".into())],
        };
        let tp = ctx.to_traceparent();
        let parsed = W3cTraceContext::from_traceparent(&tp).unwrap();
        assert_eq!(parsed.trace_id, ctx.trace_id);
        assert_eq!(parsed.span_id, ctx.span_id);
        assert_eq!(parsed.trace_flags, 1);

        let caps = RuntimeCapabilities {
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            supported_media_types: vec![MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into())],
            state_presenters: vec![StatePresenterKind::VmAttach, StatePresenterKind::PosixFuse],
            liveness_and_idle_source: LivenessAndIdleSource::HostFlowAndProxy,
            attestation_profile: AttestationProfile::SignedArtifactOnly,
            max_concurrent_claims: 64,
            extra: BTreeMap::new(),
        };
        let bytes = minicbor::to_vec(&caps).unwrap();
        let round: RuntimeCapabilities = minicbor::decode(&bytes).unwrap();
        assert_eq!(round, caps);
    }
}
