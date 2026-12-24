#![forbid(unsafe_code)]
//! Pure-Rust Fabric workspace automation:
//! - `emit-vectors`: emits deterministic `conformance/*.json` golden vectors
//! - `check-pure-rust`: default-reject allowlist guard over every file in the workspace
//! - `check-tier-isolation`: verifies acyclic Cargo DAG & Tier A boundary isolation
//! - `check-docs`: verifies `docs/**/*.md` (baseline pin, agnosticism, privacy, tables, anchors,
//!   Mermaid, parentheses, milestone DAG)

mod docs_check;
mod docs_md;
mod pure_rust;
mod release;
#[cfg(test)]
mod testutil;

use cargo_metadata::MetadataCommand;
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use fabric_schema::clock::{BootTime, LeaseTimingPolicy};
use fabric_schema::cose::{
    CapabilityToken, CoseSign1Envelope, CoseSignEnvelope, HandleRecord, PeerAdvert, PeeringGrant,
    ResourceUsage, RevocationEntry, TierPerfWeight, USAGE_RECEIPT_AAD, USAGE_RECEIPT_CONTENT_TYPE,
    UsageReceipt,
};
use fabric_schema::identity::{
    EndpointRecord, EndpointState, FabricId, FaultDomainTuple, HostId, MemberId,
    PrincipalId, derive_entity_id, derive_nat64_cgnat_v4, derive_underlay_ula, derive_wg_vip,
    ipv4_to_nat64_v6,
};
use fabric_schema::lease::{
    Digest32, FencingToken, LeaseRecord, RootRefRecord, SecretHandlingPolicy, StackEdgeSpec,
    StackNodeSpec, StackReleaseSpec, TargetKind, VolumeRollbackPolicy,
};
use fabric_schema::otel::{OtelMetricDescriptor, W3cTraceContext};
use fabric_schema::resources::{DeadbandFilter, MetricPolarity, SourceClass, all_core_metric_descriptors};
use fabric_schema::runtime::{
    ArtifactRoot, BootPayloadSpec, MediaType, RuntimeId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "xtask", about = "Fabric workspace verification and vector tooling")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Emit canonical `conformance/*.json` golden vectors from `fabric-schema`.
    EmitVectors,
    /// Fail if any file in the repository is not admitted by the pure-Rust allowlist.
    CheckPureRust,
    /// Fail if `docs/` violates the documentation contract (pin, agnosticism, privacy, structure).
    CheckDocs,
    /// Fail if Cargo dependencies cycle or Tier A crates couple to KVM/OCI/FUSE/OTLP-SDK.
    CheckTierIsolation,
    /// Compute next semantic version from conventional commits since the latest `v*` tag.
    ReleasePlan {
        /// Optional path to write parsed commits JSON for `release-render-notes`.
        #[arg(long)]
        commits: Option<PathBuf>,
    },
    /// Update the workspace version in `Cargo.toml`.
    ReleaseSetVersion {
        /// Plain semantic version (`X.Y.Z`).
        version: String,
    },
    /// Emit pure-Rust installer and packaging assets (`install.sh`, `install.ps1`, plists, `nfpm.yaml`, `fabric.wxs`).
    ReleaseEmitAssets {
        out_dir: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        nfpm_arch: Option<String>,
        #[arg(long)]
        stage: Option<String>,
    },
    /// Render GitHub Release notes with pinned direct asset download links.
    ReleaseRenderNotes {
        version: String,
        commits_json: PathBuf,
        dist_dir: PathBuf,
        out_file: PathBuf,
    },
    /// Strictly verify rendered release notes cover every asset in `dist_dir` with pinned URLs.
    ReleaseVerifyNotes {
        notes_file: PathBuf,
        version: String,
        dist_dir: PathBuf,
    },
    /// Render `Formula/fabric.rb`, `Casks/fabric.rb`, and `bucket/fabric.json` from `dist_dir/SHA256SUMS`.
    ReleaseRenderManifests {
        version: String,
        dist_dir: PathBuf,
    },
}

#[derive(Serialize, Deserialize)]
pub struct UlaIdentityVectors {
    pub fabric_id_hex: String,
    pub host_id_hex: String,
    pub underlay_id: String,
    pub underlay_ula: String,
    pub entity_id_hex: String,
    pub wg_vip: String,
    pub cgnat_v4: String,
    pub nat64_v6: String,
    pub endpoint_record_cbor_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct CoseEnvelopeVectors {
    pub root_host_hex: String,
    pub root_verifying_key_hex: String,
    pub mid_host_hex: String,
    pub mid_verifying_key_hex: String,
    pub leaf_host_hex: String,
    pub leaf_verifying_key_hex: String,
    pub root_cap_cose1_cbor_hex: String,
    pub child_cap_cose1_cbor_hex: String,
    pub peer_advert_cbor_hex: String,
    pub revocation_cbor_hex: String,
    pub handle_record_cbor_hex: String,
    pub usage_receipt_cosesign_cbor_hex: String,
    pub peering_grant_cbor_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct LeaseFencingVectors {
    pub default_policy: LeaseTimingPolicy,
    pub low_fence: FencingToken,
    pub high_fence: FencingToken,
    pub lease_cbor_hex: String,
    pub root_ref_cbor_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct SchemaMetricEntry {
    pub field_name: String,
    pub metric_name: String,
    pub unit: String,
    pub polarity: MetricPolarity,
    pub window_ms: u64,
    pub freshness_ttl_ms: u64,
    pub source_class: SourceClass,
    pub delta_publish: f64,
    pub exemplar_attribute: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct SchemaMetricVectors {
    pub descriptor_count: usize,
    pub descriptors: Vec<SchemaMetricEntry>,
    pub deadband_0_05_skip_delta_0_02: bool,
    pub deadband_0_05_emit_delta_0_06: bool,
    pub traceparent: String,
}

#[derive(Serialize, Deserialize)]
pub struct StackDagVectors {
    pub topo_order: Vec<String>,
    pub hrw_owner_hex: String,
    pub stack_cbor_hex: String,
    pub fork_stripped_cbor_hex: String,
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn emit_vectors(root: &Path) -> Result<(), String> {
    let out_dir = root.join("conformance");
    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;

    // 1. ULA & identity vectors
    let fabric_id = FabricId([0xfa, 0xb0, 0x01, 0x23, 0x45]);
    let host_id = HostId([0x11; 32]);
    let underlay_id = "eth0-thunderbolt".to_string();
    let underlay_ula = derive_underlay_ula(fabric_id, &host_id, &underlay_id);
    let entity_id = derive_entity_id(b"hw-ed25519-pubkey-01", b"local-session-0001")
        .map_err(|e| e.to_string())?;
    let wg_vip = derive_wg_vip(fabric_id, &entity_id);
    let cgnat_v4 = derive_nat64_cgnat_v4(wg_vip);
    let nat64_v6 = ipv4_to_nat64_v6(cgnat_v4);
    let endpoint = EndpointRecord {
        wg_vip: wg_vip.octets(),
        host_id,
        member_id: MemberId([0x22; 32]),
        state: EndpointState::Active,
        epoch: 7,
        weight: 100,
        fault_domain: FaultDomainTuple {
            site: "lon-dc1".into(),
            host: "worker-01".into(),
            rack_or_switch: Some("rack-a".into()),
            shared_domain_id: Some("wan-london".into()),
            asn: Some(64512),
        },
    };
    let ep_cbor = minicbor::to_vec(&endpoint).map_err(|e| e.to_string())?;
    let ula_vec = UlaIdentityVectors {
        fabric_id_hex: fabric_id.to_hex(),
        host_id_hex: hex(&host_id.0),
        underlay_id,
        underlay_ula: underlay_ula.to_string(),
        entity_id_hex: hex(&entity_id.0),
        wg_vip: wg_vip.to_string(),
        cgnat_v4: cgnat_v4.to_string(),
        nat64_v6: nat64_v6.to_string(),
        endpoint_record_cbor_hex: hex(&ep_cbor),
    };
    fs::write(
        out_dir.join("ula_identity.json"),
        serde_json::to_string_pretty(&ula_vec).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())?;

    // 2. COSE_Sign1 & COSE_Sign vectors
    let root_sk = SigningKey::from_bytes(&[1u8; 32]);
    let mid_sk = SigningKey::from_bytes(&[2u8; 32]);
    let leaf_sk = SigningKey::from_bytes(&[3u8; 32]);
    let root_id = HostId(root_sk.verifying_key().to_bytes());
    let mid_id = HostId(mid_sk.verifying_key().to_bytes());
    let leaf_id = HostId(leaf_sk.verifying_key().to_bytes());

    let root_cap = CapabilityToken {
        token_id: [0x10; 16],
        issuer_id: root_id,
        subject_id: mid_id,
        capabilities: vec!["cas.read".into(), "cas.write".into(), "sched.run".into()],
        issued_at_ms: 1_000,
        not_before_ms: 1_000,
        expires_at_ms: 50_000,
        hop_count: 0,
        max_hops: 3,
        audience: "fabric/lease-fs".into(),
        residency_allow: vec!["uk-lon".into(), "eu-west".into()],
        parent_token_digest: None,
        charging_chain: vec![root_id],
        memoize_scope: Some("hermetic".into()),
        nonce: [0xa1; 16],
        extra: BTreeMap::new(),
    };
    let root_env = CoseSign1Envelope::sign_ed25519(
        &root_sk,
        root_id,
        Some("application/fabric-cap+cbor"),
        minicbor::to_vec(&root_cap).map_err(|e| e.to_string())?,
        b"fabric-track0",
    )
    .map_err(|e| e.to_string())?;

    let child_cap = CapabilityToken {
        token_id: [0x11; 16],
        issuer_id: mid_id,
        subject_id: leaf_id,
        capabilities: vec!["cas.read".into()],
        issued_at_ms: 2_000,
        not_before_ms: 2_000,
        expires_at_ms: 40_000,
        hop_count: 1,
        max_hops: 3,
        audience: "fabric/lease-fs".into(),
        residency_allow: vec!["uk-lon".into()],
        parent_token_digest: Some(root_cap.canonical_digest().map_err(|e| e.to_string())?),
        charging_chain: vec![root_id, mid_id],
        memoize_scope: Some("hermetic".into()),
        nonce: [0xa2; 16],
        extra: BTreeMap::new(),
    };
    let child_env = CoseSign1Envelope::sign_ed25519(
        &mid_sk,
        mid_id,
        Some("application/fabric-cap+cbor"),
        minicbor::to_vec(&child_cap).map_err(|e| e.to_string())?,
        b"fabric-track0",
    )
    .map_err(|e| e.to_string())?;

    let advert = PeerAdvert {
        host_id: root_id,
        epoch: 12,
        underlays: vec![underlay_ula.to_string()],
        wg_vip: wg_vip.octets(),
        capabilities_digest: Digest32([0x55; 32]),
        published_at_ms: 5_000,
        ttl_ms: 30_000,
    };
    let rev = RevocationEntry {
        token_id: [0xff; 16],
        revoked_by: root_id,
        revoked_at_ms: 4_000,
        epoch: 12,
        reason: "rotated-session-key".into(),
    };
    let handle = HandleRecord {
        handle_id: [0x66; 16],
        target_kind: TargetKind::ComputeSession,
        cas_root: Digest32([0x77; 32]),
        owner_host_id: mid_id,
        epoch: 12,
        expires_at_ms: 90_000,
    };
    let receipt = UsageReceipt {
        provider_host_id: mid_id,
        workload_id: [0x88; 16],
        receipt_seq: UsageReceipt::FIRST_SEQ,
        prev_receipt_hash: UsageReceipt::CHAIN_START,
        window_start_boot: BootTime::from_millis(10_000),
        window_end_boot: BootTime::from_millis(70_000),
        runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).map_err(|e| e.to_string())?,
        artifact_root: Digest32([0x89; 32]),
        oci_manifest_digest: Some(format!("sha256:{}", hex(&[0x8a; 32]))),
        fabric_kernel_digest: Some(Digest32([0x8b; 32])),
        provider_owner_principal: Some(PrincipalId("org-provider".into())),
        consumer_charging_chain: vec![
            PrincipalId("org-consumer".into()),
            PrincipalId("org-consumer/team".into()),
        ],
        pool_scope: Some("pool/example/lab".into()),
        trace_id: Some([0x8c; 16]),
        resource_vector: vec![
            ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, 120_000, TierPerfWeight(1_500))
                .map_err(|e| e.to_string())?,
            ResourceUsage::weighted(ResourceUsage::PMC_CYCLES, 9_000_000, TierPerfWeight::ZERO)
                .map_err(|e| e.to_string())?,
        ],
    };
    let receipt_env = CoseSignEnvelope::sign_ed25519_multi(
        &[(mid_id, &mid_sk), (leaf_id, &leaf_sk)],
        Some(USAGE_RECEIPT_CONTENT_TYPE),
        minicbor::to_vec(&receipt).map_err(|e| e.to_string())?,
        USAGE_RECEIPT_AAD,
    )
    .map_err(|e| e.to_string())?;
    let grant = PeeringGrant {
        grant_id: [0x99; 16],
        peering_hop: 0,
        issuer_fabric_id: fabric_id,
        peer_fabric_id: FabricId([0xab, 0xcd, 0xef, 0x01, 0x02]),
        residency_allow: vec!["uk-lon".into()],
        bilateral_wg_vip: wg_vip.octets(),
        expires_at_ms: 120_000,
    };

    let cose_vec = CoseEnvelopeVectors {
        root_host_hex: hex(&root_id.0),
        root_verifying_key_hex: hex(root_sk.verifying_key().as_bytes()),
        mid_host_hex: hex(&mid_id.0),
        mid_verifying_key_hex: hex(mid_sk.verifying_key().as_bytes()),
        leaf_host_hex: hex(&leaf_id.0),
        leaf_verifying_key_hex: hex(leaf_sk.verifying_key().as_bytes()),
        root_cap_cose1_cbor_hex: hex(&minicbor::to_vec(&root_env).map_err(|e| e.to_string())?),
        child_cap_cose1_cbor_hex: hex(&minicbor::to_vec(&child_env).map_err(|e| e.to_string())?),
        peer_advert_cbor_hex: hex(&minicbor::to_vec(&advert).map_err(|e| e.to_string())?),
        revocation_cbor_hex: hex(&minicbor::to_vec(&rev).map_err(|e| e.to_string())?),
        handle_record_cbor_hex: hex(&minicbor::to_vec(&handle).map_err(|e| e.to_string())?),
        usage_receipt_cosesign_cbor_hex: hex(
            &minicbor::to_vec(&receipt_env).map_err(|e| e.to_string())?,
        ),
        peering_grant_cbor_hex: hex(&minicbor::to_vec(&grant).map_err(|e| e.to_string())?),
    };
    fs::write(
        out_dir.join("cose_envelopes.json"),
        serde_json::to_string_pretty(&cose_vec).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())?;

    // 3. Lease & Fencing vectors
    let policy = LeaseTimingPolicy::default();
    let low_fence = FencingToken::new(4, 10);
    let high_fence = FencingToken::new(5, 0);
    let lease = LeaseRecord {
        lease_id: [0x33; 16],
        target_kind: TargetKind::Volume,
        owner_host_id: root_id,
        membership_epoch: 12,
        lease_ttl_ms: 10_000,
        fencing_token: low_fence,
        issued_at_boot: BootTime::from_millis(5_000),
        deadline_boot: BootTime::from_millis(15_000),
        local_epoch_e_expiry_ms: 15_000,
        extra: BTreeMap::new(),
    };
    let root_ref = RootRefRecord {
        root_id: [0x44; 16],
        cas_root: Digest32([0x5a; 32]),
        gc_epoch: 20,
        g_commit: 19,
        g_cleared: 18,
        write_epoch: 21,
        folded_roots: vec![Digest32([0x1b; 32])],
        storage_roll_epoch: 3,
        active_rolled_c1_signed: true,
        barrier_cleared: true,
        amnesia_until_boot: BootTime::from_millis(21_000),
    };
    let lease_vec = LeaseFencingVectors {
        default_policy: policy,
        low_fence,
        high_fence,
        lease_cbor_hex: hex(&minicbor::to_vec(&lease).map_err(|e| e.to_string())?),
        root_ref_cbor_hex: hex(&minicbor::to_vec(&root_ref).map_err(|e| e.to_string())?),
    };
    fs::write(
        out_dir.join("lease_fencing.json"),
        serde_json::to_string_pretty(&lease_vec).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())?;

    // 4. Schema OTel metric & traceparent vectors
    let descriptors: Vec<SchemaMetricEntry> = all_core_metric_descriptors()
        .into_iter()
        .map(|d: &'static OtelMetricDescriptor| SchemaMetricEntry {
            field_name: d.field_name.to_string(),
            metric_name: d.metric_name.to_string(),
            unit: d.unit.to_string(),
            polarity: d.polarity,
            window_ms: d.window_ms,
            freshness_ttl_ms: d.freshness_ttl_ms,
            source_class: d.source_class,
            delta_publish: d.delta_publish,
            exemplar_attribute: d.exemplar_attribute.map(ToOwned::to_owned),
        })
        .collect();
    let filter = DeadbandFilter::new(0.05);
    let trace = W3cTraceContext {
        trace_id: [0xde; 16],
        span_id: [0xad; 8],
        trace_flags: 1,
        tracestate: Some("fabric=m0".into()),
        baggage: Vec::new(),
    };
    let metric_vec = SchemaMetricVectors {
        descriptor_count: descriptors.len(),
        descriptors,
        deadband_0_05_skip_delta_0_02: !filter.should_publish(1.0, 1.02),
        deadband_0_05_emit_delta_0_06: filter.should_publish(1.0, 1.06),
        traceparent: trace.to_traceparent(),
    };
    fs::write(
        out_dir.join("schema_metrics.json"),
        serde_json::to_string_pretty(&metric_vec).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())?;

    // 5. Tier A StackRelease DAG vector
    let mut db_extra = BTreeMap::new();
    db_extra.insert("vault_secret_ref/pg_root".into(), b"vault://k/db".to_vec());
    let db = StackNodeSpec {
        node_id: "postgres".into(),
        runtime_id: RuntimeId::new("core.kvm").map_err(|e| e.to_string())?,
        artifact_root: ArtifactRoot {
            root_hash: [0x01; 32],
            media_type: MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
            size_bytes: 2_048_000,
            manifest_cbor: vec![0xa0],
            boot_payload: Some(BootPayloadSpec {
                payload_kind: "unikraft".into(),
                kernel_digest: [0x02; 32],
                initrd_digest: None,
                cmdline: vec!["console=ttyS0".into()],
                extra: BTreeMap::new(),
            }),
            extra: BTreeMap::new(),
        },
        replicas: 1,
        volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
        secret_policy: SecretHandlingPolicy::ForkStrip,
        extra: db_extra,
    };
    let mut trainer = db.clone();
    trainer.node_id = "trainer".into();
    trainer.runtime_id = RuntimeId::new("ext.acme/pytorch").map_err(|e| e.to_string())?;
    trainer.artifact_root.boot_payload = None;
    trainer.artifact_root.media_type = MediaType("application/vnd.acme.pytorch-bundle".into());
    trainer.extra.clear();

    let stack = StackReleaseSpec {
        stack_id: "ml-inference-stack".into(),
        release_epoch: 1,
        membership_epoch: 12,
        nodes: vec![trainer, db],
        edges: vec![StackEdgeSpec {
            from_node: "postgres".into(),
            to_node: "trainer".into(),
            ready_condition: "tcp:5432".into(),
        }],
    };
    let topo_order = stack.validate_acyclic().map_err(|e| e.to_string())?;
    let hrw_owner = stack
        .hrw_owner(&[root_id, mid_id, leaf_id])
        .ok_or("empty candidate list")?;
    let fork_stripped = stack.cloned_with_fork_strip();
    let stack_vec = StackDagVectors {
        topo_order,
        hrw_owner_hex: hex(&hrw_owner.0),
        stack_cbor_hex: hex(&minicbor::to_vec(&stack).map_err(|e| e.to_string())?),
        fork_stripped_cbor_hex: hex(&minicbor::to_vec(&fork_stripped).map_err(|e| e.to_string())?),
    };
    fs::write(
        out_dir.join("stack_dag.json"),
        serde_json::to_string_pretty(&stack_vec).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())?;

    println!("Emitted 5 golden vector JSON files under {}", out_dir.display());
    Ok(())
}

pub fn run_check_tier_isolation(root: &Path) -> Result<(), Vec<String>> {
    let manifest = root.join("Cargo.toml");
    let meta = MetadataCommand::new()
        .manifest_path(&manifest)
        .exec()
        .map_err(|e| vec![format!("cargo_metadata failed: {e}")])?;

    let tier_a_names: BTreeSet<&str> = [
        "fabric-schema",
        "fabric-schema-macros",
        "fabric-traits",
        "fabric-sched",
        "fabric-control",
        "fabric-checkpoint",
        "fabric-ledger",
    ]
    .into_iter()
    .collect();

    let forbidden_tier_a_deps: &[&str] = &[
        "fabric-oci",
        "ocishim",
        "fabric-vmm",
        "fuser",
        "fuse",
        "ttrpc",
        "prost",
        "opentelemetry_sdk",
        "opentelemetry-otlp",
        "kvm-ioctls",
        "cloud-hypervisor",
    ];

    let mut errors = Vec::new();
    for pkg in &meta.packages {
        if tier_a_names.contains(pkg.name.as_str()) {
            for dep in &pkg.dependencies {
                if forbidden_tier_a_deps.contains(&dep.name.as_str()) {
                    errors.push(format!(
                        "Tier A crate '{}' depends on forbidden crate '{}'",
                        pkg.name, dep.name
                    ));
                }
            }

            // AST/source-token hygiene check on Tier A source files.
            if pkg.name == "fabric-schema"
                || pkg.name == "fabric-sched"
                || pkg.name == "fabric-control"
                || pkg.name == "fabric-checkpoint"
                || pkg.name == "fabric-ledger"
            {
                let src_dir = Path::new(pkg.manifest_path.as_str())
                    .parent()
                    .map(|p| p.join("src"));
                if let Some(dir) = src_dir {
                    scan_tier_a_sources(&dir, &mut errors);
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn scan_tier_a_sources(dir: &Path, errors: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_tier_a_sources(&path, errors);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Ok(text) = fs::read_to_string(&path) {
                for (idx, line) in text.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("//") {
                        continue;
                    }
                    let code = trimmed.split("//").next().unwrap_or("");
                    for forbidden in ["std::time::Instant", "VmmDriver", "fabric_oci", "ContainerRuntime"] {
                        if code.contains(forbidden) {
                            errors.push(format!(
                                "{}:{}: forbidden Tier A token '{}'",
                                path.display(),
                                idx + 1,
                                forbidden
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let root = workspace_root();
    match cli.cmd {
        Command::EmitVectors => match emit_vectors(&root) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("emit-vectors failed: {e}");
                ExitCode::FAILURE
            }
        },
        Command::CheckPureRust => match pure_rust::run(&root) {
            Ok(()) => {
                println!("check-pure-rust PASSED (every file is on the allowlist)");
                ExitCode::SUCCESS
            }
            Err(violations) => {
                eprintln!("check-pure-rust FAILED:");
                for v in violations {
                    eprintln!("  {v}");
                }
                eprintln!("admitted files:");
                for rule in pure_rust::describe_allowlist() {
                    eprintln!("  {rule}");
                }
                ExitCode::FAILURE
            }
        },
        Command::CheckDocs => match docs_check::run_from_workspace(&root) {
            Ok(()) => {
                println!("check-docs PASSED");
                ExitCode::SUCCESS
            }
            Err(violations) => {
                eprintln!("check-docs FAILED:");
                for v in violations {
                    eprintln!("  {v}");
                }
                ExitCode::FAILURE
            }
        },
        Command::CheckTierIsolation => match run_check_tier_isolation(&root) {
            Ok(()) => {
                println!("check-tier-isolation PASSED (Tier A isolated & DAG valid)");
                ExitCode::SUCCESS
            }
            Err(v) => {
                eprintln!("check-tier-isolation FAILED: {v:#?}");
                ExitCode::FAILURE
            }
        },
        Command::ReleasePlan { commits } => {
            match release::cmd_release_plan(&root, commits.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("release-plan failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::ReleaseSetVersion { version } => {
            match release::set_workspace_version(&root.join("Cargo.toml"), &version) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("release-set-version failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::ReleaseEmitAssets {
            out_dir,
            version,
            nfpm_arch,
            stage,
        } => match release::cmd_emit_assets(
            &out_dir,
            &version,
            nfpm_arch.as_deref(),
            stage.as_deref(),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("release-emit-assets failed: {e}");
                ExitCode::FAILURE
            }
        },
        Command::ReleaseRenderNotes {
            version,
            commits_json,
            dist_dir,
            out_file,
        } => match release::cmd_render_notes(&version, &commits_json, &dist_dir, &out_file) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("release-render-notes failed: {e}");
                ExitCode::FAILURE
            }
        },
        Command::ReleaseVerifyNotes {
            notes_file,
            version,
            dist_dir,
        } => match release::cmd_verify_notes(&notes_file, &version, &dist_dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("release-verify-notes FAILED:\n{e}");
                ExitCode::FAILURE
            }
        },
        Command::ReleaseRenderManifests { version, dist_dir } => {
            match release::cmd_render_manifests(&root, &version, &dist_dir) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("release-render-manifests failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
