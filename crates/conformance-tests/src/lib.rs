#![forbid(unsafe_code)]
//! Shared cross-repository golden vector conformance suite & 17-trait contract tests.

#[cfg(unix)]
pub mod guest_disk;
pub mod held_files;
#[cfg(unix)]
pub mod microvm_logs;
#[cfg(unix)]
pub mod process_tree;
pub mod step;
#[cfg(unix)]
pub mod workspace_mounts;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use fabric_schema::clock::LeaseTimingPolicy;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    BALANCE_CHECKPOINT_AAD, BalanceCheckpoint, CoseSign1Envelope, CoseSignEnvelope, USAGE_RECEIPT_AAD,
    USAGE_RECEIPT_CONTENT_TYPE, UsageReceipt,
};
use fabric_schema::exec::{
    DroppedCapabilities, HermeticMemoizeKey, MemoizeOutput, MemoizeStdin, MemoizeTarget,
    SelfSyscallState, SignalState, StdioMode,
};
use fabric_schema::identity::{EntityId, HostId, MemberId, PrincipalId};
use fabric_schema::lease::{Digest32, FencingToken, LeaseRecord, RootRefRecord, StackReleaseSpec};
use fabric_schema::resources::{MetricPolarity, SourceClass};
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, LivenessAndIdleSource, RuntimeCapabilities, RuntimeId,
    StatePresenterKind,
};
use fabric_schema::tree::{MerkleTree, TreeDiff, TreeFileEntry, CAS_CHUNK_BYTES};
use fabric_traits::{
    swap_pages, CasLeaseStore, EndpointTuple, ExecutionRuntime, ExtentCommitResult, FabricError, FabricResult,
    ListenerState, LoopbackScope, QuorumStore, ReconcileReport, RecoveryStatus, RouteTableSync,
    RuntimeClaimSpec, RuntimeHandle, UsageLedger,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use tokio::sync::Mutex;

/// The id of the fabric that [`found_one_fabric`] makes, as the variable `FABRIC_ID` of `fabricd` takes it.
pub const TEST_FABRIC: &str = "fab0010203";

/// Make the hosts one fabric whose daemons are to keep their state in `state_dirs`. Without this each is a fabric of its own, and none takes part in the leases, disks and moves of another.
///
/// # Panics
///
/// When a directory cannot be written.
pub fn found_one_fabric<P: AsRef<Path>>(state_dirs: impl IntoIterator<Item = P>) {
    for dir in state_dirs {
        fs::create_dir_all(dir.as_ref()).unwrap();
        fs::write(dir.as_ref().join("fabric_id"), TEST_FABRIC).unwrap();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseFencingVectors {
    pub default_policy: LeaseTimingPolicy,
    pub low_fence: FencingToken,
    pub high_fence: FencingToken,
    pub lease_cbor_hex: String,
    pub root_ref_cbor_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaMetricVectors {
    pub descriptor_count: usize,
    pub descriptors: Vec<SchemaMetricEntry>,
    pub deadband_0_05_skip_delta_0_02: bool,
    pub deadband_0_05_emit_delta_0_06: bool,
    pub traceparent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackDagVectors {
    pub topo_order: Vec<String>,
    pub hrw_owner_hex: String,
    pub stack_cbor_hex: String,
    pub fork_stripped_cbor_hex: String,
}

pub fn decode_hex_vec(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    let b = s.as_bytes();
    (0..b.len() / 2)
        .map(|i| {
            let hi = (b[2 * i] as char).to_digit(16).expect("hex") as u8;
            let lo = (b[2 * i + 1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

pub fn decode_32(s: &str) -> [u8; 32] {
    decode_hex_vec(s).try_into().expect("32 bytes")
}

/// State of a process with every capability, no terminal and `/dev/null` on every standard stream.
pub fn detached_process_state() -> SelfSyscallState {
    SelfSyscallState {
        umask: 0o022,
        groups: Vec::new(),
        signals: SignalState::default(),
        rlimits: Vec::new(),
        dropped_caps: DroppedCapabilities::default(),
        foreground_pgid: None,
        stdin: StdioMode::DevNull,
        stdout: StdioMode::DevNull,
        stderr: StdioMode::DevNull,
    }
}

/// Memoize key of one fixed command on the given architecture and instruction set.
pub fn sample_memoize_key(arch: &str, cpu_isa: &str) -> HermeticMemoizeKey {
    HermeticMemoizeKey {
        target: MemoizeTarget {
            arch: arch.into(),
            cpu_isa: cpu_isa.into(),
            cpu_abi_profile: "sysv".into(),
            guest_page_size: 4096,
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).expect("core.kvm is a valid runtime id"),
            artifact_root: Digest32([0x01; 32]),
            binary_hash: Digest32([0x02; 32]),
        },
        argv: vec!["cc".into()],
        filtered_env: Vec::new(),
        cwd: "/".into(),
        umask: 0o022,
        uid: 1000,
        gid: 1000,
        groups: Vec::new(),
        stdin: MemoizeStdin::DevNull,
        stdout: MemoizeOutput::Capture,
        stderr: MemoizeOutput::Capture,
    }
}

// ---------------------------------------------------------------------------
// Reference In-Memory Trait Implementations Verified Against Frozen Contracts
// ---------------------------------------------------------------------------

/// Swap pages by device and page number.
type SwapPages = BTreeMap<([u8; 16], u64), Vec<u8>>;

#[derive(Default)]
pub struct InMemoryCasLeaseStore {
    fence_by_lease: Mutex<BTreeMap<[u8; 16], FencingToken>>,
    pinned: Mutex<BTreeSet<Digest32>>,
    chunks: Mutex<BTreeMap<Digest32, Vec<u8>>>,
    trees: Mutex<BTreeMap<Digest32, MerkleTree>>,
    fsync_epoch: Mutex<u64>,
    swap: Mutex<SwapPages>,
}

fn io_error(error: std::io::Error) -> FabricError {
    FabricError::Transport(error.to_string())
}

/// Every regular file below `root`, by its `/`-separated relative path.
fn regular_files(root: &Path) -> std::io::Result<Vec<(String, PathBuf)>> {
    let mut found = Vec::new();
    let mut pending = vec![(String::new(), root.to_path_buf())];
    while let Some((prefix, dir)) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let relative = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if entry.path().is_dir() {
                pending.push((format!("{relative}/"), entry.path()));
            } else {
                found.push((relative, entry.path()));
            }
        }
    }
    Ok(found)
}

#[cfg(unix)]
fn is_executable(path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::metadata(path)?.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(_path: &Path) -> std::io::Result<bool> {
    Ok(false)
}

#[cfg(unix)]
fn mark_executable(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn mark_executable(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

impl InMemoryCasLeaseStore {
    async fn tree(&self, root: Digest32) -> FabricResult<MerkleTree> {
        let trees = self.trees.lock().await;
        trees.get(&root).cloned().ok_or_else(|| FabricError::NotFound("unknown tree root".into()))
    }
}

#[async_trait]
impl CasLeaseStore for InMemoryCasLeaseStore {
    async fn fetch_range(&self, cas_root: Digest32, _offset: u64, len: u64) -> FabricResult<Vec<u8>> {
        if self.pinned.lock().await.contains(&cas_root) {
            Ok(vec![0u8; usize::try_from(len).unwrap_or(0)])
        } else {
            Err(FabricError::NotFound("cas root not found".into()))
        }
    }

    async fn commit_extents_fenced(
        &self,
        lease: &LeaseRecord,
        _writes: &[(u64, Vec<u8>)],
    ) -> FabricResult<ExtentCommitResult> {
        let mut map = self.fence_by_lease.lock().await;
        if let Some(&prev) = map.get(&lease.lease_id) {
            if lease.fencing_token < prev {
                return Err(FabricError::StaleFence {
                    have: prev,
                    incoming: lease.fencing_token,
                });
            }
        }
        let next = lease.fencing_token.next_seq()?;
        map.insert(lease.lease_id, next);
        let root = Digest32(*blake3::hash(&lease.lease_id).as_bytes());
        self.pinned.lock().await.insert(root);
        *self.fsync_epoch.lock().await += 1;
        Ok(ExtentCommitResult {
            applied_fence: next,
            new_cas_root: root,
            active_rolled_c1_signed: true,
        })
    }

    async fn advance_fence(&self, lease_id: [u8; 16], next: FencingToken) -> FabricResult<FencingToken> {
        let mut map = self.fence_by_lease.lock().await;
        if let Some(&prev) = map.get(&lease_id) {
            if next <= prev {
                return Err(FabricError::StaleFence {
                    have: prev,
                    incoming: next,
                });
            }
        }
        map.insert(lease_id, next);
        Ok(next)
    }

    async fn snapshot_cow(&self, source_root: Digest32) -> FabricResult<Digest32> {
        Ok(Digest32(*blake3::hash(&source_root.0).as_bytes()))
    }

    async fn reconcile_merkle(
        &self,
        _base_root: Digest32,
        overlay_root: Digest32,
        _include_globs: &[String],
        _exclude_globs: &[String],
    ) -> FabricResult<ReconcileReport> {
        Ok(ReconcileReport {
            merged_files: 1,
            conflicts_resolved: 0,
            new_cas_root: overlay_root,
        })
    }

    async fn pin_cas_pack(&self, root: &ArtifactRoot, _ttl_ms: u64) -> FabricResult<Digest32> {
        let digest = Digest32(root.root_hash);
        self.pinned.lock().await.insert(digest);
        Ok(digest)
    }

    async fn put_chunk(&self, data: &[u8]) -> FabricResult<Digest32> {
        if data.len() > CAS_CHUNK_BYTES {
            return Err(FabricError::InvalidState("chunk exceeds CAS_CHUNK_BYTES".into()));
        }
        let digest = Digest32(*blake3::hash(data).as_bytes());
        self.chunks.lock().await.insert(digest, data.to_vec());
        Ok(digest)
    }

    async fn get_chunk(&self, digest: Digest32) -> FabricResult<Vec<u8>> {
        let chunks = self.chunks.lock().await;
        chunks.get(&digest).cloned().ok_or_else(|| FabricError::NotFound("unknown chunk".into()))
    }

    async fn has_chunk(&self, digest: Digest32) -> FabricResult<bool> {
        Ok(self.chunks.lock().await.contains_key(&digest))
    }

    async fn ingest_tree(&self, source: &Path) -> FabricResult<Digest32> {
        if !source.is_dir() {
            return Err(FabricError::NotFound(format!("directory {}", source.display())));
        }
        let mut tree = MerkleTree::default();
        for (relative, path) in regular_files(source).map_err(io_error)? {
            let bytes = fs::read(&path).map_err(io_error)?;
            let mut chunks = Vec::new();
            for slice in bytes.chunks(CAS_CHUNK_BYTES) {
                chunks.push(self.put_chunk(slice).await?);
            }
            let entry = TreeFileEntry {
                size_bytes: bytes.len() as u64,
                executable: is_executable(&path).map_err(io_error)?,
                file_digest: Digest32(*blake3::hash(&bytes).as_bytes()),
                chunks,
            };
            tree.files.insert(relative, entry);
        }
        let (_, root) = tree.encode_with_root()?;
        self.trees.lock().await.insert(root, tree);
        Ok(root)
    }

    async fn materialise_tree(&self, root: Digest32, target: &Path) -> FabricResult<()> {
        let tree = self.tree(root).await?;
        if target.exists() {
            fs::remove_dir_all(target).map_err(io_error)?;
        }
        fs::create_dir_all(target).map_err(io_error)?;
        for (relative, entry) in &tree.files {
            let path = target.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(io_error)?;
            }
            let mut bytes = Vec::new();
            for chunk in &entry.chunks {
                bytes.extend(self.get_chunk(*chunk).await?);
            }
            fs::write(&path, bytes).map_err(io_error)?;
            if entry.executable {
                mark_executable(&path).map_err(io_error)?;
            }
        }
        Ok(())
    }

    async fn diff_trees(&self, base: Digest32, next: Digest32) -> FabricResult<TreeDiff> {
        Ok(self.tree(base).await?.diff(&self.tree(next).await?))
    }

    async fn latest_fsync_epoch(&self) -> FabricResult<u64> {
        Ok(*self.fsync_epoch.lock().await)
    }

    async fn advance_fsync_epoch(&self) -> FabricResult<u64> {
        let mut epoch = self.fsync_epoch.lock().await;
        *epoch += 1;
        Ok(*epoch)
    }

    async fn write_swap_extent(&self, swap_id: [u8; 16], offset: u64, data: &[u8]) -> FabricResult<()> {
        let pages = swap_pages(offset, data.len() as u64)?;
        let mut swap = self.swap.lock().await;
        for (page, bytes) in pages.zip(data.chunks(CAS_CHUNK_BYTES)) {
            swap.insert((swap_id, page), bytes.to_vec());
        }
        Ok(())
    }

    async fn read_swap_extent(&self, swap_id: [u8; 16], offset: u64, len: u64) -> FabricResult<Vec<u8>> {
        let swap = self.swap.lock().await;
        let mut out = Vec::new();
        for page in swap_pages(offset, len)? {
            match swap.get(&(swap_id, page)) {
                Some(bytes) => out.extend_from_slice(bytes),
                None => out.resize(out.len() + CAS_CHUNK_BYTES, 0),
            }
        }
        Ok(out)
    }

    async fn discard_swap_extent(&self, swap_id: [u8; 16], offset: u64, len: u64) -> FabricResult<()> {
        let pages = swap_pages(offset, len)?;
        let mut swap = self.swap.lock().await;
        swap.retain(|(id, page), _| *id != swap_id || !pages.contains(page));
        Ok(())
    }
}

#[derive(Default)]
pub struct InMemoryQuorumStore {
    root_refs: Mutex<Vec<RootRefRecord>>,
    pinned_stacks: Mutex<BTreeSet<(String, u64)>>,
}

#[async_trait]
impl QuorumStore for InMemoryQuorumStore {
    async fn admit_stack_release(&self, spec: &StackReleaseSpec) -> FabricResult<Vec<String>> {
        let order = spec.validate_acyclic()?;
        self.pinned_stacks
            .lock()
            .await
            .insert((spec.stack_id.clone(), spec.release_epoch));
        Ok(order)
    }

    async fn append_root_ref(&self, record: RootRefRecord) -> FabricResult<u64> {
        let mut refs = self.root_refs.lock().await;
        let epoch = record.gc_epoch;
        refs.push(record);
        Ok(epoch)
    }

    async fn pin_stack_release(&self, stack_id: &str, epoch: u64) -> FabricResult<()> {
        self.pinned_stacks
            .lock()
            .await
            .insert((stack_id.into(), epoch));
        Ok(())
    }

    async fn pin_template_checkpoint(&self, _template_id: &str, _root: Digest32) -> FabricResult<()> {
        Ok(())
    }

    async fn advance_ownership_epoch(&self, _member_id: MemberId, _new_epoch: u64) -> FabricResult<()> {
        Ok(())
    }

    async fn verify_0rtt_proof(&self, cap_chain: &[CoseSign1Envelope]) -> FabricResult<bool> {
        Ok(!cap_chain.is_empty())
    }

    async fn break_glass_recover(&self, t_recovery: u32, gen: u64) -> FabricResult<RecoveryStatus> {
        Ok(RecoveryStatus {
            recovered_shares: t_recovery,
            required_shares: t_recovery,
            new_ownership_epoch: gen + 1,
        })
    }
}

pub struct MockExecutionRuntime {
    caps: RuntimeCapabilities,
    host_id: HostId,
}

impl MockExecutionRuntime {
    pub fn new(runtime_id: &str, media_type: &str, presenter: StatePresenterKind, liveness: LivenessAndIdleSource) -> Self {
        Self {
            caps: RuntimeCapabilities {
                runtime_id: RuntimeId::new(runtime_id).expect("valid open runtime"),
                supported_media_types: vec![fabric_schema::runtime::MediaType(media_type.into())],
                state_presenters: vec![presenter],
                liveness_and_idle_source: liveness,
                attestation_profile: AttestationProfile::SignedArtifactOnly,
                max_concurrent_claims: 16,
                extra: BTreeMap::new(),
            },
            host_id: HostId([0x42; 32]),
        }
    }
}

#[async_trait]
impl ExecutionRuntime for MockExecutionRuntime {
    fn capabilities(&self) -> &RuntimeCapabilities {
        &self.caps
    }

    async fn claim(&self, spec: RuntimeClaimSpec) -> FabricResult<RuntimeHandle> {
        if !self.caps.supported_media_types.contains(&spec.artifact_root.media_type) {
            return Err(FabricError::Unsupported(spec.artifact_root.media_type.0));
        }
        Ok(RuntimeHandle {
            session_id: spec.session_id,
            runtime_id: spec.runtime_id,
            host_id: self.host_id,
            wg_vip: std::net::Ipv6Addr::from([0xfd; 16]),
        })
    }

    async fn resize(&self, _handle: &RuntimeHandle, _vcpus: u32, _memory_bytes: u64) -> FabricResult<()> {
        Ok(())
    }

    async fn checkpoint(&self, _handle: &RuntimeHandle) -> FabricResult<fabric_traits::CheckpointHandle> {
        Ok(fabric_traits::CheckpointHandle {
            checkpoint_id: [0x99; 16],
            cas_root: Digest32([0x88; 32]),
            taken_at_boot: BootTime::now(),
        })
    }

    async fn quiesce(&self, _handle: &RuntimeHandle) -> FabricResult<()> {
        Ok(())
    }
}

#[derive(Default)]
pub struct InMemoryRouteTable {
    entries: Mutex<BTreeMap<EntityId, Vec<ListenerState>>>,
}

#[async_trait]
impl RouteTableSync for InMemoryRouteTable {
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        let resolved = match tuple {
            EndpointTuple::Ip { ip, port, protocol, v6only } => EndpointTuple::Ip {
                ip,
                port: if port_zero && port == 0 { 41001 } else { port },
                protocol,
                v6only,
            },
            other => other,
        };
        let mut map = self.entries.lock().await;
        map.entry(entity_id).or_default().push(ListenerState {
            entity_id,
            endpoint: resolved.clone(),
            listen_refcount: 1,
            is_registered_listener: true,
            loopback_scope: LoopbackScope::Isolated,
        });
        Ok(resolved)
    }

    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()> {
        let mut map = self.entries.lock().await;
        let list = map.entry(state.entity_id).or_default();
        list.retain(|x| x.endpoint != state.endpoint);
        if state.listen_refcount > 0 {
            list.push(state);
        }
        Ok(())
    }

    async fn query_endpoint(&self, entity_id: EntityId) -> FabricResult<Vec<ListenerState>> {
        Ok(self.entries.lock().await.get(&entity_id).cloned().unwrap_or_default())
    }

    async fn invalidate_rejected(&self, entity_id: EntityId, endpoint: EndpointTuple) -> FabricResult<()> {
        if let Some(list) = self.entries.lock().await.get_mut(&entity_id) {
            list.retain(|x| x.endpoint != endpoint);
        }
        Ok(())
    }
}

/// Signing host known to a ledger under test, with the owner the ledger has on record for it.
#[derive(Clone)]
pub struct LedgerParty {
    pub signing_key: SigningKey,
    pub owner: Option<PrincipalId>,
}

impl LedgerParty {
    pub fn host_id(&self) -> HostId {
        HostId(self.signing_key.verifying_key().to_bytes())
    }
}

/// Last accepted `(seq, chain_hash)` of each `(provider_host_id, workload_id)` receipt chain.
type ReceiptChainTips = BTreeMap<(HostId, [u8; 16]), (u64, Digest32)>;

/// Reference `UsageLedger` with no caps, WAL or physical bounds: only the rules every implementation shares.
pub struct InMemoryUsageLedger {
    parties: BTreeMap<HostId, LedgerParty>,
    balances: Mutex<BTreeMap<(HostId, HostId), i64>>,
    chains: Mutex<ReceiptChainTips>,
}

impl InMemoryUsageLedger {
    pub fn new(parties: impl IntoIterator<Item = LedgerParty>) -> Self {
        Self {
            parties: parties.into_iter().map(|party| (party.host_id(), party)).collect(),
            balances: Mutex::default(),
            chains: Mutex::default(),
        }
    }

    fn owner(&self, host: HostId, claimed: Option<&PrincipalId>) -> FabricResult<Option<&PrincipalId>> {
        let recorded = self.parties.get(&host).and_then(|party| party.owner.as_ref());
        match (recorded, claimed) {
            (Some(recorded), Some(claimed)) if recorded != claimed => {
                Err(FabricError::Denied("receipt names another owner".into()))
            }
            (Some(recorded), Some(_)) => Ok(Some(recorded)),
            _ => Ok(None),
        }
    }
}

#[async_trait]
impl UsageLedger for InMemoryUsageLedger {
    async fn record_window_receipt(&self, envelope: CoseSignEnvelope) -> FabricResult<()> {
        let keys = self
            .parties
            .iter()
            .map(|(id, party)| (*id, party.signing_key.verifying_key()))
            .collect();
        let signers = envelope.verify_ed25519_all(&keys, &[], USAGE_RECEIPT_AAD)?;
        let receipt: UsageReceipt = minicbor::decode(&envelope.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode UsageReceipt: {e}")))?;
        receipt.validate_invariants()?;
        let provider = receipt.provider_host_id;
        let consumer = match signers.as_slice() {
            [a, b] if *a == provider && *b != provider => *b,
            [a, b] if *b == provider && *a != provider => *a,
            _ => return Err(FabricError::Denied("receipt is not bilaterally signed".into())),
        };

        let mut chains = self.chains.lock().await;
        let chain = (provider, receipt.workload_id);
        let (last_seq, last_hash) =
            chains.get(&chain).copied().unwrap_or((0, UsageReceipt::CHAIN_START));
        if (receipt.receipt_seq, receipt.prev_receipt_hash) != (last_seq + 1, last_hash) {
            return Err(FabricError::InvalidState("receipt does not extend its chain".into()));
        }
        let units = i64::try_from(receipt.mintable_units(
            self.owner(provider, receipt.provider_owner_principal.as_ref())?,
            self.owner(consumer, receipt.consumer_root_owner_principal())?,
        )?)
        .map_err(|_| FabricError::Denied("receipt units exceed the ledger range".into()))?;

        chains.insert(chain, (receipt.receipt_seq, receipt.chain_hash()?));
        let mut balances = self.balances.lock().await;
        *balances.entry((provider, consumer)).or_insert(0) += units;
        *balances.entry((consumer, provider)).or_insert(0) -= units;
        Ok(())
    }

    async fn counter_sign_receipt(
        &self,
        receipt: &UsageReceipt,
        counter_signer: HostId,
    ) -> FabricResult<CoseSignEnvelope> {
        receipt.validate_invariants()?;
        let key = |host: HostId| {
            self.parties
                .get(&host)
                .map(|party| (host, &party.signing_key))
                .ok_or_else(|| FabricError::NotFound("signing key missing".into()))
        };
        let payload = minicbor::to_vec(receipt)
            .map_err(|e| fabric_schema::SchemaError::CborEncode(e.to_string()))?;
        Ok(CoseSignEnvelope::sign_ed25519_multi(
            &[key(receipt.provider_host_id)?, key(counter_signer)?],
            Some(USAGE_RECEIPT_CONTENT_TYPE),
            payload,
            USAGE_RECEIPT_AAD,
        )?)
    }

    async fn commit_balance_checkpoint(
        &self,
        envelope: CoseSignEnvelope,
    ) -> FabricResult<()> {
        let checkpoint: BalanceCheckpoint = minicbor::decode(&envelope.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode BalanceCheckpoint: {e}")))?;
        let (creditor, debtor) = (checkpoint.creditor_host, checkpoint.debtor_host);
        let keys = self.parties.iter().map(|(id, party)| (*id, party.signing_key.verifying_key())).collect();
        envelope.verify_ed25519_all(&keys, &[creditor, debtor], BALANCE_CHECKPOINT_AAD)?;
        if self.query_balance(creditor, debtor).await? != checkpoint.net_balance_units {
            return Err(FabricError::Denied("the checkpoint states another balance".into()));
        }
        Ok(())
    }

    async fn settle_storage_byte_hours(
        &self,
        settlement: fabric_schema::cose::StorageSettlementReceipt,
    ) -> FabricResult<()> {
        let (storer, data_host) = (settlement.storer_host_id, settlement.owner_host_id);
        if storer == data_host {
            return Err(FabricError::Denied("a host cannot settle storage with itself".into()));
        }
        // The receipt names hosts, so the owners are the ones this ledger has on record.
        let owner = |host: HostId| self.parties.get(&host).and_then(|party| party.owner.as_ref());
        let units = i64::try_from(settlement.mintable_units(owner(storer), owner(data_host)))
            .map_err(|_| FabricError::Denied("settlement units exceed the ledger range".into()))?;
        let mut balances = self.balances.lock().await;
        *balances.entry((storer, data_host)).or_insert(0) += units;
        *balances.entry((data_host, storer)).or_insert(0) -= units;
        Ok(())
    }

    async fn query_balance(&self, a: HostId, b: HostId) -> FabricResult<i64> {
        Ok(*self.balances.lock().await.get(&(a, b)).unwrap_or(&0))
    }

    async fn check_bilateral_and_debit_caps(&self, a: HostId, b: HostId, delta: i64) -> FabricResult<bool> {
        let cur = self.query_balance(a, b).await?;
        Ok(cur.saturating_add(delta).abs() <= 10_000_000)
    }
}

pub fn conformance_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("conformance")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::VerifyingKey;
    use fabric_schema::cose::{
        CapabilityToken, CapabilityVerifier, CoseProtectedHeader, HandleRecord, PeerAdvert, PeeringGrant, RevocationEntry,
        VerificationContext,
    };
    use fabric_schema::identity::EndpointRecord;
    use fabric_schema::resources::all_core_metric_descriptors;
    use fabric_schema::runtime::MediaType;

    fn assert_canonical<T>(name: &str, bytes: &[u8])
    where
        T: for<'b> minicbor::Decode<'b, ()> + minicbor::Encode<()>,
    {
        let value: T = minicbor::decode(bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(minicbor::to_vec(&value).unwrap(), bytes, "{name} is not the canonical encoding");
    }

    /// The committed vectors are what `fabric-schema` emits, so a wire change without `xtask emit-vectors` fails here.
    #[test]
    fn golden_vectors_are_the_canonical_encoding() {
        fn load<T: serde::de::DeserializeOwned>(file: &str) -> T {
            serde_json::from_str(&fs::read_to_string(conformance_dir().join(file)).unwrap()).unwrap()
        }

        let ula: UlaIdentityVectors = load("ula_identity.json");
        assert_canonical::<EndpointRecord>("endpoint_record", &decode_hex_vec(&ula.endpoint_record_cbor_hex));

        let cose: CoseEnvelopeVectors = load("cose_envelopes.json");
        for (name, vector) in [
            ("root_cap", &cose.root_cap_cose1_cbor_hex),
            ("child_cap", &cose.child_cap_cose1_cbor_hex),
        ] {
            assert_canonical::<CoseSign1Envelope>(name, &decode_hex_vec(vector));
            let envelope: CoseSign1Envelope = minicbor::decode(&decode_hex_vec(vector)).unwrap();
            assert_canonical::<CapabilityToken>(name, &envelope.payload);
            assert_canonical::<CoseProtectedHeader>(name, &envelope.protected_bytes);
        }
        assert_canonical::<PeerAdvert>("peer_advert", &decode_hex_vec(&cose.peer_advert_cbor_hex));
        assert_canonical::<RevocationEntry>("revocation", &decode_hex_vec(&cose.revocation_cbor_hex));
        assert_canonical::<HandleRecord>("handle_record", &decode_hex_vec(&cose.handle_record_cbor_hex));
        assert_canonical::<PeeringGrant>("peering_grant", &decode_hex_vec(&cose.peering_grant_cbor_hex));
        let receipt = &cose.usage_receipt_cosesign_cbor_hex;
        assert_canonical::<CoseSignEnvelope>("usage_receipt", &decode_hex_vec(receipt));
        let envelope: CoseSignEnvelope = minicbor::decode(&decode_hex_vec(receipt)).unwrap();
        assert_canonical::<UsageReceipt>("usage_receipt", &envelope.payload);

        let lease: LeaseFencingVectors = load("lease_fencing.json");
        assert_canonical::<LeaseRecord>("lease", &decode_hex_vec(&lease.lease_cbor_hex));
        assert_canonical::<RootRefRecord>("root_ref", &decode_hex_vec(&lease.root_ref_cbor_hex));

        let stack: StackDagVectors = load("stack_dag.json");
        assert_canonical::<StackReleaseSpec>("stack", &decode_hex_vec(&stack.stack_cbor_hex));
        assert_canonical::<StackReleaseSpec>("stack_fork_stripped", &decode_hex_vec(&stack.fork_stripped_cbor_hex));
    }

    #[test]
    fn golden_vectors_decode_and_verify() {
        let dir = conformance_dir();

        // 1. ULA / Identity vector
        let ula: UlaIdentityVectors =
            serde_json::from_str(&fs::read_to_string(dir.join("ula_identity.json")).unwrap()).unwrap();
        let ep: EndpointRecord = minicbor::decode(&decode_hex_vec(&ula.endpoint_record_cbor_hex)).unwrap();
        assert_eq!(std::net::Ipv6Addr::from(ep.wg_vip).to_string(), ula.wg_vip);

        // 2. COSE vector (8 obligations + COSE_Sign bilateral UsageReceipt + PeeringGrant)
        let cose: CoseEnvelopeVectors =
            serde_json::from_str(&fs::read_to_string(dir.join("cose_envelopes.json")).unwrap()).unwrap();
        let root_id = HostId(decode_32(&cose.root_host_hex));
        let mid_id = HostId(decode_32(&cose.mid_host_hex));
        let leaf_id = HostId(decode_32(&cose.leaf_host_hex));
        let root_vk = VerifyingKey::from_bytes(&decode_32(&cose.root_verifying_key_hex)).unwrap();
        let mid_vk = VerifyingKey::from_bytes(&decode_32(&cose.mid_verifying_key_hex)).unwrap();
        let leaf_vk = VerifyingKey::from_bytes(&decode_32(&cose.leaf_verifying_key_hex)).unwrap();

        let mut trusted = BTreeMap::new();
        trusted.insert(root_id, root_vk);
        trusted.insert(mid_id, mid_vk);
        trusted.insert(leaf_id, leaf_vk);

        let root_env: CoseSign1Envelope =
            minicbor::decode(&decode_hex_vec(&cose.root_cap_cose1_cbor_hex)).unwrap();
        let child_env: CoseSign1Envelope =
            minicbor::decode(&decode_hex_vec(&cose.child_cap_cose1_cbor_hex)).unwrap();

        let mut verifier = CapabilityVerifier::new();
        let ctx = VerificationContext {
            now_ms: 10_000,
            max_clock_skew_ms: 500,
            expected_audience: "fabric/lease-fs",
            presenter_id: leaf_id,
            target_region: Some("uk-lon"),
            trusted_keys: &trusted,
            revoked_token_ids: &BTreeSet::new(),
            external_aad: b"fabric-track0",
        };
        let leaf = verifier.verify_chain(&[&root_env, &child_env], &ctx).unwrap();
        assert_eq!(leaf.charging_chain, vec![root_id, mid_id]);

        let _: PeerAdvert = minicbor::decode(&decode_hex_vec(&cose.peer_advert_cbor_hex)).unwrap();
        let _: RevocationEntry = minicbor::decode(&decode_hex_vec(&cose.revocation_cbor_hex)).unwrap();
        let _: HandleRecord = minicbor::decode(&decode_hex_vec(&cose.handle_record_cbor_hex)).unwrap();

        let receipt_env: CoseSignEnvelope =
            minicbor::decode(&decode_hex_vec(&cose.usage_receipt_cosesign_cbor_hex)).unwrap();
        receipt_env
            .verify_ed25519_all(&trusted, &[mid_id, leaf_id], USAGE_RECEIPT_AAD)
            .unwrap();
        let receipt: UsageReceipt = minicbor::decode(&receipt_env.payload).unwrap();
        receipt.validate_invariants().unwrap();

        let grant: PeeringGrant = minicbor::decode(&decode_hex_vec(&cose.peering_grant_cbor_hex)).unwrap();
        grant.validate(5_000).unwrap();

        // 3. Lease / Fencing vector
        let lv: LeaseFencingVectors =
            serde_json::from_str(&fs::read_to_string(dir.join("lease_fencing.json")).unwrap()).unwrap();
        assert!(lv.high_fence > lv.low_fence);
        let lease: LeaseRecord = minicbor::decode(&decode_hex_vec(&lv.lease_cbor_hex)).unwrap();
        lease.validate(&lv.default_policy).unwrap();
        let root_ref: RootRefRecord = minicbor::decode(&decode_hex_vec(&lv.root_ref_cbor_hex)).unwrap();
        assert!(root_ref.can_reclaim_unreferenced_chunks(BootTime::from_millis(25_000)));

        // 4. Schema Metrics vector
        let sm: SchemaMetricVectors =
            serde_json::from_str(&fs::read_to_string(dir.join("schema_metrics.json")).unwrap()).unwrap();
        let declared = all_core_metric_descriptors();
        assert_eq!(sm.descriptor_count, sm.descriptors.len());
        assert_eq!(
            sm.descriptors.len(),
            declared.len(),
            "schema_metrics.json is stale: regenerate it with `xtask emit-vectors`"
        );
        for (index, (committed, source)) in sm.descriptors.iter().zip(&declared).enumerate() {
            let at = format!("descriptor {index} ({}) is stale: regenerate it with `xtask emit-vectors`", source.metric_name);
            assert_eq!(committed.field_name, source.field_name, "{at}: field_name");
            assert_eq!(committed.metric_name, source.metric_name, "{at}: metric_name");
            assert_eq!(committed.unit, source.unit, "{at}: unit");
            assert_eq!(committed.polarity, source.polarity, "{at}: polarity");
            assert_eq!(committed.window_ms, source.window_ms, "{at}: window_ms");
            assert_eq!(committed.freshness_ttl_ms, source.freshness_ttl_ms, "{at}: freshness_ttl_ms");
            assert_eq!(committed.source_class, source.source_class, "{at}: source_class");
            assert_eq!(committed.delta_publish, source.delta_publish, "{at}: delta_publish");
            assert_eq!(
                committed.exemplar_attribute.as_deref(),
                source.exemplar_attribute,
                "{at}: exemplar_attribute"
            );
        }
        assert!(sm.deadband_0_05_skip_delta_0_02);
        assert!(sm.deadband_0_05_emit_delta_0_06);

        // 5. StackRelease DAG vector
        let sv: StackDagVectors =
            serde_json::from_str(&fs::read_to_string(dir.join("stack_dag.json")).unwrap()).unwrap();
        assert_eq!(sv.topo_order, vec!["postgres", "trainer"]);
        let stack: StackReleaseSpec = minicbor::decode(&decode_hex_vec(&sv.stack_cbor_hex)).unwrap();
        assert_eq!(stack.validate_acyclic().unwrap(), sv.topo_order);
        let stripped: StackReleaseSpec =
            minicbor::decode(&decode_hex_vec(&sv.fork_stripped_cbor_hex)).unwrap();
        assert!(stripped.nodes[1].extra.is_empty());
    }

    #[tokio::test]
    async fn frozen_17_trait_contracts_behave_consistently() {
        let cas = InMemoryCasLeaseStore::default();
        let root = ArtifactRoot {
            root_hash: [0x11; 32],
            media_type: MediaType(MediaType::UNIKRAFT_KERNEL_ELF.into()),
            size_bytes: 512,
            manifest_cbor: vec![1, 2],
            boot_payload: None,
            extra: BTreeMap::new(),
        };
        let pinned = cas.pin_cas_pack(&root, 10_000).await.unwrap();
        assert_eq!(cas.fetch_range(pinned, 0, 16).await.unwrap().len(), 16);

        let lease = LeaseRecord {
            lease_id: [1u8; 16],
            target_kind: fabric_schema::lease::TargetKind::Volume,
            owner_host_id: HostId([2u8; 32]),
            membership_epoch: 1,
            lease_ttl_ms: 5_000,
            fencing_token: FencingToken::new(1, 2),
            issued_at_boot: BootTime::now(),
            deadline_boot: BootTime::now().saturating_add_ms(5_000),
            local_epoch_e_expiry_ms: 5_000,
            extra: BTreeMap::new(),
        };
        let commit = cas.commit_extents_fenced(&lease, &[(0, vec![9])]).await.unwrap();
        assert!(commit.applied_fence > lease.fencing_token);
        assert!(matches!(
            cas.advance_fence(lease.lease_id, FencingToken::new(1, 1)).await,
            Err(FabricError::StaleFence { .. })
        ));

        let kvm_rt = MockExecutionRuntime::new(
            RuntimeId::CORE_KVM,
            MediaType::UNIKRAFT_KERNEL_ELF,
            StatePresenterKind::VmAttach,
            LivenessAndIdleSource::HostFlowAndProxy,
        );
        let pytorch_rt = MockExecutionRuntime::new(
            "ext.acme/pytorch",
            "application/vnd.acme.pytorch-bundle",
            StatePresenterKind::CasDirect,
            LivenessAndIdleSource::RuntimeReported,
        );

        let kvm_handle = kvm_rt
            .claim(RuntimeClaimSpec {
                session_id: [3u8; 16],
                entity_id: EntityId([4u8; 32]),
                runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
                artifact_root: root.clone(),
                presenter_kind: StatePresenterKind::VmAttach,
                liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
                attestation_profile: AttestationProfile::SignedArtifactOnly,
                vcpus: 1,
                memory_bytes: 64 * 1024 * 1024,
                extra: BTreeMap::new(),
            })
            .await
            .unwrap();
        assert_eq!(kvm_handle.runtime_id.as_str(), RuntimeId::CORE_KVM);
        assert_eq!(pytorch_rt.capabilities().runtime_id.as_str(), "ext.acme/pytorch");

        let route = InMemoryRouteTable::default();
        let bound = route
            .publish_bind(
                EntityId([5u8; 32]),
                EndpointTuple::Ip {
                    ip: std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                    port: 0,
                    protocol: "tcp".into(),
                    v6only: false,
                },
                true,
            )
            .await
            .unwrap();
        assert!(matches!(bound, EndpointTuple::Ip { port: 41001, .. }));

        let quorum = InMemoryQuorumStore::default();
        assert!(quorum.break_glass_recover(3, 5).await.unwrap().recovered_shares == 3);
    }
}
