//! Storage leases, fencing tokens, `RootRef` sequential GC epochs, and Tier A
//! `StackReleaseSpec` DAG validation, HRW owner ranking, and secret fork-stripping.

use crate::SchemaError;
use crate::clock::{BootTime, LeaseTimingPolicy};
use crate::identity::HostId;
use crate::runtime::{ArtifactRoot, RuntimeId};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Canonical 32-byte digest wrapper ensuring CBOR `bstr` encoding inside collections/options.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct Digest32(#[cbor(with = "minicbor::bytes")] pub [u8; 32]);

/// Target object protected by a lease record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode)]
pub enum TargetKind {
    #[n(0)]
    ComputeSession,
    #[n(1)]
    Volume,
    #[n(2)]
    DeviceLease,
    #[n(3)]
    RootCheckpoint,
    #[n(4)]
    StackRelease,
    #[n(5)]
    ServiceEndpoint,
    #[n(6)]
    Custom(#[n(0)] String),
}

/// Strictly monotonic `(persisted_gen, seq)` fencing token anchored by host `fsync()`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(map)]
pub struct FencingToken {
    /// Host persistence generation incremented strictly across `fsync()` boundaries.
    #[n(1)]
    pub persisted_gen: u64,
    /// Monotonic sequence number within `persisted_gen`.
    #[n(2)]
    pub seq: u64,
}

impl FencingToken {
    #[inline]
    pub const fn new(persisted_gen: u64, seq: u64) -> Self {
        Self { persisted_gen, seq }
    }

    /// Return the next fence token strictly greater than `self`.
    #[inline]
    pub fn next_seq(self) -> Result<Self, SchemaError> {
        self.seq
            .checked_add(1)
            .map(|seq| Self {
                persisted_gen: self.persisted_gen,
                seq,
            })
            .ok_or(SchemaError::SequenceOverflow)
    }
}

/// Uniform lease record exchanged across storage, compute, devices, and quorum endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct LeaseRecord {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub lease_id: [u8; 16],
    #[n(2)]
    pub target_kind: TargetKind,
    #[n(3)]
    pub owner_host_id: HostId,
    #[n(4)]
    pub membership_epoch: u64,
    #[n(5)]
    pub lease_ttl_ms: u64,
    #[n(6)]
    pub fencing_token: FencingToken,
    #[n(7)]
    pub issued_at_boot: BootTime,
    #[n(8)]
    pub deadline_boot: BootTime,
    #[n(9)]
    pub local_epoch_e_expiry_ms: u64,
    #[cbor(n(10), with = "crate::extension_bag")]
    pub extra: BTreeMap<String, Vec<u8>>,
}

impl LeaseRecord {
    /// Validate TTL bounds and deadline consistency against `policy`.
    pub fn validate(&self, policy: &LeaseTimingPolicy) -> Result<(), SchemaError> {
        let max_allowed_deadline = policy.client_deadline(self.issued_at_boot, self.lease_ttl_ms)?;
        if self.deadline_boot > max_allowed_deadline {
            return Err(SchemaError::InvalidLeaseTtl {
                requested_ms: self.deadline_boot.saturating_sub_ms(self.issued_at_boot),
                max_ms: policy.t_max_ms,
            });
        }
        Ok(())
    }

    /// Return `true` if `now` is strictly before `deadline_boot`.
    #[inline]
    pub const fn is_active_at(&self, now: BootTime) -> bool {
        now.as_millis() < self.deadline_boot.as_millis()
    }
}

/// Sequential `RootRef` fold record tracking safe `G_cleared + 2` CAS garbage collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct RootRefRecord {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub root_id: [u8; 16],
    #[n(2)]
    pub cas_root: Digest32,
    #[n(3)]
    pub gc_epoch: u64,
    #[n(4)]
    pub g_commit: u64,
    #[n(5)]
    pub g_cleared: u64,
    #[n(6)]
    pub write_epoch: u64,
    #[n(7)]
    pub folded_roots: Vec<Digest32>,
    #[n(8)]
    pub storage_roll_epoch: u64,
    #[n(9)]
    pub active_rolled_c1_signed: bool,
    #[n(10)]
    pub barrier_cleared: bool,
    #[n(11)]
    pub amnesia_until_boot: BootTime,
}

impl RootRefRecord {
    /// The record called `root_id` that pins nothing yet.
    pub fn new(root_id: [u8; 16]) -> Self {
        Self {
            root_id,
            cas_root: digest_of(&[]),
            gc_epoch: 0,
            g_commit: 0,
            g_cleared: 0,
            write_epoch: 0,
            folded_roots: Vec::new(),
            storage_roll_epoch: 0,
            active_rolled_c1_signed: false,
            barrier_cleared: false,
            amnesia_until_boot: BootTime::from_millis(0),
        }
    }

    /// The record that follows this one to pin `roots` and nothing else, or `None` if this one does that.
    pub fn followed_by(&self, roots: BTreeSet<Digest32>) -> Option<Self> {
        let folded_roots: Vec<Digest32> = roots.into_iter().collect();
        if folded_roots == self.folded_roots {
            return None;
        }
        let commit = self.gc_epoch + 1;
        Some(Self {
            cas_root: digest_of(&folded_roots),
            gc_epoch: commit,
            g_commit: commit,
            write_epoch: self.write_epoch + 1,
            folded_roots,
            // What this record unpins is reclaimed once a barrier has passed that began after it.
            barrier_cleared: false,
            ..self.clone()
        })
    }

    /// This record once a barrier has passed that began after it was written. Everyone who went by an earlier record has ended then, so only this one still pins anything.
    pub fn after_barrier(self) -> Self {
        Self { barrier_cleared: true, g_cleared: self.gc_epoch.saturating_sub(2), ..self }
    }

    /// Enforce the `gc_epoch >= G_cleared + 2` + `barrier_cleared` + `amnesia_until_boot` safety gate.
    pub fn can_reclaim_unreferenced_chunks(&self, now: BootTime) -> bool {
        self.barrier_cleared
            && self.gc_epoch >= self.g_cleared.saturating_add(2)
            && now.as_millis() >= self.amnesia_until_boot.as_millis()
    }
}

fn digest_of(roots: &[Digest32]) -> Digest32 {
    let mut hasher = blake3::Hasher::new();
    for root in roots {
        hasher.update(&root.0);
    }
    Digest32(*hasher.finalize().as_bytes())
}

/// Policy controlling stateful volume behavior during `StackRelease` upgrades/rollbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum VolumeRollbackPolicy {
    #[n(0)]
    RollbackWithStack,
    #[n(1)]
    RetainAcrossRollout,
    #[n(2)]
    SnapshotBeforeCutover,
}

/// Secret handling rule across session forks vs live rollouts (`vault_secret_ref` fork-stripping).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum SecretHandlingPolicy {
    #[n(0)]
    ForkStrip,
    #[n(1)]
    ExplicitRebind,
}

/// Tier A runtime-neutral node in a Helm-like dependent service/workload stack DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct StackNodeSpec {
    #[n(1)]
    pub node_id: String,
    #[n(2)]
    pub runtime_id: RuntimeId,
    #[n(3)]
    pub artifact_root: ArtifactRoot,
    #[n(4)]
    pub replicas: u32,
    #[n(5)]
    pub volume_rollback: VolumeRollbackPolicy,
    #[n(6)]
    pub secret_policy: SecretHandlingPolicy,
    #[cbor(n(7), with = "crate::extension_bag")]
    pub extra: BTreeMap<String, Vec<u8>>,
}

/// Directed dependency edge (`from_node` must satisfy `ready_condition` before `to_node` starts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct StackEdgeSpec {
    #[n(1)]
    pub from_node: String,
    #[n(2)]
    pub to_node: String,
    #[n(3)]
    pub ready_condition: String,
}

/// Tier A atomic `StackRelease` DAG submitted to `QuorumStore::admit_stack_release()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct StackReleaseSpec {
    #[n(1)]
    pub stack_id: String,
    #[n(2)]
    pub release_epoch: u64,
    #[n(3)]
    pub membership_epoch: u64,
    #[n(4)]
    pub nodes: Vec<StackNodeSpec>,
    #[n(5)]
    pub edges: Vec<StackEdgeSpec>,
}

impl StackReleaseSpec {
    /// Key prefix stripped automatically when cloning/forking under `SecretHandlingPolicy::ForkStrip`.
    pub const VAULT_SECRET_REF_KEY_PREFIX: &'static str = "vault_secret_ref";

    /// Validate uniqueness of node IDs, edge endpoints, and DAG acyclicity, returning topological start order.
    pub fn validate_acyclic(&self) -> Result<Vec<String>, SchemaError> {
        let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

        for node in &self.nodes {
            if indegree.contains_key(node.node_id.as_str()) {
                return Err(SchemaError::DuplicateStackNode(node.node_id.clone()));
            }
            indegree.insert(node.node_id.as_str(), 0);
            adj.insert(node.node_id.as_str(), Vec::new());
        }

        for edge in &self.edges {
            if edge.from_node == edge.to_node {
                return Err(SchemaError::StackCycleDetected {
                    node: edge.from_node.clone(),
                });
            }
            if !indegree.contains_key(edge.from_node.as_str()) {
                return Err(SchemaError::UnknownStackNode(edge.from_node.clone()));
            }
            if !indegree.contains_key(edge.to_node.as_str()) {
                return Err(SchemaError::UnknownStackNode(edge.to_node.clone()));
            }
            adj.get_mut(edge.from_node.as_str())
                .expect("validated node")
                .push(edge.to_node.as_str());
            *indegree.get_mut(edge.to_node.as_str()).expect("validated node") += 1;
        }

        let mut queue: VecDeque<&str> = indegree
            .iter()
            .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
            .collect();
        let mut sorted_set: BTreeSet<&str> = queue.iter().copied().collect();
        let mut order = Vec::with_capacity(self.nodes.len());

        // Deterministic lexical order among zero-indegree nodes.
        while let Some(u) = queue.pop_front() {
            order.push(u.to_string());
            if let Some(neighbors) = adj.get(u) {
                for &v in neighbors {
                    let deg = indegree.get_mut(v).expect("validated node");
                    *deg -= 1;
                    if *deg == 0 && sorted_set.insert(v) {
                        queue.push_back(v);
                    }
                }
            }
        }

        if order.len() != self.nodes.len() {
            let cycle_node = indegree
                .into_iter()
                .find(|&(_, deg)| deg > 0)
                .map(|(id, _)| id.to_string())
                .unwrap_or_default();
            return Err(SchemaError::StackCycleDetected { node: cycle_node });
        }

        Ok(order)
    }

    /// Deterministically select the orchestrating host via `HRW(stack_id, membership_epoch)`.
    pub fn hrw_owner(&self, candidates: &[HostId]) -> Option<HostId> {
        let mut best: Option<(u64, HostId)> = None;
        for &host in candidates {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"fabric/hrw_stack");
            hasher.update(self.stack_id.as_bytes());
            hasher.update(&self.membership_epoch.to_le_bytes());
            hasher.update(&host.0);
            let digest = hasher.finalize();
            let score = u64::from_le_bytes(digest.as_bytes()[0..8].try_into().expect("8 bytes"));
            match best {
                None => best = Some((score, host)),
                Some((best_score, best_host)) => {
                    if score > best_score || (score == best_score && host < best_host) {
                        best = Some((score, host));
                    }
                }
            }
        }
        best.map(|(_, host)| host)
    }

    /// Produce a cloned release specification with `vault_secret_ref*` entries stripped on nodes
    /// governed by `SecretHandlingPolicy::ForkStrip`.
    pub fn cloned_with_fork_strip(&self) -> Self {
        let mut cloned = self.clone();
        for node in &mut cloned.nodes {
            if node.secret_policy == SecretHandlingPolicy::ForkStrip {
                node.extra
                    .retain(|k, _| !k.starts_with(Self::VAULT_SECRET_REF_KEY_PREFIX));
                node.artifact_root
                    .extra
                    .retain(|k, _| !k.starts_with(Self::VAULT_SECRET_REF_KEY_PREFIX));
            }
        }
        cloned
    }
}
