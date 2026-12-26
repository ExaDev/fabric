#![forbid(unsafe_code)]
//! Tier A control-plane quorum consensus (`ControlQuorum`) implementing
//! [`QuorumStore`] and [`AttestationVerifier`].
//!
//! Enforces `(N / 2) + 1` majority voter quorum, `StackRelease` DAG admission,
//! 0-RTT capability chain verification (Obligations 1–8), Ed25519 boot quote /
//! SPDM verification gating KEK release, and `ClockSourceKind::QuorumSynchronizedFallback`
//! consensus clock/entropy stamping using `CLOCK_BOOTTIME` (`BootTime`).

pub mod key_agreement;
pub mod machine_ownership;
pub mod principals;
pub mod route_table;
pub mod sealed;
pub mod stack_catalogue;
pub mod stack_release;
pub mod vault;
pub mod zero_trust;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::clock::{BootTime, ClockSourceKind};
use fabric_schema::cose::{CapabilityToken, CapabilityVerifier, CoseSign1Envelope, CoseSignEnvelope, VerificationContext};
use fabric_schema::identity::{EntityId, HostId, MachineOwnership, MemberId};
use fabric_schema::lease::{Digest32, RootRefRecord, StackReleaseSpec};
use fabric_schema::ownership::PrincipalKeyset;
use fabric_schema::route::ListenerUpdate;
use fabric_schema::runtime::AttestationProfile;
use fabric_traits::{
    AttestationVerifier, EndpointTuple, FabricError, FabricResult, ListenerState, QuorumClockStamp,
    QuorumStore, RecoveryStatus, RouteTableSync,
};
use minicbor::{Decode, Encode};

use crate::machine_ownership::MachineOwnershipRegistry;
use crate::sealed::{Between, EncryptedMessage};

/// What the signature of a capability token is bound to besides the token.
const CAPABILITY_AAD: &[u8] = b"fabric-cap";

/// Sign `token` with `key`, which is the one of its issuer.
pub fn sign_capability(key: &SigningKey, token: &CapabilityToken) -> FabricResult<CoseSign1Envelope> {
    let payload = minicbor::to_vec(token)
        .map_err(|e| FabricError::InvalidState(format!("encode a capability token: {e}")))?;
    Ok(CoseSign1Envelope::sign_ed25519(key, token.issuer_id, None, payload, CAPABILITY_AAD)?)
}

/// Signed CBOR payload inside a hardware/worker boot attestation quote.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct BootQuotePayload {
    #[n(1)]
    pub host_id: HostId,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub nonce: [u8; 32],
    #[n(3)]
    pub profile_kind: String,
    #[n(4)]
    pub measurements_digest: Digest32,
    /// Public half of a [`sealed::MessageKey`] that the guest made for this quote, which a released key is encrypted to.
    #[cbor(n(5), with = "minicbor::bytes")]
    pub ephemeral_public_key: Vec<u8>,
}

#[derive(Debug)]
struct QuorumState {
    local_host_id: HostId,
    voters: Vec<HostId>,
    offline_voters: BTreeSet<HostId>,
    voter_boot_clocks: BTreeMap<HostId, BootTime>,
    trusted_keys: BTreeMap<HostId, VerifyingKey>,
    revoked_token_ids: BTreeSet<[u8; 16]>,
    active_nonces: BTreeMap<HostId, [u8; 32]>,
    /// The challenge that the next enrolment of each host answers. An attestation nonce is separate, so neither replaces the other.
    enrolment_challenges: BTreeMap<HostId, [u8; 32]>,
    verified_quotes: BTreeMap<HostId, [u8; 32]>,
    revoked_hosts: BTreeSet<HostId>,
    admitted_stacks: BTreeMap<(String, u64), Vec<String>>,
    pinned_stacks: BTreeSet<(String, u64)>,
    pinned_templates: BTreeMap<String, Digest32>,
    root_refs: Vec<RootRefRecord>,
    ownership_epochs: BTreeMap<MemberId, u64>,
    global_ownership_epoch: u64,
    max_clock_skew_ms: u64,
    clock_override_ms: Option<u64>,
    route_table: route_table::QuorumRouteTable,
    stack_rollout: stack_release::StackRolloutController,
}

impl QuorumState {
    /// Forget everything that lets `host_id` attest or sign, and refuse it from now on.
    fn distrust(&mut self, host_id: HostId) {
        self.revoked_hosts.insert(host_id);
        self.trusted_keys.remove(&host_id);
        self.active_nonces.remove(&host_id);
        self.enrolment_challenges.remove(&host_id);
        self.verified_quotes.remove(&host_id);
    }

    /// Check a boot quote, which answers the challenge `nonce` that its host was issued last.
    fn accept_boot_quote(&mut self, quote_cbor: &[u8], nonce: &[u8; 32]) -> FabricResult<BootQuotePayload> {
        let env: CoseSign1Envelope = minicbor::decode(quote_cbor)
            .map_err(|e| FabricError::Denied(format!("decode quote COSE_Sign1: {e}")))?;
        let payload: BootQuotePayload = minicbor::decode(&env.payload)
            .map_err(|e| FabricError::Denied(format!("decode BootQuotePayload: {e}")))?;
        let vk = self
            .trusted_keys
            .get(&payload.host_id)
            .ok_or_else(|| FabricError::Denied("untrusted host signing key on quote".into()))?;
        env.verify_ed25519(vk, b"fabric-boot-quote")?;

        if payload.nonce != *nonce {
            return Err(FabricError::Denied("boot quote nonce mismatch".into()));
        }
        if self.active_nonces.get(&payload.host_id) != Some(nonce) {
            return Err(FabricError::Denied("boot quote nonce stale or never issued".into()));
        }
        self.verified_quotes.insert(payload.host_id, *nonce);
        Ok(payload)
    }
}

/// Tier A N-node quorum consensus & attestation verifier (`QuorumStore` + `AttestationVerifier`).
#[derive(Debug)]
pub struct ControlQuorum {
    inner: Mutex<QuorumState>,
}

impl ControlQuorum {
    /// Construct a quorum control instance across `voters` (requiring `(N / 2) + 1` online).
    pub fn new(
        local_host_id: HostId,
        voters: Vec<HostId>,
        trusted_keys: BTreeMap<HostId, VerifyingKey>,
    ) -> Self {
        let mut voter_boot_clocks = BTreeMap::new();
        let initial_boot = BootTime::from_millis(1_000);
        for v in &voters {
            voter_boot_clocks.insert(*v, initial_boot);
        }
        Self {
            inner: Mutex::new(QuorumState {
                local_host_id,
                voters,
                offline_voters: BTreeSet::new(),
                voter_boot_clocks,
                trusted_keys,
                revoked_token_ids: BTreeSet::new(),
                active_nonces: BTreeMap::new(),
                enrolment_challenges: BTreeMap::new(),
                verified_quotes: BTreeMap::new(),
                revoked_hosts: BTreeSet::new(),
                admitted_stacks: BTreeMap::new(),
                pinned_stacks: BTreeSet::new(),
                pinned_templates: BTreeMap::new(),
                root_refs: Vec::new(),
                ownership_epochs: BTreeMap::new(),
                global_ownership_epoch: 1,
                max_clock_skew_ms: 5_000,
                clock_override_ms: None,
                route_table: route_table::QuorumRouteTable::default(),
                stack_rollout: stack_release::StackRolloutController::default(),
            }),
        }
    }

    /// Partition or heal a control-plane voter node for split-brain/quorum tests.
    pub fn set_voter_offline(&self, voter: HostId, offline: bool) {
        if let Ok(mut g) = self.inner.lock() {
            if offline {
                g.offline_voters.insert(voter);
            } else {
                g.offline_voters.remove(&voter);
            }
        }
    }

    /// Record a peer voter's `CLOCK_BOOTTIME` reading for `QuorumMedian` calculation.
    pub fn record_voter_clock(&self, voter: HostId, boot_time: BootTime) {
        if let Ok(mut g) = self.inner.lock() {
            g.voter_boot_clocks.insert(voter, boot_time);
        }
    }

    /// Override quorum wall/boot timestamp (`now_ms`) deterministically for capability tests.
    pub fn set_now_ms_for_test(&self, now_ms: Option<u64>) {
        if let Ok(mut g) = self.inner.lock() {
            g.clock_override_ms = now_ms;
        }
    }

    /// Verify `chain`, from the root to the token that `presenter` holds, for `audience` at the Unix time `now_ms`, and return that last token. Any issuer in the chain has to be in `trusted_keys`.
    ///
    /// Fails with `Denied` for a chain that breaks an obligation or has a revoked token.
    pub fn verify_capability(
        &self,
        chain: &[CoseSign1Envelope],
        audience: &str,
        presenter: HostId,
        trusted_keys: &BTreeMap<HostId, VerifyingKey>,
        now_ms: u64,
    ) -> FabricResult<CapabilityToken> {
        let g = self.lock_with_majority()?;
        let ctx = VerificationContext {
            now_ms,
            max_clock_skew_ms: g.max_clock_skew_ms,
            expected_audience: audience,
            presenter_id: presenter,
            target_region: None,
            trusted_keys,
            revoked_token_ids: &g.revoked_token_ids,
            external_aad: CAPABILITY_AAD,
        };
        let chain: Vec<&CoseSign1Envelope> = chain.iter().collect();
        CapabilityVerifier::new()
            .verify_chain(&chain, &ctx)
            .map_err(|e| FabricError::Denied(format!("capability token: {e}")))
    }

    /// Revoke a token ID immediately across subsequent `verify_0rtt_proof` and [`Self::verify_capability`] calls.
    pub fn revoke_token(&self, token_id: [u8; 16]) {
        if let Ok(mut g) = self.inner.lock() {
            g.revoked_token_ids.insert(token_id);
        }
    }

    fn check_quorum_online(state: &QuorumState) -> FabricResult<usize> {
        let total = state.voters.len().max(1);
        let online = state
            .voters
            .iter()
            .filter(|v| !state.offline_voters.contains(v))
            .count();
        let required = (total / 2) + 1;
        if online < required {
            return Err(FabricError::InvalidState(format!(
                "control quorum lost: online={online} < majority={required} of {total}"
            )));
        }
        Ok(online)
    }

    /// The state, once a majority of the voters is online.
    fn lock_with_majority(&self) -> FabricResult<MutexGuard<'_, QuorumState>> {
        let g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        Ok(g)
    }

    /// Query the latest committed `RootRefRecord` if present.
    pub fn latest_root_ref(&self) -> Option<RootRefRecord> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.root_refs.last().cloned())
    }

    /// Begin an HRW-leased `StackRelease` upgrade guarded by majority quorum and monotonic `release_epoch`.
    pub fn begin_stack_upgrade(
        &self,
        spec: &StackReleaseSpec,
        candidates: &[HostId],
        now_boot: BootTime,
        local_epoch_e_expiry_ms: u64,
    ) -> FabricResult<stack_release::StackRolloutRecord> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        let rec = g.stack_rollout.begin_upgrade(
            spec,
            candidates,
            now_boot,
            local_epoch_e_expiry_ms,
        )?;
        g.admitted_stacks
            .insert((spec.stack_id.clone(), spec.release_epoch), rec.topo_order.clone());
        Ok(rec)
    }

    /// Make the release that is being rolled out the active one. See [`stack_release::StackRolloutController::commit_upgrade`].
    pub fn commit_stack_upgrade(
        &self,
        stack_id: &str,
        release_epoch: u64,
    ) -> FabricResult<stack_release::StackRolloutRecord> {
        let mut g = self.lock_online()?;
        g.stack_rollout.commit_upgrade(stack_id, release_epoch)
    }

    /// Give up the rollout of `spec`. See [`stack_release::StackRolloutController::abort_upgrade`].
    pub fn abort_stack_upgrade(
        &self,
        spec: &StackReleaseSpec,
    ) -> FabricResult<stack_release::StackRolloutRecord> {
        let mut g = self.lock_online()?;
        let rec = g.stack_rollout.abort_upgrade(spec)?;
        g.admitted_stacks.remove(&(spec.stack_id.clone(), spec.release_epoch));
        Ok(rec)
    }

    /// Whether the release is pinned in `RootRef`.
    pub fn is_stack_release_pinned(&self, stack_id: &str, epoch: u64) -> FabricResult<bool> {
        Ok(self.lock_online()?.pinned_stacks.contains(&(stack_id.to_string(), epoch)))
    }

    /// Forget every release of a stack, with its pins.
    pub(crate) fn forget_stack(&self, stack_id: &str) -> FabricResult<()> {
        let mut g = self.lock_online()?;
        g.admitted_stacks.retain(|(id, _), _| id != stack_id);
        g.pinned_stacks.retain(|(id, _)| id != stack_id);
        g.stack_rollout.forget(stack_id);
        Ok(())
    }

    /// Take over what a control plane stored of a stack: its releases, all of them pinned, and which of them is active.
    pub(crate) fn restore_stack(&self, stack: &stack_catalogue::StackRecord) -> FabricResult<()> {
        let mut g = self.lock_online()?;
        let owner = g.local_host_id;
        for (epoch, spec) in &stack.releases {
            let key = (stack.stack_id.clone(), *epoch);
            g.admitted_stacks.insert(key.clone(), spec.validate_acyclic()?);
            g.pinned_stacks.insert(key);
        }
        g.stack_rollout.restore(stack.active()?, owner)
    }

    fn lock_online(&self) -> FabricResult<std::sync::MutexGuard<'_, QuorumState>> {
        let g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        Ok(g)
    }

    /// Produce a forked `StackReleaseSpec` stripping `vault_secret_ref*` and isolating network egress.
    pub fn fork_stack_release(spec: &StackReleaseSpec, new_stack_id: &str) -> StackReleaseSpec {
        stack_release::StackRolloutController::fork_stack_release(spec, new_stack_id)
    }

    /// Record the first keyset of a principal in `registry`, with a majority of the voters online.
    ///
    /// The caller vouches that the keys are those of the principal. Nothing that a peer sends reaches this unchecked.
    pub fn register_principal(
        &self,
        registry: &mut MachineOwnershipRegistry,
        keyset: PrincipalKeyset,
    ) -> FabricResult<()> {
        let _majority = self.lock_with_majority()?;
        registry.principals_mut().register(keyset)
    }

    /// Replace the keyset of a principal in `registry` with the one in `keyset`, with a majority of the voters online.
    ///
    /// Fails with `Denied`, and changes nothing, unless the keyset is one epoch later than the present one, the principal signed it under the present one, and it fits the other principals. What the principal signed under the earlier keyset and nobody has recorded yet counts for nothing afterwards.
    pub fn replace_principal_keyset(
        &self,
        registry: &mut MachineOwnershipRegistry,
        keyset: &CoseSignEnvelope,
    ) -> FabricResult<()> {
        let _majority = self.lock_with_majority()?;
        registry.principals_mut().replace(keyset)
    }

    /// Issue the challenge that the enrolment proof of `host_id` has to answer. It replaces an earlier one for that host.
    pub fn issue_enrolment_challenge(&self, host_id: HostId) -> FabricResult<[u8; 32]> {
        let mut g = self.lock_with_majority()?;
        let challenge = fresh_challenge()?;
        g.enrolment_challenges.insert(host_id, challenge);
        Ok(challenge)
    }

    /// Enrol the machine that signed `proof` in `registry`, under the owner that signed `certificate`.
    ///
    /// Needs a majority of the voters online. The challenge is used up when the machine is enrolled, so the proof cannot enrol it again, and a refused attempt leaves the challenge for the machine to answer. Fails, and changes nothing, unless the proof answers the challenge and names the owner, the certificate follows the proof, and the present keyset of the owner signed it. A host that already has another owner or a certificate is refused with `Denied`.
    pub fn enrol_machine(
        &self,
        registry: &mut MachineOwnershipRegistry,
        proof: &CoseSign1Envelope,
        certificate: CoseSignEnvelope,
    ) -> FabricResult<MachineOwnership> {
        let mut g = self.lock_with_majority()?;
        let ownership = registry.enrol(&g.enrolment_challenges, proof, certificate)?;
        g.enrolment_challenges.remove(&ownership.host_id);
        Ok(ownership)
    }

    /// Give a machine in `registry` the owner that `certificate` states, one `ownership_epoch` after the present one.
    ///
    /// Needs a majority of the voters online, and a signature of the present owner or of the last delegate in `delegations`, a `machine.admin` chain that starts with the present owner. `now_ms` is Unix time and decides which delegations have expired. The new owner has to have a keyset. Fails with `Denied`, and changes nothing, when one of these does not hold.
    pub fn transfer_machine(
        &self,
        registry: &mut MachineOwnershipRegistry,
        certificate: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
        now_ms: u64,
    ) -> FabricResult<MachineOwnership> {
        let _majority = self.lock_with_majority()?;
        registry.transfer(certificate, delegations, now_ms)
    }

    /// Enrol a machine in `registry` in exactly the machine groups that `pools` lists.
    ///
    /// Signed as for [`Self::transfer_machine`]. The statement has to be one revision after the last one under the present certificate. Fails with `Denied`, and changes nothing, otherwise.
    pub fn set_machine_pools(
        &self,
        registry: &mut MachineOwnershipRegistry,
        pools: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
        now_ms: u64,
    ) -> FabricResult<()> {
        let _majority = self.lock_with_majority()?;
        registry.set_pools(pools, delegations, now_ms)
    }

    /// Set what guests may take from a machine in `registry`, and whether its owner takes it back, to what `budget` states.
    ///
    /// Signed as for [`Self::transfer_machine`]. The budget has to be one revision after the last one under the present certificate. Fails with `Denied`, and changes nothing, otherwise.
    pub fn set_machine_budget(
        &self,
        registry: &mut MachineOwnershipRegistry,
        budget: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
        now_ms: u64,
    ) -> FabricResult<()> {
        let _majority = self.lock_with_majority()?;
        registry.set_budget(budget, delegations, now_ms)
    }

    /// End the ownership of a machine in `registry` for good, and stop trusting its key.
    ///
    /// Signed as for [`Self::transfer_machine`]. The host can never be enrolled again, gets no attestation nonce and no KEK, and its quotes and capability tokens no longer verify.
    pub fn revoke_machine(
        &self,
        registry: &mut MachineOwnershipRegistry,
        revocation: CoseSignEnvelope,
        delegations: &[CoseSignEnvelope],
        now_ms: u64,
    ) -> FabricResult<HostId> {
        let mut g = self.lock_with_majority()?;
        let host_id = registry.revoke(revocation, delegations, now_ms)?;
        g.distrust(host_id);
        Ok(host_id)
    }

    /// Stop trusting the key of every host that `registry` holds as revoked. A quorum that starts with a stored registry calls this before it serves anything.
    pub fn load_revocations(&self, registry: &MachineOwnershipRegistry) -> FabricResult<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        registry.revoked_hosts().for_each(|host_id| g.distrust(*host_id));
        Ok(())
    }

    /// Inspect latest rollout record for `stack_id`.
    pub fn query_stack_rollout(&self, stack_id: &str) -> Option<stack_release::StackRolloutRecord> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.stack_rollout.query(stack_id).cloned())
    }
}

/// A challenge that nobody can foresee and that no other challenge repeats, so an answer to it was signed after it was issued.
///
/// It comes from the operating system. A value derived from state that a restart resets would repeat, and an answer recorded earlier would then pass as a new one.
fn fresh_challenge() -> FabricResult<[u8; 32]> {
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge)
        .map_err(|e| FabricError::InvalidState(format!("no randomness for a challenge: {e}")))?;
    Ok(challenge)
}

#[async_trait]
impl QuorumStore for ControlQuorum {
    async fn admit_stack_release(&self, spec: &StackReleaseSpec) -> FabricResult<Vec<String>> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        let order = spec.validate_acyclic()?;
        g.admitted_stacks
            .insert((spec.stack_id.clone(), spec.release_epoch), order.clone());
        Ok(order)
    }

    async fn append_root_ref(&self, record: RootRefRecord) -> FabricResult<u64> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        if let Some(prev) = g.root_refs.last() {
            if record.gc_epoch < prev.gc_epoch {
                return Err(FabricError::InvalidState(format!(
                    "non-monotonic gc_epoch {} < prev {}",
                    record.gc_epoch, prev.gc_epoch
                )));
            }
        }
        let epoch = record.gc_epoch;
        g.root_refs.push(record);
        Ok(epoch)
    }

    async fn pin_stack_release(&self, stack_id: &str, epoch: u64) -> FabricResult<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        let key = (stack_id.to_string(), epoch);
        if !g.admitted_stacks.contains_key(&key) {
            return Err(FabricError::NotFound(format!(
                "stack release ({stack_id}, {epoch}) not admitted"
            )));
        }
        g.pinned_stacks.insert(key);
        Ok(())
    }

    async fn pin_template_checkpoint(&self, template_id: &str, root: Digest32) -> FabricResult<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        g.pinned_templates.insert(template_id.to_string(), root);
        Ok(())
    }

    async fn advance_ownership_epoch(
        &self,
        member_id: MemberId,
        new_epoch: u64,
    ) -> FabricResult<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        let cur = g.ownership_epochs.get(&member_id).copied().unwrap_or(0);
        if new_epoch <= cur {
            return Err(FabricError::InvalidState(format!(
                "ownership epoch must strictly increase ({new_epoch} <= {cur})"
            )));
        }
        g.ownership_epochs.insert(member_id, new_epoch);
        g.global_ownership_epoch = g.global_ownership_epoch.max(new_epoch);
        Ok(())
    }

    async fn verify_0rtt_proof(&self, cap_chain: &[CoseSign1Envelope]) -> FabricResult<bool> {
        let g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        let now_ms = g
            .clock_override_ms
            .unwrap_or_else(|| BootTime::now().as_millis());
        let ctx = VerificationContext {
            now_ms,
            max_clock_skew_ms: g.max_clock_skew_ms,
            expected_audience: "fabric-quorum",
            presenter_id: g.local_host_id,
            target_region: None,
            trusted_keys: &g.trusted_keys,
            revoked_token_ids: &g.revoked_token_ids,
            external_aad: CAPABILITY_AAD,
        };
        let refs: Vec<&CoseSign1Envelope> = cap_chain.iter().collect();
        let mut verifier = CapabilityVerifier::new();
        verifier.verify_chain(&refs, &ctx)?;
        Ok(true)
    }

    async fn break_glass_recover(&self, t_recovery: u32, _gen: u64) -> FabricResult<RecoveryStatus> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        let online = Self::check_quorum_online(&g)? as u32;
        if t_recovery == 0 || online < t_recovery {
            return Err(FabricError::Denied(format!(
                "insufficient recovery shares: online={online} < t_recovery={t_recovery}"
            )));
        }
        g.global_ownership_epoch = g.global_ownership_epoch.saturating_add(1);
        Ok(RecoveryStatus {
            recovered_shares: online,
            required_shares: t_recovery,
            new_ownership_epoch: g.global_ownership_epoch,
        })
    }
}

#[async_trait]
impl AttestationVerifier for ControlQuorum {
    async fn verify_profile(&self, profile: &AttestationProfile) -> FabricResult<bool> {
        match profile {
            AttestationProfile::HardwareTeeQuote { tee_kind } => {
                Ok(!tee_kind.is_empty())
            }
            AttestationProfile::SignedArtifactOnly | AttestationProfile::SignedWorkerQuote => {
                Ok(true)
            }
        }
    }

    async fn issue_attestation_nonce(&self, host_id: HostId) -> FabricResult<[u8; 32]> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        if g.revoked_hosts.contains(&host_id) {
            return Err(FabricError::Denied("the key of the host is revoked".into()));
        }
        let nonce = fresh_challenge()?;
        g.active_nonces.insert(host_id, nonce);
        Ok(nonce)
    }

    async fn verify_boot_quote(&self, quote_cbor: &[u8], nonce: &[u8; 32]) -> FabricResult<bool> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        g.accept_boot_quote(quote_cbor, nonce)?;
        Ok(true)
    }

    async fn verify_device_spdm(&self, spdm_transcript: &[u8]) -> FabricResult<bool> {
        let g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        let env: CoseSign1Envelope = minicbor::decode(spdm_transcript)
            .map_err(|e| FabricError::Denied(format!("decode SPDM COSE_Sign1: {e}")))?;
        let header: fabric_schema::cose::CoseProtectedHeader =
            minicbor::decode(&env.protected_bytes)
                .map_err(|e| FabricError::Denied(format!("decode SPDM header: {e}")))?;
        let kid = header
            .kid
            .ok_or_else(|| FabricError::Denied("SPDM transcript missing kid".into()))?;
        let vk = g
            .trusted_keys
            .get(&kid)
            .ok_or_else(|| FabricError::Denied("SPDM signer key untrusted".into()))?;
        env.verify_ed25519(vk, b"fabric-spdm")?;
        Ok(!env.payload.is_empty())
    }

    async fn release_kek(&self, host_id: HostId, quote_cbor: &[u8], kek: &[u8; 32]) -> FabricResult<Vec<u8>> {
        let mut g = self.lock_with_majority()?;
        let nonce = g.active_nonces.get(&host_id).copied().ok_or_else(|| {
            FabricError::Denied("no active attestation nonce issued for KEK release".into())
        })?;
        let quote = g.accept_boot_quote(quote_cbor, &nonce)?;
        let between = Between { from: g.local_host_id, to: host_id };
        let released = EncryptedMessage::new(&quote.ephemeral_public_key, between, kek)?;
        // One quote releases one key.
        g.active_nonces.remove(&host_id);
        minicbor::to_vec(&released)
            .map_err(|e| FabricError::InvalidState(format!("encode a released KEK: {e}")))
    }

    async fn issue_quorum_clock_and_entropy(&self) -> FabricResult<QuorumClockStamp> {
        let g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;

        let mut readings: Vec<u64> = g
            .voters
            .iter()
            .filter(|v| !g.offline_voters.contains(v))
            .map(|v| {
                g.voter_boot_clocks
                    .get(v)
                    .copied()
                    .unwrap_or(BootTime::from_millis(0))
                    .as_millis()
            })
            .collect();
        readings.sort_unstable();
        let median_ms = readings[readings.len() / 2];

        let mut entropy_seed = [0u8; 32];
        getrandom::fill(&mut entropy_seed)
            .map_err(|e| FabricError::InvalidState(format!("no randomness for a seed: {e}")))?;
        Ok(QuorumClockStamp {
            clock_source: ClockSourceKind::QuorumSynchronizedFallback,
            timestamp_boot: BootTime::from_millis(median_ms),
            entropy_seed,
        })
    }
}

#[async_trait]
impl RouteTableSync for ControlQuorum {
    async fn publish_bind(
        &self,
        entity_id: EntityId,
        tuple: EndpointTuple,
        port_zero: bool,
    ) -> FabricResult<EndpointTuple> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        g.route_table.publish_bind(entity_id, tuple, port_zero)
    }

    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        g.route_table.set_listen_refcount(state);
        Ok(())
    }

    async fn query_endpoint(&self, entity_id: EntityId) -> FabricResult<Vec<ListenerState>> {
        let g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Ok(g.route_table.query_endpoint(entity_id))
    }

    async fn invalidate_rejected(
        &self,
        entity_id: EntityId,
        endpoint: EndpointTuple,
    ) -> FabricResult<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?;
        Self::check_quorum_online(&g)?;
        g.route_table.invalidate_rejected(entity_id, endpoint);
        Ok(())
    }

    async fn replicate_listeners(&self, update: ListenerUpdate) -> FabricResult<ListenerUpdate> {
        self.inner
            .lock()
            .map_err(|_| FabricError::InvalidState("quorum lock poisoned".into()))?
            .route_table
            .replicate_listeners(update)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use fabric_schema::cose::{CoseAlgorithm, CoseProtectedHeader};
    use fabric_schema::lease::{
        SecretHandlingPolicy, StackEdgeSpec, StackNodeSpec, VolumeRollbackPolicy,
    };
    use fabric_schema::runtime::{ArtifactRoot, MediaType, RuntimeId};

    fn make_key(seed: u8) -> (HostId, SigningKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = sk.verifying_key().to_bytes();
        (HostId(pk), sk)
    }

    fn sign_payload(
        sk: &SigningKey,
        kid: HostId,
        payload: Vec<u8>,
        aad: &[u8],
    ) -> CoseSign1Envelope {
        let hdr = CoseProtectedHeader {
            alg: CoseAlgorithm::EdDsa,
            kid: Some(kid),
            content_type: None,
            crit: vec![],
        };
        let protected_bytes = minicbor::to_vec(&hdr).unwrap();
        // Match CoseSign1Envelope Sig_structure
        let mut tbs = Vec::new();
        let mut enc = minicbor::Encoder::new(&mut tbs);
        enc.array(4)
            .unwrap()
            .str("Signature1")
            .unwrap()
            .bytes(&protected_bytes)
            .unwrap()
            .bytes(aad)
            .unwrap()
            .bytes(&payload)
            .unwrap();
        let sig = sk.sign(&tbs).to_bytes().to_vec();
        CoseSign1Envelope {
            protected_bytes,
            unprotected: BTreeMap::new(),
            payload,
            signature: sig,
        }
    }

    /// A control plane that restarts begins from the same state, and a quote recorded before the restart must not answer a nonce issued after it.
    #[tokio::test]
    async fn an_attestation_nonce_does_not_repeat_after_a_restart() {
        let (host, sk) = make_key(1);
        let started = || ControlQuorum::new(host, vec![host], BTreeMap::from([(host, sk.verifying_key())]));
        let before = started().issue_attestation_nonce(host).await.unwrap();
        let after = started().issue_attestation_nonce(host).await.unwrap();
        assert_ne!(before, after);
    }

    #[tokio::test]
    async fn five_node_quorum_admits_stacks_checks_0rtt_and_gates_kek() {
        let mut voters = Vec::new();
        let mut sks = Vec::new();
        let mut keys = BTreeMap::new();
        for i in 1..=5u8 {
            let (id, sk) = make_key(i);
            voters.push(id);
            keys.insert(id, sk.verifying_key());
            sks.push((id, sk));
        }

        let quorum = ControlQuorum::new(voters[0], voters.clone(), keys);
        quorum.set_now_ms_for_test(Some(5_000));

        // 1. Quorum tolerate 2 offline voters (3/5 online), fails when 3rd drops (2/5).
        quorum.set_voter_offline(voters[3], true);
        quorum.set_voter_offline(voters[4], true);
        let stamp = quorum.issue_quorum_clock_and_entropy().await.unwrap();
        assert_eq!(stamp.clock_source, ClockSourceKind::QuorumSynchronizedFallback);
        let next = quorum.issue_quorum_clock_and_entropy().await.unwrap();
        assert_eq!(next.timestamp_boot, stamp.timestamp_boot);
        assert_ne!(next.entropy_seed, stamp.entropy_seed);

        quorum.set_voter_offline(voters[2], true);
        assert!(quorum.issue_quorum_clock_and_entropy().await.is_err());
        quorum.set_voter_offline(voters[2], false);
        quorum.set_voter_offline(voters[3], false);
        quorum.set_voter_offline(voters[4], false);

        // 2. StackRelease DAG admission + cycle rejection.
        let art = ArtifactRoot {
            root_hash: [0x11; 32],
            media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
            size_bytes: 1024,
            manifest_cbor: vec![0xA0],
            boot_payload: None,
            extra: BTreeMap::new(),
        };
        let stack = StackReleaseSpec {
            stack_id: "ai-inference".into(),
            release_epoch: 1,
            membership_epoch: 1,
            nodes: vec![
                StackNodeSpec {
                    node_id: "db".into(),
                    runtime_id: RuntimeId::new("core.kvm").unwrap(),
                    artifact_root: art.clone(),
                    replicas: 1,
                    volume_rollback: VolumeRollbackPolicy::RetainAcrossRollout,
                    secret_policy: SecretHandlingPolicy::ForkStrip,
                    extra: BTreeMap::new(),
                },
                StackNodeSpec {
                    node_id: "api".into(),
                    runtime_id: RuntimeId::new("ext.custom/wasm").unwrap(),
                    artifact_root: art,
                    replicas: 1,
                    volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
                    secret_policy: SecretHandlingPolicy::ForkStrip,
                    extra: BTreeMap::new(),
                },
            ],
            edges: vec![StackEdgeSpec {
                from_node: "db".into(),
                to_node: "api".into(),
                ready_condition: "healthy".into(),
            }],
        };
        assert_eq!(
            quorum.admit_stack_release(&stack).await.unwrap(),
            vec!["db".to_string(), "api".to_string()]
        );
        quorum.pin_stack_release("ai-inference", 1).await.unwrap();

        // 3. 0-RTT CapabilityVerifier (Obligations 1–8) + revocation check.
        let cap = CapabilityToken {
            token_id: [0x77; 16],
            issuer_id: voters[0],
            subject_id: voters[0],
            capabilities: vec!["stack.admit".into()],
            issued_at_ms: 1_000,
            not_before_ms: 1_000,
            expires_at_ms: 20_000,
            hop_count: 0,
            max_hops: 2,
            audience: "fabric-quorum".into(),
            residency_allow: vec![],
            parent_token_digest: None,
            charging_chain: vec![voters[0]],
            memoize_scope: None,
            nonce: [0x12; 16],
            extra: BTreeMap::new(),
        };
        let cap_env = sign_payload(
            &sks[0].1,
            voters[0],
            minicbor::to_vec(&cap).unwrap(),
            b"fabric-cap",
        );
        assert!(quorum.verify_0rtt_proof(std::slice::from_ref(&cap_env)).await.unwrap());
        quorum.revoke_token([0x77; 16]);
        assert!(quorum.verify_0rtt_proof(&[cap_env]).await.is_err());

        // 4. AttestationVerifier nonces + boot quote + KEK release + replay block.
        let nonce = quorum.issue_attestation_nonce(voters[1]).await.unwrap();
        let guest_key = sealed::MessageKey::new().unwrap();
        let quote = BootQuotePayload {
            host_id: voters[1],
            nonce,
            profile_kind: "sev-snp".into(),
            measurements_digest: Digest32([0x44; 32]),
            ephemeral_public_key: guest_key.public_key().to_vec(),
        };
        let quote_cbor = minicbor::to_vec(sign_payload(
            &sks[1].1,
            voters[1],
            minicbor::to_vec(&quote).unwrap(),
            b"fabric-boot-quote",
        ))
        .unwrap();
        let kek = [0x5a; 32];
        let released = quorum.release_kek(voters[1], &quote_cbor, &kek).await.unwrap();
        assert!(!released.windows(kek.len()).any(|part| part == kek));
        let released: EncryptedMessage = minicbor::decode(&released).unwrap();
        let between = Between { from: voters[0], to: voters[1] };
        assert_eq!(guest_key.open(&released, between).unwrap().as_slice(), kek);
        // Replay with same quote fails closed!
        assert!(quorum.release_kek(voters[1], &quote_cbor, &kek).await.is_err());
    }
}
