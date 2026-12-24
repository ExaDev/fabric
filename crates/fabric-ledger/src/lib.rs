#![forbid(unsafe_code)]
//! Tier A Mutual-Credit Ledger (`FabricLedger`) implementing [`UsageLedger`]:
//! - Single-store append-only `COSE_Sign`/`COSE_Sign1` hash-chained `minicbor` `LedgerLogRecord` WAL
//! - `UsageReceipt` hash chains per `(provider_host_id, workload_id)`, admitted only with both signatures
//! - Credit minted only when `provider_owner_principal != consumer_root_owner_principal` and both are known
//! - Proxy wall-clock & TEE `SecureTSC`/`PMC` upper-bound validation
//! - Bilateral `max_bilateral_credit` + `K * max_debit` anti-wash-trading caps & `BalanceCheckpoint`
//! - `StorageSettlementReceipt` settlement (credit follows the same owner rule as `UsageReceipt`), `reciprocity_boost`, `requeue_waive`, & `fabric drain --borrow`

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    BalanceCheckpoint, CoseSignEnvelope, LedgerLogRecord, ResourceUsage, StorageSettlementReceipt,
    USAGE_RECEIPT_AAD, USAGE_RECEIPT_CONTENT_TYPE, UsageReceipt, mints_credit,
};
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult, UsageLedger};
use serde::{Deserialize, Serialize};

/// Quantitative bounds enforced on every metered window receipt and bilateral balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerPolicy {
    pub max_bilateral_credit: u64,
    pub max_debit: u64,
    pub k_factor: u32,
    pub max_cpu_freq_hz: u64,
    pub max_vcpus_per_host: u32,
    pub t_receipt_max_ms: u64,
}

impl Default for LedgerPolicy {
    fn default() -> Self {
        Self {
            max_bilateral_credit: 100_000,
            max_debit: 25_000,
            k_factor: 4,
            max_cpu_freq_hz: 5_000_000_000,
            max_vcpus_per_host: 64,
            t_receipt_max_ms: 60_000,
        }
    }
}

/// Structured audit entry stored alongside WAL records for `fabric audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerAuditEntry {
    pub seq: u64,
    pub kind: String,
    pub actor_a: HostId,
    pub actor_b: HostId,
    pub units_delta: i64,
    pub requeue_waive: bool,
    pub recorded_at_boot: BootTime,
}

/// Pre-evacuation borrow allocation targeting peer lenders during `fabric drain --borrow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BorrowAllocation {
    pub lender_host_id: HostId,
    pub borrow_units: i64,
}

/// Approved borrow-drain plan respecting `max_bilateral_credit` and `K * max_debit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BorrowDrainPlan {
    pub draining_host: HostId,
    pub total_borrowed: i64,
    pub allocations: Vec<BorrowAllocation>,
}

/// Newest admitted receipt of one `(provider_host_id, workload_id)` chain.
#[derive(Debug, Clone, Copy)]
struct ChainHead {
    seq: u64,
    hash: Digest32,
}

#[derive(Debug, Default)]
struct LedgerState {
    trusted_verifiers: BTreeMap<HostId, VerifyingKey>,
    signing_keys: BTreeMap<HostId, SigningKey>,
    owner_principals: BTreeMap<HostId, PrincipalId>,
    receipt_chains: BTreeMap<(HostId, [u8; 16]), ChainHead>,
    seen_settlements: BTreeSet<[u8; 16]>,
    /// Oriented bilateral net credit: `balances[(a, b)]` > 0 means `a` has net credit owed by `b`.
    bilateral_balances: BTreeMap<(HostId, HostId), i64>,
    last_checkpoint_epoch: BTreeMap<(HostId, HostId), u64>,
    last_pos_epoch: BTreeMap<(HostId, HostId), u64>,
    wal: Vec<LedgerLogRecord>,
    audit: Vec<LedgerAuditEntry>,
}

/// Tier A mutual-credit ledger implementing [`UsageLedger`].
#[derive(Debug)]
pub struct FabricLedger {
    policy: LedgerPolicy,
    state: Mutex<LedgerState>,
}

impl Default for FabricLedger {
    fn default() -> Self {
        Self::new(LedgerPolicy::default())
    }
}

impl FabricLedger {
    pub fn new(policy: LedgerPolicy) -> Self {
        Self {
            policy,
            state: Mutex::new(LedgerState::default()),
        }
    }

    pub const fn policy(&self) -> LedgerPolicy {
        self.policy
    }

    pub fn register_host_signer(&self, host_id: HostId, sk: SigningKey) -> FabricResult<()> {
        let vk = sk.verifying_key();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        guard.trusted_verifiers.insert(host_id, vk);
        guard.signing_keys.insert(host_id, sk);
        Ok(())
    }

    /// Record which principal owns `host_id`. The ledger mints credit only from owners established here, never from a receipt's own claim.
    pub fn set_owner_principal(&self, host_id: HostId, principal: impl Into<String>) -> FabricResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        guard
            .owner_principals
            .insert(host_id, PrincipalId(principal.into()));
        Ok(())
    }

    pub fn record_preempted_requeue_waiver(
        &self,
        provider: HostId,
        consumer: HostId,
        workload_id: [u8; 16],
        at_boot: BootTime,
    ) -> FabricResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        append_wal_and_audit(
            &mut guard,
            "requeue_waive",
            provider,
            consumer,
            0,
            true,
            at_boot,
            workload_id.to_vec(),
        );
        Ok(())
    }

    /// Compute priority boost `[0..=100]` favoring consumers with existing positive credit on provider.
    pub fn reciprocity_boost(&self, provider: HostId, consumer: HostId) -> u32 {
        let Ok(guard) = self.state.lock() else {
            return 0;
        };
        let bal = guard
            .bilateral_balances
            .get(&(consumer, provider))
            .copied()
            .unwrap_or(0);
        if bal <= 0 || self.policy.max_bilateral_credit == 0 {
            return 0;
        }
        let ratio = (bal as u64).saturating_mul(100) / self.policy.max_bilateral_credit.max(1);
        u32::try_from(ratio.min(100)).unwrap_or(100)
    }

    /// Plan `fabric drain --borrow` allocations across peers without violating bilateral/debit caps.
    ///
    /// A peer lends only when lending to `draining_host` would mint credit under [`mints_credit`]: both owners are established in this ledger and differ. A peer of the draining host's own owner, and a peer or a draining host whose owner is unknown, are skipped, so a plan never allocates a borrow that the ledger would not credit. Fails with `Denied` when the remaining lenders cannot cover `required_units` within the caps, and with `InvalidState` when `required_units` is not positive.
    pub fn plan_borrow_drain(
        &self,
        draining_host: HostId,
        peer_hosts: &[HostId],
        required_units: i64,
    ) -> FabricResult<BorrowDrainPlan> {
        if required_units <= 0 {
            return Err(FabricError::InvalidState(
                "required_units for drain --borrow must be positive".into(),
            ));
        }
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;

        let max_agg_debit = i64::try_from(
            u64::from(self.policy.k_factor).saturating_mul(self.policy.max_debit),
        )
        .unwrap_or(i64::MAX);
        let max_bilat = i64::try_from(self.policy.max_bilateral_credit).unwrap_or(i64::MAX);

        let mut remaining = required_units;
        let mut current_debit = aggregate_debit(&guard, draining_host);
        let mut allocations = Vec::new();

        for &peer in peer_hosts {
            if peer == draining_host || remaining == 0 {
                continue;
            }
            if !mints_credit(
                guard.owner_principals.get(&peer),
                guard.owner_principals.get(&draining_host),
            ) {
                continue;
            }

            let peer_bal = guard
                .bilateral_balances
                .get(&(peer, draining_host))
                .copied()
                .unwrap_or(0);
            let bilat_room = max_bilat.saturating_sub(peer_bal).max(0);
            let agg_room = max_agg_debit.saturating_sub(current_debit).max(0);
            let take = remaining.min(bilat_room).min(agg_room);
            if take > 0 {
                allocations.push(BorrowAllocation {
                    lender_host_id: peer,
                    borrow_units: take,
                });
                remaining = remaining.saturating_sub(take);
                current_debit = current_debit.saturating_add(take);
            }
        }

        if remaining > 0 {
            return Err(FabricError::Denied(format!(
                "drain --borrow denied: {remaining} units exceed bilateral/K*max_debit caps"
            )));
        }

        Ok(BorrowDrainPlan {
            draining_host,
            total_borrowed: required_units,
            allocations,
        })
    }

    pub fn wal_records(&self) -> FabricResult<Vec<LedgerLogRecord>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        Ok(guard.wal.clone())
    }

    pub fn audit_log(&self) -> FabricResult<Vec<LedgerAuditEntry>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        Ok(guard.audit.clone())
    }

    /// Cryptographically verify the entire BLAKE3-linked WAL chain (`prev_record_digest` integrity).
    pub fn verify_wal_chain(&self) -> FabricResult<usize> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        let mut expected_prev = Digest32([0u8; 32]);
        for rec in &guard.wal {
            if rec.prev_record_digest != expected_prev {
                return Err(FabricError::InvalidState(format!(
                    "WAL prev_record_digest mismatch at seq {}",
                    rec.seq
                )));
            }
            expected_prev = hash_wal_record(rec);
        }
        Ok(guard.wal.len())
    }
}

#[async_trait]
impl UsageLedger for FabricLedger {
    async fn record_window_receipt(&self, envelope: CoseSignEnvelope) -> FabricResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;

        // Signatures first: nothing in the payload is trusted before them.
        let signers = envelope.verify_ed25519_all(&guard.trusted_verifiers, &[], USAGE_RECEIPT_AAD)?;
        let receipt: UsageReceipt = minicbor::decode(&envelope.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode UsageReceipt: {e}")))?;
        let provider = receipt.provider_host_id;
        let consumer = match signers.as_slice() {
            [a, b] if *a == provider && *b != provider => *b,
            [a, b] if *b == provider && *a != provider => *a,
            _ => {
                return Err(FabricError::Denied(
                    "UsageReceipt needs exactly the provider's signature and one counter-signature"
                        .into(),
                ));
            }
        };
        receipt.validate_invariants()?;
        enforce_physical_bounds(&self.policy, &receipt)?;

        let receipt_hash = receipt.chain_hash()?;
        let chain = (provider, receipt.workload_id);
        extend_chain(guard.receipt_chains.get(&chain), &receipt, receipt_hash)?;

        let provider_owner = established_owner(
            guard.owner_principals.get(&provider),
            receipt.provider_owner_principal.as_ref(),
        )?;
        let consumer_owner = established_owner(
            guard.owner_principals.get(&consumer),
            receipt.consumer_root_owner_principal(),
        )?;
        let units = i64::try_from(receipt.mintable_units(provider_owner, consumer_owner)?)
            .map_err(|_| FabricError::Denied("receipt units exceed the ledger range".into()))?;
        if units > 0 {
            enforce_caps_locked(&guard, &self.policy, provider, consumer, units)?;
        }
        let signed_envelope_cbor = minicbor::to_vec(&envelope)
            .map_err(|e| FabricError::InvalidState(format!("encode UsageReceipt envelope: {e}")))?;

        if units > 0 {
            let pb = guard.bilateral_balances.entry((provider, consumer)).or_insert(0);
            *pb = pb.saturating_add(units);
            let cb = guard.bilateral_balances.entry((consumer, provider)).or_insert(0);
            *cb = cb.saturating_sub(units);
        }
        guard.receipt_chains.insert(
            chain,
            ChainHead {
                seq: receipt.receipt_seq,
                hash: receipt_hash,
            },
        );
        append_wal_and_audit(
            &mut guard,
            "usage_receipt",
            provider,
            consumer,
            units,
            false,
            receipt.window_end_boot,
            signed_envelope_cbor,
        );
        Ok(())
    }

    async fn counter_sign_receipt(
        &self,
        receipt: &UsageReceipt,
        counter_signer: HostId,
    ) -> FabricResult<CoseSignEnvelope> {
        receipt.validate_invariants()?;
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        let p_sk = guard
            .signing_keys
            .get(&receipt.provider_host_id)
            .ok_or_else(|| FabricError::NotFound("provider signing key missing".into()))?;
        let c_sk = guard
            .signing_keys
            .get(&counter_signer)
            .ok_or_else(|| FabricError::NotFound("counter-signer signing key missing".into()))?;
        let payload = minicbor::to_vec(receipt)
            .map_err(|e| FabricError::InvalidState(format!("encode UsageReceipt: {e}")))?;
        let env = CoseSignEnvelope::sign_ed25519_multi(
            &[(receipt.provider_host_id, p_sk), (counter_signer, c_sk)],
            Some(USAGE_RECEIPT_CONTENT_TYPE),
            payload,
            USAGE_RECEIPT_AAD,
        )?;
        Ok(env)
    }

    async fn commit_balance_checkpoint(&self, checkpoint: BalanceCheckpoint) -> FabricResult<()> {
        if checkpoint.net_balance_units.unsigned_abs() > checkpoint.max_bilateral_credit {
            return Err(FabricError::Denied(
                "BalanceCheckpoint exceeds max_bilateral_credit".into(),
            ));
        }
        let max_agg = u64::from(checkpoint.k_factor).saturating_mul(checkpoint.max_debit);
        if checkpoint.net_balance_units.unsigned_abs() > max_agg {
            return Err(FabricError::Denied(
                "BalanceCheckpoint exceeds K * max_debit".into(),
            ));
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        let pair = (checkpoint.creditor_host, checkpoint.debtor_host);
        let prev_epoch = guard.last_checkpoint_epoch.get(&pair).copied().unwrap_or(0);
        if checkpoint.checkpoint_epoch <= prev_epoch {
            return Err(FabricError::InvalidState(format!(
                "non-monotonic BalanceCheckpoint epoch {} <= {prev_epoch}",
                checkpoint.checkpoint_epoch
            )));
        }
        guard
            .last_checkpoint_epoch
            .insert(pair, checkpoint.checkpoint_epoch);
        guard
            .bilateral_balances
            .insert((checkpoint.creditor_host, checkpoint.debtor_host), checkpoint.net_balance_units);
        guard.bilateral_balances.insert(
            (checkpoint.debtor_host, checkpoint.creditor_host),
            -checkpoint.net_balance_units,
        );

        let raw_cbor = minicbor::to_vec(&checkpoint)
            .map_err(|e| FabricError::InvalidState(format!("encode BalanceCheckpoint: {e}")))?;
        append_wal_and_audit(
            &mut guard,
            "balance_checkpoint",
            checkpoint.creditor_host,
            checkpoint.debtor_host,
            checkpoint.net_balance_units,
            false,
            BootTime::now(),
            raw_cbor,
        );
        Ok(())
    }

    async fn settle_storage_byte_hours(
        &self,
        settlement: StorageSettlementReceipt,
    ) -> FabricResult<()> {
        if settlement.storer_host_id == settlement.owner_host_id {
            return Err(FabricError::Denied(
                "self-storage settlement denied (storer == owner)".into(),
            ));
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        // The receipt names hosts, so the owners are the ones this ledger recorded, as for a `UsageReceipt`.
        let units = i64::try_from(settlement.mintable_units(
            guard.owner_principals.get(&settlement.storer_host_id),
            guard.owner_principals.get(&settlement.owner_host_id),
        ))
        .map_err(|_| FabricError::Denied("settlement units exceed the ledger range".into()))?;
        if guard.seen_settlements.contains(&settlement.settlement_id) {
            return Err(FabricError::AlreadyExists(
                "duplicate StorageSettlementReceipt".into(),
            ));
        }
        let pair = (settlement.storer_host_id, settlement.owner_host_id);
        let prev = guard.last_pos_epoch.get(&pair).copied().unwrap_or(0);
        if settlement.pos_challenge_epoch <= prev {
            return Err(FabricError::InvalidState(format!(
                "non-monotonic PoS epoch {} <= {prev}",
                settlement.pos_challenge_epoch
            )));
        }
        if units > 0 {
            enforce_caps_locked(
                &guard,
                &self.policy,
                settlement.storer_host_id,
                settlement.owner_host_id,
                units,
            )?;
        }
        guard
            .last_pos_epoch
            .insert(pair, settlement.pos_challenge_epoch);
        guard.seen_settlements.insert(settlement.settlement_id);

        if units > 0 {
            let sb = guard
                .bilateral_balances
                .entry((settlement.storer_host_id, settlement.owner_host_id))
                .or_insert(0);
            *sb = sb.saturating_add(units);
            let ob = guard
                .bilateral_balances
                .entry((settlement.owner_host_id, settlement.storer_host_id))
                .or_insert(0);
            *ob = ob.saturating_sub(units);
        }

        let raw_cbor = minicbor::to_vec(&settlement)
            .map_err(|e| FabricError::InvalidState(format!("encode settlement: {e}")))?;
        append_wal_and_audit(
            &mut guard,
            "storage_settlement",
            settlement.storer_host_id,
            settlement.owner_host_id,
            units,
            false,
            BootTime::now(),
            raw_cbor,
        );
        Ok(())
    }

    async fn query_balance(&self, a: HostId, b: HostId) -> FabricResult<i64> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        Ok(guard.bilateral_balances.get(&(a, b)).copied().unwrap_or(0))
    }

    async fn check_bilateral_and_debit_caps(
        &self,
        a: HostId,
        b: HostId,
        delta: i64,
    ) -> FabricResult<bool> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        Ok(enforce_caps_locked(&guard, &self.policy, a, b, delta).is_ok())
    }
}

/// Refuse a window longer than `T_receipt`, or processor time and cycles beyond what the hardware can deliver in it.
fn enforce_physical_bounds(policy: &LedgerPolicy, receipt: &UsageReceipt) -> FabricResult<()> {
    let window_ms = receipt.window_ms();
    if window_ms > policy.t_receipt_max_ms {
        return Err(FabricError::Denied(format!(
            "receipt window {window_ms} ms exceeds T_receipt bound {}",
            policy.t_receipt_max_ms
        )));
    }
    let max_cpu_ms = u128::from(window_ms) * u128::from(policy.max_vcpus_per_host);
    let cpu_core_ms = receipt.raw_quantity(ResourceUsage::CPU_CORE_MS);
    if u128::from(cpu_core_ms) > max_cpu_ms {
        return Err(FabricError::Denied(format!(
            "inflated cpu_core_ms {cpu_core_ms} exceeds window * max_vcpus ({max_cpu_ms})"
        )));
    }
    let max_cycles = (u128::from(window_ms) * u128::from(policy.max_cpu_freq_hz)).div_ceil(1_000)
        * u128::from(policy.max_vcpus_per_host);
    let pmc_cycles = receipt.raw_quantity(ResourceUsage::PMC_CYCLES);
    if u128::from(pmc_cycles) > max_cycles {
        return Err(FabricError::Denied(format!(
            "TEE PMC cycles {pmc_cycles} exceeds physical ceiling {max_cycles}"
        )));
    }
    Ok(())
}

/// Check that `receipt` is the direct successor of `head`, the newest receipt of its chain.
fn extend_chain(
    head: Option<&ChainHead>,
    receipt: &UsageReceipt,
    receipt_hash: Digest32,
) -> FabricResult<()> {
    let (last_seq, last_hash) =
        head.map_or((0, UsageReceipt::CHAIN_START), |head| (head.seq, head.hash));
    if receipt.receipt_seq == last_seq && receipt_hash == last_hash {
        return Err(FabricError::AlreadyExists("UsageReceipt already recorded".into()));
    }
    if Some(receipt.receipt_seq) != last_seq.checked_add(1) {
        return Err(FabricError::InvalidState(format!(
            "receipt_seq {} does not follow {last_seq}",
            receipt.receipt_seq
        )));
    }
    if receipt.prev_receipt_hash != last_hash {
        return Err(FabricError::Denied(format!(
            "receipt_seq {} forks the chain: prev_receipt_hash is not the hash of receipt {last_seq}",
            receipt.receipt_seq
        )));
    }
    Ok(())
}

/// Owner of one side of a receipt: known only when this ledger recorded the owner and the receipt names the same one.
fn established_owner<'a>(
    recorded: Option<&'a PrincipalId>,
    claimed: Option<&PrincipalId>,
) -> FabricResult<Option<&'a PrincipalId>> {
    match (recorded, claimed) {
        (Some(recorded), Some(claimed)) if recorded != claimed => Err(FabricError::Denied(format!(
            "receipt names owner '{}' for a host owned by '{}'",
            claimed.0, recorded.0
        ))),
        (Some(recorded), Some(_)) => Ok(Some(recorded)),
        _ => Ok(None),
    }
}

fn aggregate_debit(state: &LedgerState, host: HostId) -> i64 {
    state
        .bilateral_balances
        .iter()
        .filter(|((a, _), &v)| *a == host && v < 0)
        .fold(0i64, |acc, (_, &v)| acc.saturating_add(v.saturating_neg()))
}

fn enforce_caps_locked(
    state: &LedgerState,
    policy: &LedgerPolicy,
    provider: HostId,
    consumer: HostId,
    delta: i64,
) -> FabricResult<()> {
    if delta < 0 {
        return Err(FabricError::InvalidState(
            "UsageReceipt credit delta cannot be negative".into(),
        ));
    }
    let current_bilat = state
        .bilateral_balances
        .get(&(provider, consumer))
        .copied()
        .unwrap_or(0);
    let next_bilat = current_bilat.saturating_add(delta);
    let max_bilat = i64::try_from(policy.max_bilateral_credit).unwrap_or(i64::MAX);
    if next_bilat > max_bilat {
        return Err(FabricError::Denied(format!(
            "bilateral credit {next_bilat} exceeds max_bilateral_credit {max_bilat}"
        )));
    }
    let next_agg_debit = aggregate_debit(state, consumer).saturating_add(delta);
    let max_agg_debit =
        i64::try_from(u64::from(policy.k_factor).saturating_mul(policy.max_debit)).unwrap_or(i64::MAX);
    if next_agg_debit > max_agg_debit {
        return Err(FabricError::Denied(format!(
            "consumer net debit {next_agg_debit} exceeds K*max_debit {max_agg_debit}"
        )));
    }
    Ok(())
}

fn hash_wal_record(rec: &LedgerLogRecord) -> Digest32 {
    let mut h = blake3::Hasher::new();
    h.update(b"fabric/ledger/wal/v1");
    h.update(&rec.seq.to_le_bytes());
    h.update(&rec.recorded_at_boot.as_millis().to_le_bytes());
    h.update(&rec.prev_record_digest.0);
    h.update(&rec.signed_envelope_cbor);
    Digest32(*h.finalize().as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn append_wal_and_audit(
    state: &mut LedgerState,
    kind: &str,
    actor_a: HostId,
    actor_b: HostId,
    units_delta: i64,
    requeue_waive: bool,
    recorded_at_boot: BootTime,
    signed_envelope_cbor: Vec<u8>,
) {
    let seq = u64::try_from(state.wal.len()).unwrap_or(u64::MAX).saturating_add(1);
    let prev_record_digest = state
        .wal
        .last()
        .map_or(Digest32([0u8; 32]), hash_wal_record);
    state.wal.push(LedgerLogRecord {
        seq,
        recorded_at_boot,
        prev_record_digest,
        signed_envelope_cbor,
    });
    state.audit.push(LedgerAuditEntry {
        seq,
        kind: kind.to_string(),
        actor_a,
        actor_b,
        units_delta,
        requeue_waive,
        recorded_at_boot,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use fabric_schema::cose::TierPerfWeight;
    use fabric_schema::runtime::RuntimeId;

    const WORKLOAD: [u8; 16] = [7; 16];

    struct Fixture {
        ledger: FabricLedger,
        alice: HostId,
        bob: HostId,
        carol: HostId,
        keys: BTreeMap<HostId, SigningKey>,
    }

    /// Three signing hosts owned by three principals named after them.
    fn fixture(policy: LedgerPolicy) -> Fixture {
        let ledger = FabricLedger::new(policy);
        let mut keys = BTreeMap::new();
        let mut host = |seed: u8, owner: &str| {
            let sk = SigningKey::from_bytes(&[seed; 32]);
            let id = HostId(sk.verifying_key().to_bytes());
            ledger.register_host_signer(id, sk.clone()).unwrap();
            ledger.set_owner_principal(id, owner).unwrap();
            keys.insert(id, sk);
            id
        };
        let (alice, bob, carol) = (host(1, "alice"), host(2, "bob"), host(3, "carol"));
        Fixture { ledger, alice, bob, carol, keys }
    }

    /// First receipt of `WORKLOAD`: `alice` provides 200 units to `bob` over one second.
    fn receipt(provider: HostId) -> UsageReceipt {
        UsageReceipt {
            provider_host_id: provider,
            workload_id: WORKLOAD,
            receipt_seq: UsageReceipt::FIRST_SEQ,
            prev_receipt_hash: UsageReceipt::CHAIN_START,
            window_start_boot: BootTime::from_millis(1_000),
            window_end_boot: BootTime::from_millis(2_000),
            runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).unwrap(),
            artifact_root: Digest32([3; 32]),
            oci_manifest_digest: None,
            fabric_kernel_digest: None,
            provider_owner_principal: Some(PrincipalId("alice".into())),
            consumer_charging_chain: vec![PrincipalId("bob".into())],
            pool_scope: None,
            trace_id: None,
            resource_vector: usage(200),
        }
    }

    fn usage(cpu_core_ms: u64) -> Vec<ResourceUsage> {
        vec![
            ResourceUsage::weighted(ResourceUsage::CPU_CORE_MS, cpu_core_ms, TierPerfWeight::ONE)
                .unwrap(),
        ]
    }

    fn successor(prev: &UsageReceipt) -> UsageReceipt {
        UsageReceipt {
            receipt_seq: prev.receipt_seq + 1,
            prev_receipt_hash: prev.chain_hash().unwrap(),
            ..prev.clone()
        }
    }

    impl Fixture {
        async fn admit(&self, receipt: &UsageReceipt, consumer: HostId) -> FabricResult<()> {
            let envelope = self.ledger.counter_sign_receipt(receipt, consumer).await?;
            self.ledger.record_window_receipt(envelope).await
        }

        async fn credit(&self, provider: HostId, consumer: HostId) -> i64 {
            self.ledger.query_balance(provider, consumer).await.unwrap()
        }

        fn sign(&self, receipt: &UsageReceipt, signers: &[HostId], aad: &[u8]) -> CoseSignEnvelope {
            let signers: Vec<_> = signers.iter().map(|id| (*id, &self.keys[id])).collect();
            CoseSignEnvelope::sign_ed25519_multi(
                &signers,
                Some(USAGE_RECEIPT_CONTENT_TYPE),
                minicbor::to_vec(receipt).unwrap(),
                aad,
            )
            .unwrap()
        }
    }

    #[tokio::test]
    async fn chain_admits_only_the_direct_successor() {
        let f = fixture(LedgerPolicy::default());
        let first = receipt(f.alice);
        f.admit(&first, f.bob).await.unwrap();
        assert!(matches!(f.admit(&first, f.bob).await, Err(FabricError::AlreadyExists(_))));

        let second = successor(&first);
        let gap = successor(&second);
        assert!(matches!(f.admit(&gap, f.bob).await, Err(FabricError::InvalidState(_))));
        let wrong_prev = UsageReceipt { prev_receipt_hash: Digest32([9; 32]), ..second.clone() };
        assert!(matches!(f.admit(&wrong_prev, f.bob).await, Err(FabricError::Denied(_))));
        assert_eq!(f.credit(f.alice, f.bob).await, 200);

        f.admit(&second, f.bob).await.unwrap();
        let fork = UsageReceipt { resource_vector: usage(1), ..second };
        assert!(matches!(f.admit(&fork, f.bob).await, Err(FabricError::InvalidState(_))));
        assert_eq!(f.credit(f.alice, f.bob).await, 400);
    }

    #[tokio::test]
    async fn chains_of_different_workloads_are_independent() {
        let f = fixture(LedgerPolicy::default());
        let first = receipt(f.alice);
        f.admit(&first, f.bob).await.unwrap();
        let other = UsageReceipt { workload_id: [8; 16], ..first };
        f.admit(&other, f.bob).await.unwrap();
        assert_eq!(f.credit(f.alice, f.bob).await, 400);
    }

    #[tokio::test]
    async fn envelope_needs_the_provider_and_one_counter_signer() {
        let f = fixture(LedgerPolicy::default());
        let r = receipt(f.alice);
        for signers in [
            vec![f.alice],
            vec![f.bob],
            vec![f.alice, f.alice],
            vec![f.bob, f.carol],
            vec![f.alice, f.bob, f.carol],
        ] {
            let envelope = f.sign(&r, &signers, USAGE_RECEIPT_AAD);
            assert!(f.ledger.record_window_receipt(envelope).await.is_err());
        }

        let mut tampered = f.sign(&r, &[f.alice, f.bob], USAGE_RECEIPT_AAD);
        let inflated = UsageReceipt { resource_vector: usage(999), ..r.clone() };
        tampered.payload = minicbor::to_vec(&inflated).unwrap();
        assert!(f.ledger.record_window_receipt(tampered).await.is_err());
        let other_domain = f.sign(&r, &[f.alice, f.bob], b"another domain");
        assert!(f.ledger.record_window_receipt(other_domain).await.is_err());

        assert_eq!(f.credit(f.alice, f.bob).await, 0);
        assert!(f.ledger.audit_log().unwrap().is_empty());
        let either_order = f.sign(&r, &[f.bob, f.alice], USAGE_RECEIPT_AAD);
        f.ledger.record_window_receipt(either_order).await.unwrap();
        assert_eq!(f.credit(f.alice, f.bob).await, 200);
    }

    #[tokio::test]
    async fn same_owner_usage_is_recorded_without_credit() {
        let f = fixture(LedgerPolicy::default());
        f.ledger.set_owner_principal(f.bob, "alice").unwrap();
        let r = UsageReceipt {
            consumer_charging_chain: vec![PrincipalId("alice".into())],
            ..receipt(f.alice)
        };
        f.admit(&r, f.bob).await.unwrap();
        assert_eq!(f.credit(f.alice, f.bob).await, 0);
        let audit = f.ledger.audit_log().unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!((audit[0].kind.as_str(), audit[0].units_delta), ("usage_receipt", 0));
    }

    #[tokio::test]
    async fn unknown_owner_on_either_side_earns_no_credit() {
        let f = fixture(LedgerPolicy::default());
        let provider_unclaimed =
            UsageReceipt { provider_owner_principal: None, ..receipt(f.alice) };
        f.admit(&provider_unclaimed, f.bob).await.unwrap();
        let consumer_unclaimed = UsageReceipt {
            workload_id: [8; 16],
            consumer_charging_chain: vec![],
            ..receipt(f.alice)
        };
        f.admit(&consumer_unclaimed, f.bob).await.unwrap();

        // `dave` signs but no owner was recorded for him, so his claim alone establishes nothing.
        let dave_key = SigningKey::from_bytes(&[4; 32]);
        let dave = HostId(dave_key.verifying_key().to_bytes());
        f.ledger.register_host_signer(dave, dave_key).unwrap();
        let to_dave = UsageReceipt {
            workload_id: [9; 16],
            consumer_charging_chain: vec![PrincipalId("dave".into())],
            ..receipt(f.alice)
        };
        f.admit(&to_dave, dave).await.unwrap();
        let by_dave = UsageReceipt {
            provider_owner_principal: Some(PrincipalId("dave".into())),
            ..receipt(dave)
        };
        f.admit(&by_dave, f.bob).await.unwrap();

        for (a, b) in [(f.alice, f.bob), (f.alice, dave), (dave, f.bob)] {
            assert_eq!(f.credit(a, b).await, 0);
        }
        assert_eq!(f.ledger.audit_log().unwrap().len(), 4);
    }

    fn settlement(storer: HostId, data_host: HostId) -> StorageSettlementReceipt {
        StorageSettlementReceipt {
            settlement_id: [5; 16],
            storer_host_id: storer,
            owner_host_id: data_host,
            byte_hours: 70,
            pos_challenge_epoch: 1,
        }
    }

    /// A host that signs but has no owner on record.
    fn unowned_host(f: &Fixture) -> HostId {
        let key = SigningKey::from_bytes(&[4; 32]);
        let id = HostId(key.verifying_key().to_bytes());
        f.ledger.register_host_signer(id, key).unwrap();
        id
    }

    /// Admits `settlement` and asserts it is recorded once with `units` credited to the storer.
    async fn assert_settles_with_credit(f: &Fixture, settlement: StorageSettlementReceipt, units: i64) {
        let (storer, data_host) = (settlement.storer_host_id, settlement.owner_host_id);
        f.ledger.settle_storage_byte_hours(settlement.clone()).await.unwrap();
        assert_eq!(f.credit(storer, data_host).await, units);
        assert_eq!(f.credit(data_host, storer).await, -units);
        let audit = f.ledger.audit_log().unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!((audit[0].kind.as_str(), audit[0].units_delta), ("storage_settlement", units));
        assert!(matches!(
            f.ledger.settle_storage_byte_hours(settlement).await,
            Err(FabricError::AlreadyExists(_))
        ));
    }

    #[tokio::test]
    async fn storage_settled_between_different_owners_credits_the_storer() {
        let f = fixture(LedgerPolicy::default());
        assert_settles_with_credit(&f, settlement(f.alice, f.bob), 70).await;
    }

    #[tokio::test]
    async fn storage_settled_between_hosts_of_one_owner_is_recorded_without_credit() {
        let f = fixture(LedgerPolicy::default());
        f.ledger.set_owner_principal(f.bob, "alice").unwrap();
        assert_settles_with_credit(&f, settlement(f.alice, f.bob), 0).await;
    }

    #[tokio::test]
    async fn storage_settled_by_a_storer_of_unknown_owner_earns_no_credit() {
        let f = fixture(LedgerPolicy::default());
        let dave = unowned_host(&f);
        assert_settles_with_credit(&f, settlement(dave, f.bob), 0).await;
    }

    #[tokio::test]
    async fn storage_settled_for_data_of_unknown_owner_earns_no_credit() {
        let f = fixture(LedgerPolicy::default());
        let dave = unowned_host(&f);
        assert_settles_with_credit(&f, settlement(f.alice, dave), 0).await;
    }

    #[tokio::test]
    async fn receipt_naming_another_owner_is_refused() {
        let f = fixture(LedgerPolicy::default());
        let provider = UsageReceipt {
            provider_owner_principal: Some(PrincipalId("carol".into())),
            ..receipt(f.alice)
        };
        assert!(matches!(f.admit(&provider, f.bob).await, Err(FabricError::Denied(_))));
        let consumer = UsageReceipt {
            consumer_charging_chain: vec![PrincipalId("carol".into())],
            ..receipt(f.alice)
        };
        assert!(matches!(f.admit(&consumer, f.bob).await, Err(FabricError::Denied(_))));
    }

    #[tokio::test]
    async fn physical_bounds_are_enforced_at_the_ceiling() {
        let policy = LedgerPolicy {
            max_cpu_freq_hz: 1_000_000,
            max_vcpus_per_host: 2,
            t_receipt_max_ms: 1_000,
            ..LedgerPolicy::default()
        };
        let f = fixture(policy);
        let pmc = |cycles| {
            vec![
                ResourceUsage::weighted(ResourceUsage::PMC_CYCLES, cycles, TierPerfWeight::ZERO)
                    .unwrap(),
            ]
        };
        let long_window =
            UsageReceipt { window_end_boot: BootTime::from_millis(2_001), ..receipt(f.alice) };
        for bad in [
            UsageReceipt { resource_vector: usage(2_001), ..receipt(f.alice) },
            UsageReceipt { resource_vector: pmc(2_000_001), ..receipt(f.alice) },
            long_window,
        ] {
            assert!(matches!(f.admit(&bad, f.bob).await, Err(FabricError::Denied(_))));
        }
        let at_cpu = UsageReceipt { resource_vector: usage(2_000), ..receipt(f.alice) };
        f.admit(&at_cpu, f.bob).await.unwrap();
        let at_pmc = UsageReceipt { resource_vector: pmc(2_000_000), ..successor(&at_cpu) };
        f.admit(&at_pmc, f.bob).await.unwrap();
        assert_eq!(f.credit(f.alice, f.bob).await, 2_000);
    }

    #[tokio::test]
    async fn caps_refuse_a_receipt_without_advancing_its_chain() {
        let f = fixture(LedgerPolicy {
            max_bilateral_credit: 250,
            max_debit: 150,
            k_factor: 2,
            ..LedgerPolicy::default()
        });
        let dormant = UsageReceipt { resource_vector: vec![], ..receipt(f.alice) };
        f.admit(&dormant, f.bob).await.unwrap();
        assert_eq!(f.credit(f.alice, f.bob).await, 0);

        let second = UsageReceipt { resource_vector: usage(200), ..successor(&dormant) };
        f.admit(&second, f.bob).await.unwrap();
        assert!(f.ledger.reciprocity_boost(f.bob, f.alice) > 0);

        let over = successor(&second);
        assert!(matches!(f.admit(&over, f.bob).await, Err(FabricError::Denied(_))));
        assert_eq!(f.credit(f.alice, f.bob).await, 200);
        let within = UsageReceipt { resource_vector: usage(50), ..over };
        f.admit(&within, f.bob).await.unwrap();
        assert_eq!(f.credit(f.alice, f.bob).await, 250);

        // `bob` owes 250 of an aggregate 300, so 50 more can be borrowed, and only from `carol`.
        let plan = f.ledger.plan_borrow_drain(f.bob, &[f.alice, f.carol], 50).unwrap();
        assert_eq!(plan.allocations.len(), 1);
        assert_eq!(plan.allocations[0].lender_host_id, f.carol);
        assert!(f.ledger.plan_borrow_drain(f.bob, &[f.alice, f.carol], 51).is_err());
        assert_eq!(f.ledger.verify_wal_chain().unwrap(), 3);
    }

    #[test]
    fn a_borrow_drain_borrows_from_a_lender_of_a_different_owner() {
        let f = fixture(LedgerPolicy::default());
        let plan = f.ledger.plan_borrow_drain(f.bob, &[f.alice], 50).unwrap();
        assert_eq!(plan.total_borrowed, 50);
        assert_eq!(
            plan.allocations,
            vec![BorrowAllocation { lender_host_id: f.alice, borrow_units: 50 }]
        );
    }

    #[test]
    fn a_borrow_drain_skips_a_lender_of_the_same_owner() {
        let f = fixture(LedgerPolicy::default());
        f.ledger.set_owner_principal(f.alice, "bob").unwrap();
        assert!(matches!(
            f.ledger.plan_borrow_drain(f.bob, &[f.alice], 50),
            Err(FabricError::Denied(_))
        ));
        let plan = f.ledger.plan_borrow_drain(f.bob, &[f.alice, f.carol], 50).unwrap();
        assert_eq!(
            plan.allocations,
            vec![BorrowAllocation { lender_host_id: f.carol, borrow_units: 50 }]
        );
    }

    #[test]
    fn a_borrow_drain_skips_a_lender_of_unknown_owner() {
        let f = fixture(LedgerPolicy::default());
        let unknown = unowned_host(&f);
        assert!(matches!(
            f.ledger.plan_borrow_drain(f.bob, &[unknown], 50),
            Err(FabricError::Denied(_))
        ));
        let plan = f.ledger.plan_borrow_drain(f.bob, &[unknown, f.carol], 50).unwrap();
        assert_eq!(
            plan.allocations,
            vec![BorrowAllocation { lender_host_id: f.carol, borrow_units: 50 }]
        );
    }

    #[test]
    fn a_borrow_drain_of_a_host_of_unknown_owner_borrows_from_no_one() {
        let f = fixture(LedgerPolicy::default());
        assert!(matches!(
            f.ledger.plan_borrow_drain(unowned_host(&f), &[f.alice, f.carol], 50),
            Err(FabricError::Denied(_))
        ));
    }

    #[test]
    fn a_borrow_drain_plans_exactly_the_lenders_that_would_mint_credit() {
        let f = fixture(LedgerPolicy::default());
        f.ledger.set_owner_principal(f.carol, "bob").unwrap();
        let lenders = [f.alice, f.carol, unowned_host(&f)];
        let plan = f.ledger.plan_borrow_drain(f.bob, &lenders, 50).unwrap();
        let planned: Vec<HostId> = plan.allocations.iter().map(|a| a.lender_host_id).collect();
        assert_eq!(planned, vec![f.alice]);
    }

    #[tokio::test]
    async fn wal_keeps_the_signed_envelope() {
        let f = fixture(LedgerPolicy::default());
        let envelope = f.sign(&receipt(f.alice), &[f.alice, f.bob], USAGE_RECEIPT_AAD);
        f.ledger.record_window_receipt(envelope.clone()).await.unwrap();
        let wal = f.ledger.wal_records().unwrap();
        let stored: CoseSignEnvelope = minicbor::decode(&wal[0].signed_envelope_cbor).unwrap();
        assert_eq!(stored, envelope);
    }
}
