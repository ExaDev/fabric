#![forbid(unsafe_code)]
//! Tier A Mutual-Credit Ledger (`FabricLedger`) implementing [`UsageLedger`]:
//! - Single-store append-only `COSE_Sign`/`COSE_Sign1` hash-chained `minicbor` `LedgerLogRecord` WAL
//! - Anti-self-dealing (`provider_owner_principal != consumer_root_owner_principal`)
//! - Proxy wall-clock & TEE `SecureTSC`/`PMC` upper-bound validation
//! - Bilateral `max_bilateral_credit` + `K * max_debit` anti-wash-trading caps & `BalanceCheckpoint`
//! - `StorageSettlementReceipt` settlement, `reciprocity_boost`, `requeue_waive`, & `fabric drain --borrow`

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    BalanceCheckpoint, CoseSignEnvelope, LedgerLogRecord, StorageSettlementReceipt, UsageReceipt,
};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult, UsageLedger};
use serde::{Deserialize, Serialize};

pub const USAGE_RECEIPT_AAD: &[u8] = b"fabric/ledger/usage-receipt/v1";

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

#[derive(Debug, Default)]
struct LedgerState {
    trusted_verifiers: BTreeMap<HostId, VerifyingKey>,
    signing_keys: BTreeMap<HostId, SigningKey>,
    owner_principals: BTreeMap<HostId, String>,
    seen_receipts: BTreeSet<[u8; 16]>,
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

    pub fn set_owner_principal(&self, host_id: HostId, principal: impl Into<String>) -> FabricResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        guard.owner_principals.insert(host_id, principal.into());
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
            let same_principal = match (
                guard.owner_principals.get(&peer),
                guard.owner_principals.get(&draining_host),
            ) {
                (Some(pa), Some(pb)) => pa == pb,
                _ => false,
            };
            if same_principal {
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
    async fn record_window_receipt(&self, receipt: UsageReceipt) -> FabricResult<()> {
        receipt.validate_invariants()?;

        if receipt.wall_clock_ms > self.policy.t_receipt_max_ms {
            return Err(FabricError::Denied(format!(
                "receipt wall_clock_ms {} exceeds T_receipt bound {}",
                receipt.wall_clock_ms, self.policy.t_receipt_max_ms
            )));
        }
        let max_cpu_ms = receipt
            .wall_clock_ms
            .saturating_mul(u64::from(self.policy.max_vcpus_per_host));
        if receipt.cpu_core_ms > max_cpu_ms {
            return Err(FabricError::Denied(format!(
                "inflated cpu_core_ms {} exceeds wall_clock_ms * max_vcpus ({max_cpu_ms})",
                receipt.cpu_core_ms
            )));
        }
        if let Some(pmc_cycles) = receipt.pmc_cycles {
            // `<= ceil(wall_clock_ms / 1000 * max_cpu_freq_hz) * max_vcpus`
            let budget = ((u128::from(receipt.wall_clock_ms)
                .saturating_mul(u128::from(self.policy.max_cpu_freq_hz)))
            .saturating_add(999)
                / 1_000)
                .saturating_mul(u128::from(self.policy.max_vcpus_per_host));
            if u128::from(pmc_cycles) > budget {
                return Err(FabricError::Denied(format!(
                    "TEE PMC cycles {pmc_cycles} exceeds physical ceiling {budget}"
                )));
            }
        }

        let units = compute_receipt_units(&receipt);
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;

        if guard.seen_receipts.contains(&receipt.receipt_id) {
            return Err(FabricError::AlreadyExists(
                "duplicate UsageReceipt receipt_id".into(),
            ));
        }

        if let (Some(p_owner), Some(c_owner)) = (
            guard.owner_principals.get(&receipt.provider_host_id),
            guard.owner_principals.get(&receipt.consumer_host_id),
        ) {
            if p_owner == c_owner {
                return Err(FabricError::Denied(
                    "provider_owner_principal == consumer_root_owner_principal anti-self-dealing violation"
                        .into(),
                ));
            }
        }

        if units > 0 {
            enforce_caps_locked(
                &guard,
                &self.policy,
                receipt.provider_host_id,
                receipt.consumer_host_id,
                units,
            )?;
            let pb = guard
                .bilateral_balances
                .entry((receipt.provider_host_id, receipt.consumer_host_id))
                .or_insert(0);
            *pb = pb.saturating_add(units);
            let cb = guard
                .bilateral_balances
                .entry((receipt.consumer_host_id, receipt.provider_host_id))
                .or_insert(0);
            *cb = cb.saturating_sub(units);
        }

        guard.seen_receipts.insert(receipt.receipt_id);
        let raw_cbor = minicbor::to_vec(&receipt)
            .map_err(|e| FabricError::InvalidState(format!("encode UsageReceipt: {e}")))?;
        append_wal_and_audit(
            &mut guard,
            "usage_receipt",
            receipt.provider_host_id,
            receipt.consumer_host_id,
            units,
            false,
            receipt.window_end_boot,
            raw_cbor,
        );
        Ok(())
    }

    async fn counter_sign_receipt(&self, receipt: &UsageReceipt) -> FabricResult<CoseSignEnvelope> {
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
            .get(&receipt.consumer_host_id)
            .ok_or_else(|| FabricError::NotFound("consumer signing key missing".into()))?;
        let payload = minicbor::to_vec(receipt)
            .map_err(|e| FabricError::InvalidState(format!("encode UsageReceipt: {e}")))?;
        let env = CoseSignEnvelope::sign_ed25519_multi(
            &[
                (receipt.provider_host_id, p_sk),
                (receipt.consumer_host_id, c_sk),
            ],
            Some("application/fabric-usage-receipt+cbor"),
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
        let units = i64::try_from(settlement.byte_hours).unwrap_or(i64::MAX);
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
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
        enforce_caps_locked(
            &guard,
            &self.policy,
            settlement.storer_host_id,
            settlement.owner_host_id,
            units,
        )?;
        guard
            .last_pos_epoch
            .insert(pair, settlement.pos_challenge_epoch);
        guard.seen_settlements.insert(settlement.settlement_id);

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

fn compute_receipt_units(r: &UsageReceipt) -> i64 {
    let raw = (r.cpu_core_ms / 100)
        .saturating_add(r.gpu_ms / 10)
        .saturating_add(r.mem_kib_ms / (1024 * 1024))
        .saturating_add(r.storage_kib_ms / (4 * 1024 * 1024))
        .saturating_add(r.net_bytes / (1024 * 1024));
    i64::try_from(raw).unwrap_or(i64::MAX)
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
    use fabric_schema::clock::ClockSourceKind;
    use fabric_schema::identity::EntityId;

    fn signer(seed: u8) -> (HostId, SigningKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        (HostId(sk.verifying_key().to_bytes()), sk)
    }

    fn base_receipt(id: u8, provider: HostId, consumer: HostId) -> UsageReceipt {
        UsageReceipt {
            receipt_id: [id; 16],
            provider_host_id: provider,
            consumer_host_id: consumer,
            owner_entity_id: EntityId([9; 32]),
            clock_source: ClockSourceKind::TeeSecureTsc,
            window_start_boot: BootTime::from_millis(1_000),
            window_end_boot: BootTime::from_millis(2_000),
            wall_clock_ms: 1_000,
            cpu_core_ms: 10_000,
            mem_kib_ms: 0,
            gpu_ms: 1_000,
            storage_kib_ms: 0,
            net_bytes: 0,
            charging_chain: vec![provider, consumer],
            pmc_cycles: Some(5_000_000_000),
        }
    }

    #[tokio::test]
    async fn ledger_enforces_tee_pmc_anti_wash_trading_and_borrow_drain() {
        let ledger = FabricLedger::new(LedgerPolicy {
            max_bilateral_credit: 250,
            max_debit: 150,
            k_factor: 2, // aggregate max debit = 300
            max_cpu_freq_hz: 5_000_000_000,
            max_vcpus_per_host: 16,
            t_receipt_max_ms: 10_000,
        });
        let (h1, sk1) = signer(1);
        let (h2, sk2) = signer(2);
        let (h3, sk3) = signer(3);
        ledger.register_host_signer(h1, sk1).unwrap();
        ledger.register_host_signer(h2, sk2).unwrap();
        ledger.register_host_signer(h3, sk3).unwrap();
        ledger.set_owner_principal(h1, "alice").unwrap();
        ledger.set_owner_principal(h2, "bob").unwrap();
        ledger.set_owner_principal(h3, "carol").unwrap();

        // Dormant zero-metric receipt commits 0 debit cleanly.
        let mut dormant = base_receipt(1, h1, h2);
        dormant.cpu_core_ms = 0;
        dormant.gpu_ms = 0;
        dormant.pmc_cycles = None;
        ledger.record_window_receipt(dormant).await.unwrap();
        assert_eq!(ledger.query_balance(h1, h2).await.unwrap(), 0);

        // Inflated PMC exceeding physical hardware envelope is denied!
        let mut inflated = base_receipt(2, h1, h2);
        inflated.pmc_cycles = Some(u64::MAX);
        assert!(matches!(
            ledger.record_window_receipt(inflated).await,
            Err(FabricError::Denied(_))
        ));

        // Valid COSE_Sign counter-signed receipt credits h1 (+200) and boosts reciprocity.
        let r = base_receipt(3, h1, h2); // 100 cpu + 100 gpu = 200 units
        let cose = ledger.counter_sign_receipt(&r).await.unwrap();
        assert_eq!(cose.signatures.len(), 2);
        ledger.record_window_receipt(r).await.unwrap();
        assert_eq!(ledger.query_balance(h1, h2).await.unwrap(), 200);
        assert!(ledger.reciprocity_boost(h2, h1) > 0);

        // Attempt to push h2 over bilateral cap (200 + 200 = 400 > 250) fails closed!
        let r2 = base_receipt(4, h1, h2);
        assert!(matches!(
            ledger.record_window_receipt(r2).await,
            Err(FabricError::Denied(_))
        ));

        // Borrow drain splits cleanly across peers within aggregate cap (already owes 200, max=300 -> room 100).
        let plan = ledger.plan_borrow_drain(h2, &[h1, h3], 100).unwrap();
        assert_eq!(plan.total_borrowed, 100);
        assert!(ledger.plan_borrow_drain(h2, &[h1, h3], 200).is_err());

        // Same owner principal denied cleanly!
        ledger.set_owner_principal(h3, "alice").unwrap();
        assert!(matches!(
            ledger
                .record_window_receipt(base_receipt(5, h1, h3))
                .await,
            Err(FabricError::Denied(_))
        ));

        assert!(ledger.verify_wal_chain().unwrap() >= 1);
    }
}
