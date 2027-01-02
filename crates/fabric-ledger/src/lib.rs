#![forbid(unsafe_code)]
//! Tier A Mutual-Credit Ledger (`FabricLedger`) implementing [`UsageLedger`]:
//! - Single-store append-only `COSE_Sign`/`COSE_Sign1` hash-chained `minicbor` `LedgerLogRecord` WAL
//! - `UsageReceipt` hash chains per `(provider_host_id, workload_id)`, admitted only with both signatures
//! - Usage between two fabrics admitted only under a `PeeringGrant` that is in force
//! - Credit minted only when `provider_owner_principal != consumer_root_owner_principal` and both are known
//! - Proxy wall-clock & TEE `SecureTSC`/`PMC` upper-bound validation
//! - Bilateral `max_bilateral_credit` + `K * max_debit` anti-wash-trading caps
//! - `BalanceCheckpoint` rollups ([`checkpoint`]) that both hosts or a quorum sign, after which Loop 1 reclaims the records that they cover
//! - `StorageSettlementReceipt` settlement (credit follows the same owner rule as `UsageReceipt`), `reciprocity_boost`, `requeue_waive`, & `fabric drain --borrow`
//! - A log on disk ([`FabricLedger::open`]) that a ledger comes back from after a restart
//! - Metering windows ([`windows`]) that throttle a workload whose consumer does not counter-sign within `T_receipt_grace`

pub mod checkpoint;
pub mod root;
mod wal;
pub mod windows;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    BorrowAllocation, BorrowDrainPlan, CoseSignEnvelope, LedgerLogRecord,
    PeeringGrant, ResourceUsage, StorageSettlementReceipt, USAGE_RECEIPT_AAD, USAGE_RECEIPT_CONTENT_TYPE,
    UsageReceipt, mints_credit,
};
use fabric_schema::identity::{FabricId, HostId, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult, UsageLedger};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use checkpoint::{Checkpoints, Covered, Uncovered};
use wal::Wal;
pub use wal::Reclaimed;

/// Quantitative bounds enforced on every metered window receipt and bilateral balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LedgerPolicy {
    pub max_bilateral_credit: u64,
    pub max_debit: u64,
    pub k_factor: u32,
    pub max_cpu_freq_hz: u64,
    pub max_vcpus_per_host: u32,
    pub t_receipt_max_ms: u64,
    /// `T_receipt_grace`: how long after the end of a window its receipt may be counter-signed. Shorter than `T_receipt`, which [`windows::ReceiptWindows::new`] checks.
    pub t_receipt_grace_ms: u64,
    /// How long two hosts let receipts gather before they sign the next `BalanceCheckpoint`.
    pub t_checkpoint_ms: u64,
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
            t_receipt_grace_ms: 15_000,
            t_checkpoint_ms: 3_600_000,
        }
    }
}

/// What [`LedgerAuditEntry::kind`] is for each kind of record.
mod kind {
    pub(crate) const RECEIPT: &str = "usage_receipt";
    pub(crate) const SETTLEMENT: &str = "storage_settlement";
    pub(crate) const WAIVER: &str = "requeue_waive";
    pub(crate) const CHECKPOINT: &str = "balance_checkpoint";
}

/// Structured audit entry stored alongside WAL records for `fabric audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct LedgerAuditEntry {
    #[n(0)]
    pub seq: u64,
    #[n(1)]
    pub kind: String,
    #[n(2)]
    pub actor_a: HostId,
    #[n(3)]
    pub actor_b: HostId,
    #[n(4)]
    pub units_delta: i64,
    #[n(5)]
    pub requeue_waive: bool,
    #[n(6)]
    pub recorded_at_boot: BootTime,
}

/// What bounds the receipts of one workload.
///
/// The consumer cannot see what the workload used. So time on a clock multiplied by the slot cap is the ceiling, and a count of cycles is evidence only if the TEE of the workload attests its counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadMeter {
    /// The slot cap: the processors that the workload was given.
    pub vcpus: u32,
    /// Whether an accepted quote of the VM of the workload attests counters that its host cannot change.
    pub attested_cycles: bool,
}

/// Newest admitted receipt of one `(provider_host_id, workload_id)` chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChainHead {
    seq: u64,
    hash: Digest32,
}

#[derive(Debug, Default)]
struct LedgerState {
    trusted_verifiers: BTreeMap<HostId, VerifyingKey>,
    signing_keys: BTreeMap<HostId, SigningKey>,
    /// Hosts of other fabrics. Every other host with a trusted key is of the fabric of this ledger.
    foreign_hosts: BTreeMap<HostId, FabricId>,
    /// The other fabric of each registered `PeeringGrant`, and when the grant ends on the clock of this host.
    peerings: BTreeMap<[u8; 16], (FabricId, BootTime)>,
    owner_principals: BTreeMap<HostId, PrincipalId>,
    receipt_chains: BTreeMap<(HostId, [u8; 16]), ChainHead>,
    meters: BTreeMap<(HostId, [u8; 16]), WorkloadMeter>,
    seen_settlements: BTreeSet<[u8; 16]>,
    /// Oriented bilateral net credit: `balances[(a, b)]` > 0 means `a` has net credit owed by `b`.
    bilateral_balances: BTreeMap<(HostId, HostId), i64>,
    checkpoints: Checkpoints,
    last_pos_epoch: BTreeMap<(HostId, HostId), u64>,
    wal: Wal,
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

    /// Open the ledger whose log is in `dir`, which is created if it is not there. Every balance, chain and checkpoint is as it was. Keys, owners, meters and grants are not in the log and have to be given again.
    ///
    /// # Errors
    /// `FabricError::InvalidState` if a file of the log is missing or damaged.
    pub fn open(policy: LedgerPolicy, dir: &Path) -> FabricResult<Self> {
        let (wal, audit) = Wal::open(dir)?;
        let mut state = LedgerState::default();
        for (record, entry) in wal.records().zip(audit) {
            state.replay(record, &entry)?;
            state.audit.push(entry);
        }
        state.wal = wal;
        Ok(Self { policy, state: Mutex::new(state) })
    }

    pub const fn policy(&self) -> LedgerPolicy {
        self.policy
    }

    /// Trust `host_id` of the fabric of this ledger, and hold its key so that [`UsageLedger::counter_sign_receipt`] can sign for it. Fails as [`Self::register_host_verifier`] does.
    pub fn register_host_signer(&self, host_id: HostId, sk: SigningKey) -> FabricResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        trust_host(&mut guard, host_id, sk.verifying_key(), None)?;
        guard.signing_keys.insert(host_id, sk);
        Ok(())
    }

    /// Trust receipts that `host_id` signs with the key `vk`, for a host that signs for itself.
    ///
    /// `foreign_fabric` is the fabric of a host that is not of the fabric of this ledger. Fails with `AlreadyExists` when the host is registered in another fabric, because a host that moved between them would leave the `PeeringGrant` check.
    pub fn register_host_verifier(
        &self,
        host_id: HostId,
        vk: VerifyingKey,
        foreign_fabric: Option<FabricId>,
    ) -> FabricResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        trust_host(&mut guard, host_id, vk, foreign_fabric)
    }

    /// Admit usage between `local_fabric`, the fabric of this ledger, and the other side of the grant until the grant expires.
    ///
    /// `issuer_signer` and `peer_signer` are the keys that the caller has established for the two fabrics, and `now_ms` is the present time on the clock that `expires_at_ms` of the grant is on. The rest of the lifetime is counted on the boot clock of this host, so a later change of that other clock does not extend it. Fails when [`PeeringGrant::verify`] does, and with `Denied` when the grant does not name `local_fabric`.
    pub fn register_peering_grant(
        &self,
        envelope: &CoseSignEnvelope,
        issuer_signer: (HostId, VerifyingKey),
        peer_signer: (HostId, VerifyingKey),
        local_fabric: FabricId,
        now_ms: u64,
    ) -> FabricResult<()> {
        let registered_at = BootTime::now();
        let grant = PeeringGrant::verify(envelope, issuer_signer, peer_signer, now_ms)?;
        let other = if grant.issuer_fabric_id == local_fabric {
            grant.peer_fabric_id
        } else if grant.peer_fabric_id == local_fabric {
            grant.issuer_fabric_id
        } else {
            return Err(FabricError::Denied("the PeeringGrant is between two other fabrics".into()));
        };
        let ends_at = registered_at.checked_add_ms(grant.expires_at_ms - now_ms)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        guard.peerings.insert(grant.grant_id, (other, ends_at));
        Ok(())
    }

    /// Admit no usage under the grant `grant_id` from now on. One that is not registered is no error.
    pub fn remove_peering_grant(&self, grant_id: [u8; 16]) -> FabricResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        guard.peerings.remove(&grant_id);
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

    /// Bound the receipts of `workload_id` on `provider` by `meter` from now on. A workload without a meter is bounded by the processors that a host can have, and its cycles are not evidence.
    pub fn meter_workload(
        &self,
        provider: HostId,
        workload_id: [u8; 16],
        meter: WorkloadMeter,
    ) -> FabricResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        guard.meters.insert((provider, workload_id), meter);
        Ok(())
    }

    /// Forget the owner of `host_id`, which then neither borrows nor lends.
    pub fn remove_owner_principal(&self, host_id: HostId) -> FabricResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        guard.owner_principals.remove(&host_id);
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
        let seq = append_wal_and_audit(
            &mut guard,
            kind::WAIVER,
            provider,
            consumer,
            0,
            true,
            at_boot,
            workload_id.to_vec(),
        )?;
        guard.enter_waiver(seq, provider, consumer);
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
            // `mints_credit` has skipped every lender of a draining host without an owner, so the caps are not the reason then.
            let reason = if guard.owner_principals.contains_key(&draining_host) {
                format!("{remaining} units exceed bilateral/K*max_debit caps of the peers with another recorded owner")
            } else {
                "no owner is recorded for the draining host".into()
            };
            return Err(FabricError::Denied(format!("drain --borrow denied: {reason}")));
        }

        Ok(BorrowDrainPlan {
            draining_host,
            total_borrowed: required_units,
            allocations,
        })
    }

    /// The records that are not reclaimed, oldest first.
    pub fn wal_records(&self) -> FabricResult<Vec<LedgerLogRecord>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        Ok(guard.wal.records().cloned().collect())
    }

    pub fn audit_log(&self) -> FabricResult<Vec<LedgerAuditEntry>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        Ok(guard.audit.clone())
    }

    /// Verify that every record links to the one before it (`prev_record_digest`), across what was reclaimed. Returns how many records there are.
    pub fn verify_wal_chain(&self) -> FabricResult<usize> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        guard.wal.verify()
    }

    /// Admit a receipt as [`UsageLedger::record_window_receipt`] does, with `now` as the time on the boot clock of this host.
    fn record_window_receipt_at(&self, envelope: CoseSignEnvelope, now: BootTime) -> FabricResult<()> {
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
        check_peering(&guard, provider, consumer, now)?;
        receipt.validate_invariants()?;
        let meter = guard.meters.get(&(provider, receipt.workload_id));
        enforce_physical_bounds(&self.policy, meter, &receipt)?;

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

        let seq = append_wal_and_audit(
            &mut guard,
            kind::RECEIPT,
            provider,
            consumer,
            units,
            false,
            receipt.window_end_boot,
            signed_envelope_cbor,
        )?;
        guard.enter_receipt(seq, consumer, &receipt, receipt_hash, units);
        Ok(())
    }

    /// Admit a receipt as [`UsageLedger::record_window_receipt`] does.
    pub fn record_receipt(&self, envelope: CoseSignEnvelope) -> FabricResult<()> {
        self.record_window_receipt_at(envelope, BootTime::now())
    }

    /// The number and the hash of the newest receipt of `workload_id` on `provider`, also once it was reclaimed.
    pub fn newest_receipt(&self, provider: HostId, workload_id: [u8; 16]) -> FabricResult<Option<(u64, Digest32)>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| FabricError::Transport("ledger lock poisoned".into()))?;
        Ok(guard.receipt_chains.get(&(provider, workload_id)).map(|head| (head.seq, head.hash)))
    }
}

/// What a record changes once it is in the log. A restart does the same with each record of the log.
impl LedgerState {
    fn credit(&mut self, earner: HostId, other: HostId, units: i64) {
        if units > 0 {
            let earned = self.bilateral_balances.entry((earner, other)).or_insert(0);
            *earned = earned.saturating_add(units);
            let owed = self.bilateral_balances.entry((other, earner)).or_insert(0);
            *owed = owed.saturating_sub(units);
        }
    }

    fn enter_receipt(&mut self, seq: u64, consumer: HostId, receipt: &UsageReceipt, hash: Digest32, units: i64) {
        let (earner, workload_id) = (receipt.provider_host_id, receipt.workload_id);
        self.credit(earner, consumer, units);
        let head = ChainHead { seq: receipt.receipt_seq, hash };
        self.receipt_chains.insert((earner, workload_id), head);
        let covered_by = Covered::Receipt { workload_id, head };
        self.checkpoints.add(Uncovered { seq, earner, units, covered_by }, consumer);
    }

    fn enter_settlement(&mut self, seq: u64, settlement: &StorageSettlementReceipt, units: i64) {
        let (storer, owner) = (settlement.storer_host_id, settlement.owner_host_id);
        self.credit(storer, owner, units);
        self.last_pos_epoch.insert((storer, owner), settlement.pos_challenge_epoch);
        self.seen_settlements.insert(settlement.settlement_id);
        let covered_by = Covered::Settlement { pos_challenge_epoch: settlement.pos_challenge_epoch };
        self.checkpoints.add(Uncovered { seq, earner: storer, units, covered_by }, owner);
    }

    fn enter_waiver(&mut self, seq: u64, provider: HostId, consumer: HostId) {
        let waiver = Uncovered { seq, earner: provider, units: 0, covered_by: Covered::Next };
        self.checkpoints.add(waiver, consumer);
    }

    /// Enter a record that was in the log before. The units are those of the time it was recorded, whoever owns the hosts now.
    fn replay(&mut self, record: &LedgerLogRecord, entry: &LedgerAuditEntry) -> FabricResult<()> {
        let (seq, stored) = (record.seq, record.signed_envelope_cbor.as_slice());
        let invalid = |e: minicbor::decode::Error| {
            FabricError::InvalidState(format!("decode {} record {seq}: {e}", entry.kind))
        };
        let envelope = || minicbor::decode::<CoseSignEnvelope>(stored).map_err(invalid);
        match entry.kind.as_str() {
            kind::RECEIPT => {
                let receipt: UsageReceipt = minicbor::decode(&envelope()?.payload).map_err(invalid)?;
                let hash = receipt.chain_hash()?;
                self.enter_receipt(seq, entry.actor_b, &receipt, hash, entry.units_delta);
            }
            kind::SETTLEMENT => {
                let settlement = minicbor::decode(stored).map_err(invalid)?;
                self.enter_settlement(seq, &settlement, entry.units_delta);
            }
            kind::WAIVER => self.enter_waiver(seq, entry.actor_a, entry.actor_b),
            kind::CHECKPOINT => {
                let checkpoint = minicbor::decode(&envelope()?.payload).map_err(invalid)?;
                self.enter_checkpoint(seq, checkpoint, stored)?;
            }
            other => {
                return Err(FabricError::InvalidState(format!("record {seq} is of an unknown kind '{other}'")));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl UsageLedger for FabricLedger {
    async fn record_window_receipt(&self, envelope: CoseSignEnvelope) -> FabricResult<()> {
        self.record_receipt(envelope)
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

    async fn commit_balance_checkpoint(&self, envelope: CoseSignEnvelope) -> FabricResult<()> {
        self.commit_checkpoint(&envelope)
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
        let raw_cbor = minicbor::to_vec(&settlement)
            .map_err(|e| FabricError::InvalidState(format!("encode settlement: {e}")))?;
        let seq = append_wal_and_audit(
            &mut guard,
            kind::SETTLEMENT,
            settlement.storer_host_id,
            settlement.owner_host_id,
            units,
            false,
            BootTime::now(),
            raw_cbor,
        )?;
        guard.enter_settlement(seq, &settlement, units);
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

/// Refuse a window longer than `T_receipt`, processor time beyond the slot cap in it, and cycles that are not attested or that the processors cannot do in it.
fn enforce_physical_bounds(
    policy: &LedgerPolicy,
    meter: Option<&WorkloadMeter>,
    receipt: &UsageReceipt,
) -> FabricResult<()> {
    let window_ms = receipt.window_ms();
    if window_ms > policy.t_receipt_max_ms {
        return Err(FabricError::Denied(format!(
            "receipt window {window_ms} ms exceeds T_receipt bound {}",
            policy.t_receipt_max_ms
        )));
    }
    let vcpus = meter.map_or(policy.max_vcpus_per_host, |meter| meter.vcpus.min(policy.max_vcpus_per_host));
    let max_cpu_ms = u128::from(window_ms) * u128::from(vcpus);
    let cpu_core_ms = receipt.raw_quantity(ResourceUsage::CPU_CORE_MS);
    if u128::from(cpu_core_ms) > max_cpu_ms {
        return Err(FabricError::Denied(format!(
            "inflated cpu_core_ms {cpu_core_ms} exceeds window * slot cap ({max_cpu_ms})"
        )));
    }
    let counts_cycles =
        receipt.resource_vector.iter().any(|usage| usage.dimension_id == ResourceUsage::PMC_CYCLES);
    if counts_cycles && !meter.is_some_and(|meter| meter.attested_cycles) {
        return Err(FabricError::Denied("no accepted quote attests the PMC cycles of the workload".into()));
    }
    let max_cycles = (u128::from(window_ms) * u128::from(policy.max_cpu_freq_hz)).div_ceil(1_000)
        * u128::from(vcpus);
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

/// Returns the number of the record, which is durable then. Nothing changes if it fails.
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
) -> FabricResult<u64> {
    let entry = state.wal.append(recorded_at_boot, signed_envelope_cbor, |seq| LedgerAuditEntry {
        seq,
        kind: kind.to_string(),
        actor_a,
        actor_b,
        units_delta,
        requeue_waive,
        recorded_at_boot,
    })?;
    let seq = entry.seq;
    state.audit.push(entry);
    Ok(seq)
}

/// Record the key and the fabric of a host, `None` for the fabric of this ledger.
fn trust_host(
    state: &mut LedgerState,
    host_id: HostId,
    vk: VerifyingKey,
    foreign_fabric: Option<FabricId>,
) -> FabricResult<()> {
    if state.trusted_verifiers.contains_key(&host_id)
        && state.foreign_hosts.get(&host_id).copied() != foreign_fabric
    {
        return Err(FabricError::AlreadyExists("the host is registered in another fabric".into()));
    }
    state.trusted_verifiers.insert(host_id, vk);
    if let Some(fabric) = foreign_fabric {
        state.foreign_hosts.insert(host_id, fabric);
    }
    Ok(())
}

/// Refuse usage that crosses a fabric border without a `PeeringGrant` in force at `now`.
///
/// One side has to be of the fabric of this ledger, because a grant covers its two fabrics alone and never a third one.
fn check_peering(state: &LedgerState, provider: HostId, consumer: HostId, now: BootTime) -> FabricResult<()> {
    let foreign = match (state.foreign_hosts.get(&provider), state.foreign_hosts.get(&consumer)) {
        (None, None) => return Ok(()),
        (Some(fabric), None) | (None, Some(fabric)) => fabric,
        (Some(_), Some(_)) => {
            return Err(FabricError::Denied(
                "neither side of the UsageReceipt is a host of this fabric".into(),
            ));
        }
    };
    if state.peerings.values().any(|(fabric, ends_at)| fabric == foreign && now < *ends_at) {
        Ok(())
    } else {
        Err(FabricError::Denied(format!(
            "no PeeringGrant is in force with the fabric {}",
            foreign.to_hex()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fabric_schema::cose::{PEERING_GRANT_AAD, TierPerfWeight};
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
    async fn a_host_known_only_by_its_public_key_counter_signs() {
        let f = fixture(LedgerPolicy::default());
        let key = SigningKey::from_bytes(&[4; 32]);
        let dave = HostId(key.verifying_key().to_bytes());
        let signers = [(f.alice, &f.keys[&f.alice]), (dave, &key)];
        let envelope = CoseSignEnvelope::sign_ed25519_multi(
            &signers,
            Some(USAGE_RECEIPT_CONTENT_TYPE),
            minicbor::to_vec(receipt(f.alice)).unwrap(),
            USAGE_RECEIPT_AAD,
        )
        .unwrap();
        assert!(f.ledger.record_window_receipt(envelope.clone()).await.is_err());

        f.ledger.register_host_verifier(dave, key.verifying_key(), None).unwrap();
        f.ledger.record_window_receipt(envelope).await.unwrap();
        // The ledger holds no key to sign for that host itself.
        assert!(matches!(
            f.ledger.counter_sign_receipt(&receipt(f.alice), dave).await,
            Err(FabricError::NotFound(_))
        ));
    }

    const HERE: FabricId = FabricId([1; 5]);
    const THERE: FabricId = FabricId([2; 5]);
    const ELSEWHERE: FabricId = FabricId([3; 5]);
    const GRANT_TTL_MS: u64 = 60_000;

    fn grant(grant_id: u8, issuer: FabricId, peer: FabricId) -> PeeringGrant {
        PeeringGrant {
            grant_id: [grant_id; 16],
            peering_hop: 0,
            issuer_fabric_id: issuer,
            peer_fabric_id: peer,
            residency_allow: vec![],
            bilateral_wg_vip: [0; 16],
            expires_at_ms: 1_000 + GRANT_TTL_MS,
        }
    }

    /// The fixture with `bob` as a host of `THERE`. `alice` signs grants for `HERE` and `bob` for `THERE`.
    fn peered_fixture() -> Fixture {
        let f = fixture(LedgerPolicy::default());
        let ledger = FabricLedger::default();
        for (id, owner, fabric) in [(f.alice, "alice", None), (f.bob, "bob", Some(THERE)), (f.carol, "carol", Some(ELSEWHERE))] {
            ledger.register_host_verifier(id, f.keys[&id].verifying_key(), fabric).unwrap();
            ledger.set_owner_principal(id, owner).unwrap();
        }
        Fixture { ledger, ..f }
    }

    impl Fixture {
        fn peer(&self, grant: &PeeringGrant, signers: &[HostId]) -> FabricResult<()> {
            let signers: Vec<_> = signers.iter().map(|id| (*id, &self.keys[id])).collect();
            let payload = minicbor::to_vec(grant).unwrap();
            let envelope =
                CoseSignEnvelope::sign_ed25519_multi(&signers, None, payload, PEERING_GRANT_AAD).unwrap();
            let party = |id: HostId| (id, self.keys[&id].verifying_key());
            self.ledger.register_peering_grant(&envelope, party(self.alice), party(self.bob), HERE, 1_000)
        }

        fn admit_at(&self, receipt: &UsageReceipt, consumer: HostId, now: BootTime) -> FabricResult<()> {
            let envelope = self.sign(receipt, &[receipt.provider_host_id, consumer], USAGE_RECEIPT_AAD);
            self.ledger.record_window_receipt_at(envelope, now)
        }
    }

    #[tokio::test]
    async fn usage_between_two_fabrics_needs_a_grant_in_force() {
        let f = peered_fixture();
        let r = receipt(f.alice);
        let refused = |result: FabricResult<()>| matches!(result, Err(FabricError::Denied(m)) if m.contains("PeeringGrant is in force"));
        assert!(refused(f.admit_at(&r, f.bob, BootTime::now())));

        f.peer(&grant(1, HERE, THERE), &[f.alice, f.bob]).unwrap();
        let ended = BootTime::now().checked_add_ms(GRANT_TTL_MS).unwrap();
        assert!(refused(f.admit_at(&r, f.bob, ended)));
        assert_eq!(f.credit(f.alice, f.bob).await, 0);
        assert!(f.ledger.audit_log().unwrap().is_empty());

        f.admit_at(&r, f.bob, BootTime::now()).unwrap();
        assert_eq!(f.credit(f.alice, f.bob).await, 200);

        for _ in 0..2 {
            f.ledger.remove_peering_grant([1; 16]).unwrap();
        }
        assert!(refused(f.admit_at(&successor(&r), f.bob, BootTime::now())));
    }

    #[tokio::test]
    async fn an_expired_grant_does_not_hide_its_renewal() {
        let f = peered_fixture();
        f.peer(&grant(1, HERE, THERE), &[f.alice, f.bob]).unwrap();
        let ended = BootTime::now().checked_add_ms(GRANT_TTL_MS).unwrap();
        // The other fabric issues the renewal, so the order of the two sides does not matter.
        let renewal = PeeringGrant { expires_at_ms: 1_000 + 3 * GRANT_TTL_MS, ..grant(2, THERE, HERE) };
        f.peer(&renewal, &[f.alice, f.bob]).unwrap();
        f.admit_at(&receipt(f.alice), f.bob, ended).unwrap();
    }

    #[tokio::test]
    async fn a_grant_covers_its_two_fabrics_alone() {
        let f = peered_fixture();
        f.peer(&grant(1, HERE, THERE), &[f.alice, f.bob]).unwrap();
        let now = BootTime::now();
        let to_carol = UsageReceipt {
            consumer_charging_chain: vec![PrincipalId("carol".into())],
            ..receipt(f.alice)
        };
        assert!(matches!(
            f.admit_at(&to_carol, f.carol, now),
            Err(FabricError::Denied(m)) if m.contains("no PeeringGrant is in force")
        ));
        let between_others = UsageReceipt {
            provider_owner_principal: Some(PrincipalId("bob".into())),
            consumer_charging_chain: vec![PrincipalId("carol".into())],
            ..receipt(f.bob)
        };
        assert!(matches!(
            f.admit_at(&between_others, f.carol, now),
            Err(FabricError::Denied(m)) if m.contains("neither side")
        ));
    }

    #[tokio::test]
    async fn a_grant_that_does_not_bind_both_fabrics_is_refused() {
        let f = peered_fixture();
        let valid = grant(1, HERE, THERE);
        for (offered, signers, case) in [
            (valid.clone(), vec![f.alice], "one signature"),
            (valid.clone(), vec![f.alice, f.carol], "a signature of a third fabric"),
            (PeeringGrant { peering_hop: 1, ..valid.clone() }, vec![f.alice, f.bob], "a second hop"),
            (PeeringGrant { expires_at_ms: 1_000, ..valid.clone() }, vec![f.alice, f.bob], "an expired grant"),
            (grant(1, THERE, ELSEWHERE), vec![f.alice, f.bob], "a grant between two other fabrics"),
            (grant(1, HERE, HERE), vec![f.alice, f.bob], "a grant of a fabric to itself"),
        ] {
            assert!(f.peer(&offered, &signers).is_err(), "{case} is accepted");
        }
        assert!(f.admit_at(&receipt(f.alice), f.bob, BootTime::now()).is_err());
    }

    #[test]
    fn a_registration_never_moves_a_host_to_another_fabric() {
        let f = peered_fixture();
        let key = f.keys[&f.bob].clone();
        for fabric in [None, Some(ELSEWHERE)] {
            assert!(matches!(
                f.ledger.register_host_verifier(f.bob, key.verifying_key(), fabric),
                Err(FabricError::AlreadyExists(_))
            ));
        }
        assert!(f.ledger.register_host_signer(f.bob, key.clone()).is_err());
        f.ledger.register_host_verifier(f.bob, key.verifying_key(), Some(THERE)).unwrap();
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
        let workload = receipt(f.alice).workload_id;
        let meter = WorkloadMeter { vcpus: policy.max_vcpus_per_host + 1, attested_cycles: true };
        f.ledger.meter_workload(f.alice, workload, meter).unwrap();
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
