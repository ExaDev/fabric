//! `BalanceCheckpoint` rollups (Architecture Section 6.10).
//!
//! A checkpoint states what two hosts owe each other after the receipts and settlements that it covers. Both hosts sign it, or a quorum does if one of them no longer answers. The ledger commits only what follows from its own records, so a commit changes no balance. Loop 1 reclaims the covered records once a `RootRef` pins the checkpoint and its reclamation barrier has passed: until then a crash may leave no other proof of the balance.

use std::collections::{BTreeMap, BTreeSet};

use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    BALANCE_CHECKPOINT_AAD, BALANCE_CHECKPOINT_CONTENT_TYPE, BalanceCheckpoint, CoseSignEnvelope,
    CoveredChain, CoveredSettlement,
};
use fabric_schema::identity::HostId;
use fabric_schema::lease::{Digest32, RootRefRecord};
use fabric_traits::{FabricError, FabricResult};

use crate::{ChainHead, FabricLedger, LedgerPolicy, LedgerState, Reclaimed, append_wal_and_audit};

type ChainId = (HostId, [u8; 16]);

/// What tells whether a checkpoint covers a record.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Covered {
    /// A receipt, once its chain is covered up to it.
    Receipt { workload_id: [u8; 16], head: ChainHead },
    /// A settlement, once those of its storer are covered up to its epoch.
    Settlement { pos_challenge_epoch: u64 },
    /// A record that moves no credit, by the next checkpoint.
    Next,
}

/// A record between two hosts that no checkpoint covers yet.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Uncovered {
    /// Its number in the log.
    pub(crate) seq: u64,
    /// The provider or the storer.
    pub(crate) earner: HostId,
    pub(crate) units: i64,
    pub(crate) covered_by: Covered,
}

#[derive(Debug)]
struct Committed {
    checkpoint: BalanceCheckpoint,
    hash: Digest32,
    seq: u64,
}

/// What a commit made reclaimable.
#[derive(Debug)]
struct Batch {
    /// The digest of the checkpoint as it is stored, which a `RootRef` pins it by.
    root: Digest32,
    seqs: Vec<u64>,
}

#[derive(Debug, Default)]
struct Pair {
    last: Option<Committed>,
    uncovered: Vec<Uncovered>,
    /// Oldest first.
    reclaimable: Vec<Batch>,
}

/// The checkpoints between the hosts of a ledger.
#[derive(Debug, Default)]
pub(crate) struct Checkpoints {
    /// By the two hosts in ascending order.
    pairs: BTreeMap<[HostId; 2], Pair>,
    voters: BTreeSet<HostId>,
    t_quorum: usize,
}

fn pair_of(a: HostId, b: HostId) -> [HostId; 2] {
    if a < b { [a, b] } else { [b, a] }
}

fn refused(reason: &str) -> FabricError {
    FabricError::Denied(format!("the BalanceCheckpoint {reason}"))
}

impl Checkpoints {
    pub(crate) fn add(&mut self, record: Uncovered, other: HostId) {
        self.pairs.entry(pair_of(record.earner, other)).or_default().uncovered.push(record);
    }
}

impl Pair {
    /// The newest receipt of each chain and the newest settlement of each storer that a checkpoint has covered.
    fn covered(&self) -> (BTreeMap<ChainId, ChainHead>, BTreeMap<HostId, u64>) {
        self.last.as_ref().map_or_else(Default::default, |last| heads(&last.checkpoint))
    }

    /// Check that `checkpoint` follows the last one and states what the records of this ledger give. Returns, in the order of `uncovered`, whether it covers each record.
    fn check(&self, checkpoint: &BalanceCheckpoint, policy: &LedgerPolicy) -> FabricResult<Vec<bool>> {
        let creditor = checkpoint.creditor_host;
        let hosts = [creditor, checkpoint.debtor_host];
        if hosts[0] == hosts[1] {
            return Err(refused("is between a host and itself"));
        }
        let owed = u64::try_from(checkpoint.net_balance_units)
            .map_err(|_| refused("names the debtor as the creditor"))?;
        if owed > checkpoint.max_bilateral_credit.min(policy.max_bilateral_credit) {
            return Err(refused("exceeds max_bilateral_credit"));
        }
        let own_limit = u64::from(checkpoint.k_factor).saturating_mul(checkpoint.max_debit);
        let limit = u64::from(policy.k_factor).saturating_mul(policy.max_debit);
        if owed > own_limit.min(limit) {
            return Err(refused("exceeds K * max_debit"));
        }

        let (epoch, prev_hash) = self
            .last
            .as_ref()
            .map_or((0, BalanceCheckpoint::CHAIN_START), |last| (last.checkpoint.checkpoint_epoch, last.hash));
        if checkpoint.checkpoint_epoch.checked_sub(1) != Some(epoch) {
            return Err(FabricError::InvalidState(format!(
                "BalanceCheckpoint epoch {} does not follow {epoch}",
                checkpoint.checkpoint_epoch
            )));
        }
        if checkpoint.prev_checkpoint_hash != prev_hash {
            return Err(refused("does not follow the last one that was committed"));
        }

        let chains = &checkpoint.covered_chains;
        let settlements = &checkpoint.covered_settlements;
        if !chains.is_sorted_by(|a, b| {
            (a.provider_host_id, a.workload_id) < (b.provider_host_id, b.workload_id)
        }) || !settlements.is_sorted_by(|a, b| a.storer_host_id < b.storer_host_id)
        {
            return Err(refused("repeats what it covers or is out of order"));
        }

        // Each head has to be one that was covered before or a record here, so what is not here is never covered.
        let (chain_heads, settled) = heads(checkpoint);
        let (mut known_chains, mut known_settled) = self.covered();
        for (chain, before) in &known_chains {
            if chain_heads.get(chain).is_none_or(|head| head.seq < before.seq) {
                return Err(refused("leaves out receipts that the last one covers"));
            }
        }
        for (storer, before) in &known_settled {
            if settled.get(storer).is_none_or(|epoch| epoch < before) {
                return Err(refused("leaves out settlements that the last one covers"));
            }
        }
        let covers: Vec<bool> = self
            .uncovered
            .iter()
            .map(|record| match record.covered_by {
                Covered::Receipt { workload_id, head } => {
                    let chain = (record.earner, workload_id);
                    let covered = chain_heads.get(&chain).is_some_and(|newest| head.seq <= newest.seq);
                    if covered {
                        known_chains.insert(chain, head);
                    }
                    covered
                }
                Covered::Settlement { pos_challenge_epoch } => {
                    let covered =
                        settled.get(&record.earner).is_some_and(|newest| pos_challenge_epoch <= *newest);
                    if covered {
                        known_settled.insert(record.earner, pos_challenge_epoch);
                    }
                    covered
                }
                Covered::Next => true,
            })
            .collect();
        if known_chains != chain_heads || known_settled != settled {
            return Err(refused("covers a record that this ledger does not have"));
        }

        let towards_creditor = |earner: HostId, units: i64| {
            let units = i128::from(units);
            if earner == creditor { units } else { -units }
        };
        let before = self.last.as_ref().map_or(0, |last| {
            towards_creditor(last.checkpoint.creditor_host, last.checkpoint.net_balance_units)
        });
        let earned: i128 = self
            .uncovered
            .iter()
            .zip(&covers)
            .filter(|(_, covered)| **covered)
            .map(|(record, _)| towards_creditor(record.earner, record.units))
            .sum();
        if before + earned != i128::from(checkpoint.net_balance_units) {
            return Err(refused("states another balance than its records give"));
        }
        Ok(covers)
    }
}

fn heads(checkpoint: &BalanceCheckpoint) -> (BTreeMap<ChainId, ChainHead>, BTreeMap<HostId, u64>) {
    let chains = checkpoint.covered_chains.iter().map(|chain| {
        let head = ChainHead { seq: chain.receipt_seq, hash: chain.receipt_hash };
        ((chain.provider_host_id, chain.workload_id), head)
    });
    let settlements = &checkpoint.covered_settlements;
    let settled = settlements.iter().map(|s| (s.storer_host_id, s.pos_challenge_epoch));
    (chains.collect(), settled.collect())
}

/// Whether both hosts signed, or enough voters.
fn enough_signed(checkpoints: &Checkpoints, checkpoint: &BalanceCheckpoint, signers: &BTreeSet<HostId>) -> bool {
    let both = [checkpoint.creditor_host, checkpoint.debtor_host];
    both.iter().all(|host| signers.contains(host))
        || (checkpoints.t_quorum > 0
            && signers.intersection(&checkpoints.voters).count() >= checkpoints.t_quorum)
}

fn lock(ledger: &FabricLedger) -> FabricResult<std::sync::MutexGuard<'_, LedgerState>> {
    ledger.state.lock().map_err(|_| FabricError::Transport("ledger lock poisoned".into()))
}

impl FabricLedger {
    /// Accept checkpoints that `t_quorum` of `voters` sign in place of the two hosts. The key of each voter has to be registered.
    ///
    /// # Errors
    /// `FabricError::InvalidState` if `t_quorum` is not a majority of `voters`, because two halves could then sign two balances.
    pub fn set_checkpoint_quorum(&self, voters: BTreeSet<HostId>, t_quorum: usize) -> FabricResult<()> {
        if t_quorum > voters.len() || t_quorum <= voters.len() / 2 {
            return Err(FabricError::InvalidState(format!(
                "{t_quorum} is no majority of {} voters",
                voters.len()
            )));
        }
        let mut guard = lock(self)?;
        guard.checkpoints.voters = voters;
        guard.checkpoints.t_quorum = t_quorum;
        Ok(())
    }

    /// The checkpoint that covers everything recorded between `a` and `b`, for both to sign.
    pub fn next_balance_checkpoint(&self, a: HostId, b: HostId) -> FabricResult<BalanceCheckpoint> {
        let guard = lock(self)?;
        let none = Pair::default();
        let pair = guard.checkpoints.pairs.get(&pair_of(a, b)).unwrap_or(&none);
        let owed = guard.bilateral_balances.get(&(a, b)).copied().unwrap_or(0);
        let (creditor_host, debtor_host) = if owed < 0 { (b, a) } else { (a, b) };
        let (mut chains, mut settled) = pair.covered();
        for record in &pair.uncovered {
            match record.covered_by {
                Covered::Receipt { workload_id, head } => {
                    chains.insert((record.earner, workload_id), head);
                }
                Covered::Settlement { pos_challenge_epoch } => {
                    settled.insert(record.earner, pos_challenge_epoch);
                }
                Covered::Next => {}
            }
        }
        let checkpoint = BalanceCheckpoint {
            checkpoint_epoch: pair
                .last
                .as_ref()
                .map_or(BalanceCheckpoint::FIRST_EPOCH, |last| last.checkpoint.checkpoint_epoch + 1),
            creditor_host,
            debtor_host,
            net_balance_units: owed.saturating_abs(),
            max_bilateral_credit: self.policy.max_bilateral_credit,
            max_debit: self.policy.max_debit,
            k_factor: self.policy.k_factor,
            prev_checkpoint_hash: pair
                .last
                .as_ref()
                .map_or(BalanceCheckpoint::CHAIN_START, |last| last.hash),
            covered_chains: chains
                .into_iter()
                .map(|((provider_host_id, workload_id), head)| CoveredChain {
                    provider_host_id,
                    workload_id,
                    receipt_seq: head.seq,
                    receipt_hash: head.hash,
                })
                .collect(),
            covered_settlements: settled
                .into_iter()
                .map(|(storer_host_id, pos_challenge_epoch)| CoveredSettlement {
                    storer_host_id,
                    pos_challenge_epoch,
                })
                .collect(),
        };
        pair.check(&checkpoint, &self.policy)?;
        Ok(checkpoint)
    }

    /// Sign `checkpoint` as each of `signers`, whose keys the ledger must hold. Fails as a commit of it does if it does not follow from the records of this ledger.
    pub fn sign_balance_checkpoint(
        &self,
        checkpoint: &BalanceCheckpoint,
        signers: &[HostId],
    ) -> FabricResult<CoseSignEnvelope> {
        let guard = lock(self)?;
        let hosts = pair_of(checkpoint.creditor_host, checkpoint.debtor_host);
        let none = Pair::default();
        guard.checkpoints.pairs.get(&hosts).unwrap_or(&none).check(checkpoint, &self.policy)?;
        let keys: Vec<_> = signers
            .iter()
            .map(|host| {
                let key = guard.signing_keys.get(host);
                key.map(|key| (*host, key))
                    .ok_or_else(|| FabricError::NotFound("signing key of a checkpoint signer missing".into()))
            })
            .collect::<FabricResult<_>>()?;
        let payload = minicbor::to_vec(checkpoint)
            .map_err(|e| FabricError::InvalidState(format!("encode BalanceCheckpoint: {e}")))?;
        Ok(CoseSignEnvelope::sign_ed25519_multi(
            &keys,
            Some(BALANCE_CHECKPOINT_CONTENT_TYPE),
            payload,
            BALANCE_CHECKPOINT_AAD,
        )?)
    }

    pub(crate) fn commit_checkpoint(&self, envelope: &CoseSignEnvelope) -> FabricResult<()> {
        let mut guard = lock(self)?;
        // Signatures first: nothing in the payload is trusted before them.
        let signers = envelope.verify_ed25519_all(&guard.trusted_verifiers, &[], BALANCE_CHECKPOINT_AAD)?;
        let checkpoint: BalanceCheckpoint = minicbor::decode(&envelope.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode BalanceCheckpoint: {e}")))?;
        if !enough_signed(&guard.checkpoints, &checkpoint, &signers.into_iter().collect()) {
            return Err(refused("is signed neither by both hosts nor by a quorum"));
        }
        let hosts = pair_of(checkpoint.creditor_host, checkpoint.debtor_host);
        let covers = guard.checkpoints.pairs.entry(hosts).or_default().check(&checkpoint, &self.policy)?;
        let hash = checkpoint.chain_hash()?;
        let stored = minicbor::to_vec(envelope)
            .map_err(|e| FabricError::InvalidState(format!("encode BalanceCheckpoint envelope: {e}")))?;
        let root = Digest32(*blake3::hash(&stored).as_bytes());

        let seq = append_wal_and_audit(
            &mut guard,
            "balance_checkpoint",
            checkpoint.creditor_host,
            checkpoint.debtor_host,
            // The balance follows from records that the audit log has already.
            0,
            false,
            BootTime::now(),
            stored,
        );
        let pair = guard.checkpoints.pairs.entry(hosts).or_default();
        let superseded = pair.last.replace(Committed { checkpoint, hash, seq }).map(|last| last.seq);
        let mut seqs: Vec<u64> = superseded.into_iter().collect();
        let mut covers = covers.into_iter();
        pair.uncovered.retain(|record| {
            let covered = covers.next().is_some_and(|covered| covered);
            if covered {
                seqs.push(record.seq);
            }
            !covered
        });
        pair.reclaimable.push(Batch { root, seqs });
        Ok(())
    }

    /// The digest of the newest checkpoint of every two hosts as it is stored, for a `RootRef` to pin.
    pub fn checkpoint_roots(&self) -> FabricResult<Vec<Digest32>> {
        let guard = lock(self)?;
        let newest = guard.checkpoints.pairs.values().filter_map(|pair| pair.newest_root());
        Ok(newest.collect())
    }

    /// Loop 1: reclaim the records that a checkpoint covers which `root_ref` pins.
    ///
    /// Reclaims nothing while [`RootRefRecord::can_reclaim_unreferenced_chunks`] does not hold at `now`, and never the pinned checkpoint itself. Fails without a change if a link of the log is broken.
    pub fn reclaim_checkpointed(&self, root_ref: &RootRefRecord, now: BootTime) -> FabricResult<Reclaimed> {
        if !root_ref.can_reclaim_unreferenced_chunks(now) {
            return Ok(Reclaimed::default());
        }
        let mut guard = lock(self)?;
        let state = &mut *guard;
        let pinned = |pair: &Pair| {
            let newest = pair.reclaimable.iter().rposition(|batch| root_ref.folded_roots.contains(&batch.root));
            newest.map_or(0, |newest| newest + 1)
        };
        let pairs = state.checkpoints.pairs.values();
        let seqs: BTreeSet<u64> = pairs
            .flat_map(|pair| &pair.reclaimable[..pinned(pair)])
            .flat_map(|batch| batch.seqs.iter().copied())
            .collect();
        let reclaimed = state.wal.reclaim(&seqs)?;
        for pair in state.checkpoints.pairs.values_mut() {
            // The newest batch stays, without its records, because its root is the one to pin.
            for batch in &mut pair.reclaimable {
                batch.seqs.retain(|seq| !seqs.contains(seq));
            }
            let done = pinned(pair).saturating_sub(1);
            pair.reclaimable.drain(..done);
        }
        Ok(reclaimed)
    }
}

impl Pair {
    fn newest_root(&self) -> Option<Digest32> {
        self.reclaimable.last().map(|batch| batch.root)
    }
}
